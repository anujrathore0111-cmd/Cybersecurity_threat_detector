"""Comprehensive unit and Qt GUI tests for AI-Based Cybersecurity Threat Detector."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

APP_DIR = Path(__file__).resolve().parent.parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from PySide6.QtWidgets import QApplication

from threat_detector.detector import score_records
from threat_detector.live_monitor import LiveActivitySampler
from threat_detector.models import MODEL_ORDER, TrainedBundle, train_and_evaluate_all
from threat_detector.preprocessing import clean_and_prepare, load_records_from_file
from threat_detector.sample_data import ensure_sample_datasets
from threat_detector.storage import ThreatStore
from threat_detector.ui import ThreatDetectorWindow
from threat_detector.windows_collector import WindowsTelemetryCollector


class ThreatDetectorPipelineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.work_dir = Path(self.tmp.name)
        self.samples = ensure_sample_datasets(self.work_dir / "samples")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_preprocessing_and_raw_log_parsing(self) -> None:
        records = load_records_from_file(self.samples["training_csv"])
        cleaned, report = clean_and_prepare(records, source_name="training.csv")
        self.assertGreater(report.raw_rows, 1100)
        self.assertGreater(report.duplicates_removed, 0)
        self.assertGreater(report.missing_values_filled, 0)
        self.assertTrue(report.has_labels)
        self.assertGreater(report.normal_count, 100)
        self.assertGreater(report.suspicious_count, 100)

        log_records = load_records_from_file(self.samples["raw_log"])
        self.assertGreater(len(log_records), 40)
        ssh_fails = [r for r in log_records if r.get("source_ip") == "185.220.101.45"]
        self.assertGreaterEqual(len(ssh_fails), 10)
        self.assertGreaterEqual(float(ssh_fails[0]["failed_login_rate"]), 0.9)

    def test_train_all_five_models_and_score_threats(self) -> None:
        records = load_records_from_file(self.samples["training_csv"])
        cleaned, _ = clean_and_prepare(records, source_name="training.csv")
        bundle = train_and_evaluate_all(cleaned, dataset_name="training.csv")

        eval_names = [e.model_name for e in bundle.evaluations]
        self.assertEqual(eval_names, MODEL_ORDER)
        rf_eval = bundle.evaluations[0]
        self.assertEqual(rf_eval.model_name, "Random Forest")
        self.assertGreater(rf_eval.accuracy, 0.90)
        self.assertGreater(rf_eval.f1_score, 0.85)
        self.assertTrue(bundle.feature_importances)

        bundle_file = self.work_dir / "bundle.joblib"
        bundle.save(bundle_file)
        reloaded = TrainedBundle.load(bundle_file)
        self.assertEqual(reloaded.active_model_name, "Random Forest")

        raw_log_records = load_records_from_file(self.samples["raw_log"])
        scored = score_records(reloaded, raw_log_records, source_name="sample_security.log")
        self.assertEqual(len(scored), len(raw_log_records))

        brute_hits = [r for r in scored if r["source_ip"] == "185.220.101.45"]
        self.assertTrue(all(r["prediction"] == "Suspicious" for r in brute_hits))
        self.assertTrue(any(r["attack_category"] == "Brute Force" for r in brute_hits))

        normal_hits = [r for r in scored if r["source_ip"].startswith("192.168.1.")]
        self.assertTrue(any(r["prediction"] == "Normal" for r in normal_hits))

    def test_store_and_live_sampler(self) -> None:
        records = load_records_from_file(self.samples["training_csv"])
        cleaned, _ = clean_and_prepare(records, source_name="training.csv")
        bundle = train_and_evaluate_all(cleaned, dataset_name="training.csv")

        sampler = LiveActivitySampler()
        watched = self.work_dir / "live.log"
        watched.write_text("", encoding="utf-8")
        sampler.set_watched_log(watched)
        sampler.queue_demo_attack("Port Scan")

        with watched.open("a", encoding="utf-8") as handle:
            handle.write("2026-12-04 09:20:00 AUTH FAILED user=root src=185.220.101.45 proto=SSH port=22 bytes=1500 packets=16 duration=0.2\n")

        snap = sampler.sample()
        self.assertGreaterEqual(len(snap["records"]), 2)
        scored = score_records(bundle, snap["records"], source_name="live_monitor")

        store = ThreatStore(self.work_dir / "test.db")
        res = store.record_detections(scored, generate_alerts=True)
        self.assertEqual(res["inserted"], len(scored))
        self.assertGreaterEqual(res["alerts"], 1)

        alerts = store.list_alerts(status_filter="Open")
        self.assertTrue(alerts)
        store.update_alert_status(alerts[0]["id"], "Resolved")
        resolved = store.list_alerts(status_filter="Resolved")
        self.assertEqual(len(resolved), 1)

    def test_access_time_stays_locked_per_connection(self) -> None:
        from datetime import datetime
        from types import SimpleNamespace
        from unittest.mock import patch

        sampler = LiveActivitySampler()
        fake_conn = SimpleNamespace(
            raddr=SimpleNamespace(ip="142.250.193.46", port=443),
            laddr=SimpleNamespace(ip="192.168.1.5", port=54321),
            status="ESTABLISHED",
            pid=None,
        )

        class _FakeDT(datetime):
            _clocks = [
                datetime(2026, 12, 4, 10, 0, 0),
                datetime(2026, 12, 4, 10, 0, 8),
                datetime(2026, 12, 4, 10, 0, 15),
            ]
            _idx = 0

            @classmethod
            def now(cls, tz=None):
                val = cls._clocks[min(cls._idx, len(cls._clocks) - 1)]
                cls._idx += 1
                return val

        with patch("threat_detector.live_monitor.psutil.net_connections", return_value=[fake_conn]), \
             patch("threat_detector.live_monitor.time.monotonic", side_effect=[100.0, 108.0, 115.0]), \
             patch("threat_detector.live_monitor.datetime", _FakeDT):
            first = sampler.sample()
            self.assertEqual(len(first["connections"]), 1)
            self.assertEqual(first["connections"][0]["time"], "10:00:00")
            self.assertEqual(first["connections"][0]["duration"], "0s")

            # Second sample 8 seconds later: Accessed At must stay 10:00:00, Duration becomes 8s
            second = sampler.sample()
            self.assertEqual(second["connections"][0]["time"], "10:00:00")
            self.assertEqual(second["connections"][0]["duration"], "8s")

        # When connection closes, record remains in history with status 'Closed' and Accessed At 10:00:00
        with patch("threat_detector.live_monitor.psutil.net_connections", return_value=[]):
            third = sampler.sample()
            self.assertEqual(len(third["connections"]), 1)
            self.assertEqual(third["connections"][0]["time"], "10:00:00")
            self.assertEqual(third["connections"][0]["status"], "Closed")

    def test_qt_window_smoke(self) -> None:
        app = QApplication.instance() or QApplication([])
        data_dir = self.work_dir / "gui_data"
        win = ThreatDetectorWindow(data_dir=data_dir, start_live=True)
        win.show()
        app.processEvents()
        self.assertTrue(win.live_timer.isActive())

        # Run synchronous pipeline parts directly through window helpers to verify UI bindings
        records = load_records_from_file(win.sample_files["training_csv"])
        cleaned, report = clean_and_prepare(records, source_name="cybersecurity_network_logs.csv")
        win.cleaned_rows = cleaned
        win.prep_report = report
        win._render_dataset_view()

        bundle = train_and_evaluate_all(cleaned, dataset_name=report.source_name)
        win._apply_trained_bundle(bundle, save_run=True)

        # Normal live monitor tick should keep device status SAFE and populate Checked Activities Log
        win._tick_live_monitor()
        self.assertIn("SAFE", win.banner_title.text())
        self.assertGreater(win.overview_events_tbl.rowCount(), 0)
        self.assertGreater(len(win.store.list_events(limit=50)), 0)

        # Demo attack should flip banner to THREAT ALERT and trigger a non-blocking Toast pop-up
        win._simulate_attack("Brute Force")
        self.assertIn("THREAT ALERT", win.banner_title.text())
        self.assertGreater(len(win._active_toasts), 0)
        win._send_test_notification()
        self.assertGreater(len(win._active_toasts), 0)

        # Resolving all alerts should restore SAFE status
        for alert in win.store.list_alerts(status_filter="Open"):
            win.store.update_alert_status(alert["id"], "Resolved")
        win._refresh_all_views()
        self.assertIn("SAFE", win.banner_title.text())

        for idx in range(win.stack.count()):
            win.nav_list.setCurrentRow(idx)
            app.processEvents()

        summary = win.store.get_summary()
        self.assertGreater(summary["total_events"], 0)
        win.live_timer.stop()
        win.win_timer.stop()
        win.close()

    def test_windows_event_log_and_usb_collector(self) -> None:
        from unittest.mock import patch

        collector = WindowsTelemetryCollector()
        store = ThreatStore(self.work_dir / "win_test.db")

        # 3 failed logins (4625) + 1 successful login (4624) + Defender 5001 + System 7045
        ev_payload = {
            "sources": [
                {
                    "channel": "Security",
                    "cursor": 105,
                    "status": "connected",
                    "detail": "Connected",
                    "events": [
                        {"record_id": 101, "event_id": 4625, "timestamp": "2026-12-04T11:00:01+00:00", "fields": {"TargetUserName": "devesh", "IpAddress": "10.0.0.50"}},
                        {"record_id": 102, "event_id": 4625, "timestamp": "2026-12-04T11:00:03+00:00", "fields": {"TargetUserName": "devesh", "IpAddress": "10.0.0.50"}},
                        {"record_id": 103, "event_id": 4625, "timestamp": "2026-12-04T11:00:05+00:00", "fields": {"TargetUserName": "devesh", "IpAddress": "10.0.0.50"}},
                        {"record_id": 104, "event_id": 4624, "timestamp": "2026-12-04T11:00:08+00:00", "fields": {"TargetUserName": "devesh", "IpAddress": "10.0.0.50"}},
                    ],
                },
                {
                    "channel": "System",
                    "cursor": 55,
                    "status": "connected",
                    "detail": "Connected",
                    "events": [
                        {"record_id": 55, "event_id": 7045, "timestamp": "2026-12-04T11:00:10+00:00", "fields": {"ServiceName": "TestSvc"}},
                    ],
                },
                {
                    "channel": "Microsoft-Windows-Windows Defender/Operational",
                    "cursor": 88,
                    "status": "connected",
                    "detail": "Connected",
                    "events": [
                        {"record_id": 88, "event_id": 5001, "timestamp": "2026-12-04T11:00:12+00:00", "fields": {}},
                    ],
                },
            ]
        }
        usb_baseline = {"devices": [{"id": "USB\\VID_1", "name": "USB Mouse", "kind": "Mouse"}]}
        usb_plugged = {"devices": [{"id": "USB\\VID_1", "name": "USB Mouse", "kind": "Mouse"}, {"id": "USB\\VID_2", "name": "Kingston DataTraveler", "kind": "DiskDrive"}]}

        with patch("threat_detector.windows_collector.os.name", "nt"), \
             patch("threat_detector.windows_collector._run_powershell", side_effect=[ev_payload, usb_baseline]):
            res1 = collector.collect(store.get_win_cursors())
            store.save_win_cursors(res1["cursors"])
            store.record_detections(res1["records"], generate_alerts=True)

        self.assertEqual(store.get_win_cursors()["Security"], 105)
        cats1 = [r["attack_category"] for r in res1["records"]]
        self.assertIn("Brute Force (Win 4625)", cats1)
        self.assertIn("Login After Failures", cats1)
        self.assertIn("New Service Installed", cats1)
        self.assertIn("Antivirus Disabled", cats1)

        # Second poll sees new USB stick plugged in
        with patch("threat_detector.windows_collector.os.name", "nt"), \
             patch("threat_detector.windows_collector._run_powershell", side_effect=[{"sources": []}, usb_plugged]):
            res2 = collector.collect(store.get_win_cursors())
            store.record_detections(res2["records"], generate_alerts=True)

        self.assertEqual(len(res2["records"]), 1)
        self.assertEqual(res2["records"][0]["attack_category"], "USB Connected")
        self.assertEqual(res2["records"][0]["username"], "Kingston DataTraveler")


if __name__ == "__main__":
    unittest.main(verbosity=2)
