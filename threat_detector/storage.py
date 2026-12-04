"""SQLite persistence for analyzed activities, alerts, model metrics, and scan history."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class ThreatStore:
    """Thread-safe SQLite store using short-lived WAL connections."""

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self.connect() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS analyzed_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source_name TEXT NOT NULL,
                    source_ip TEXT NOT NULL DEFAULT '-',
                    username TEXT NOT NULL DEFAULT '-',
                    protocol TEXT NOT NULL DEFAULT 'TCP',
                    attack_category TEXT NOT NULL,
                    prediction TEXT NOT NULL,
                    threat_score REAL NOT NULL,
                    alert_level TEXT NOT NULL,
                    model_name TEXT NOT NULL,
                    anomaly_score REAL NOT NULL DEFAULT 0.0,
                    details_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source_name TEXT NOT NULL,
                    source_ip TEXT NOT NULL DEFAULT '-',
                    username TEXT NOT NULL DEFAULT '-',
                    attack_category TEXT NOT NULL,
                    alert_level TEXT NOT NULL,
                    threat_score REAL NOT NULL,
                    model_name TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    recommendation TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'Open',
                    details_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS model_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    trained_at TEXT NOT NULL,
                    dataset_name TEXT NOT NULL,
                    model_name TEXT NOT NULL,
                    accuracy REAL NOT NULL,
                    precision REAL NOT NULL,
                    recall REAL NOT NULL,
                    f1_score REAL NOT NULL,
                    confusion_json TEXT NOT NULL,
                    is_active INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS win_cursors (
                    channel TEXT PRIMARY KEY,
                    cursor_id INTEGER NOT NULL DEFAULT 0
                );

                CREATE INDEX IF NOT EXISTS idx_events_ts ON analyzed_events(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, timestamp DESC);
                """
            )

    def record_detections(self, records: list[dict[str, Any]], generate_alerts: bool = True) -> dict[str, int]:
        """Insert analyzed records and create alerts for suspicious/malicious detections."""
        if not records:
            return {"inserted": 0, "alerts": 0}
        inserted = 0
        alerts_created = 0
        with self.connect() as db:
            for item in records:
                details = json.dumps(item.get("details", {}), default=str)
                db.execute(
                    """
                    INSERT INTO analyzed_events (
                        timestamp, source_name, source_ip, username, protocol,
                        attack_category, prediction, threat_score, alert_level,
                        model_name, anomaly_score, details_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        item.get("timestamp") or utc_now_iso(),
                        item.get("source_name", "dataset"),
                        item.get("source_ip", "-"),
                        item.get("username", "-"),
                        item.get("protocol", "TCP"),
                        item.get("attack_category", "Normal"),
                        item.get("prediction", "Normal"),
                        float(item.get("threat_score", 0.0)),
                        item.get("alert_level", "Low"),
                        item.get("model_name", "Random Forest"),
                        float(item.get("anomaly_score", 0.0)),
                        details,
                    ),
                )
                inserted += 1

                if generate_alerts and item.get("prediction") == "Suspicious":
                    db.execute(
                        """
                        INSERT INTO alerts (
                            timestamp, source_name, source_ip, username,
                            attack_category, alert_level, threat_score,
                            model_name, reason, recommendation, status, details_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?)
                        """,
                        (
                            item.get("timestamp") or utc_now_iso(),
                            item.get("source_name", "dataset"),
                            item.get("source_ip", "-"),
                            item.get("username", "-"),
                            item.get("attack_category", "Anomalous Traffic"),
                            item.get("alert_level", "High"),
                            float(item.get("threat_score", 0.0)),
                            item.get("model_name", "Random Forest"),
                            item.get("reason", "Suspicious activity detected by ML pipeline."),
                            item.get("recommendation", "Inspect source IP, user account, and recent connections."),
                            details,
                        ),
                    )
                    alerts_created += 1
            # Keep analyzed_events bounded during continuous 24/7 live monitoring
            db.execute(
                """
                DELETE FROM analyzed_events
                WHERE id NOT IN (SELECT id FROM analyzed_events ORDER BY id DESC LIMIT 5000)
                """
            )
        return {"inserted": inserted, "alerts": alerts_created}

    def save_model_runs(self, dataset_name: str, results: list[dict[str, Any]], active_model: str) -> None:
        now = utc_now_iso()
        with self.connect() as db:
            db.execute("UPDATE model_runs SET is_active = 0")
            for res in results:
                db.execute(
                    """
                    INSERT INTO model_runs (
                        trained_at, dataset_name, model_name,
                        accuracy, precision, recall, f1_score,
                        confusion_json, is_active
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        now,
                        dataset_name,
                        res["model_name"],
                        float(res["accuracy"]),
                        float(res["precision"]),
                        float(res["recall"]),
                        float(res["f1_score"]),
                        json.dumps(res.get("confusion_matrix", [[0, 0], [0, 0]])),
                        1 if res["model_name"] == active_model else 0,
                    ),
                )

    def get_summary(self) -> dict[str, Any]:
        with self.connect() as db:
            totals = db.execute(
                """
                SELECT
                    COUNT(*) AS total_events,
                    SUM(CASE WHEN prediction = 'Normal' THEN 1 ELSE 0 END) AS normal_events,
                    SUM(CASE WHEN prediction = 'Suspicious' THEN 1 ELSE 0 END) AS suspicious_events
                FROM analyzed_events
                """
            ).fetchone()
            open_alerts = db.execute(
                "SELECT COUNT(*) AS cnt FROM alerts WHERE status = 'Open'"
            ).fetchone()["cnt"]
            critical_alerts = db.execute(
                "SELECT COUNT(*) AS cnt FROM alerts WHERE status = 'Open' AND alert_level IN ('High', 'Critical')"
            ).fetchone()["cnt"]
            categories = db.execute(
                """
                SELECT attack_category, COUNT(*) AS cnt
                FROM analyzed_events
                WHERE prediction = 'Suspicious'
                GROUP BY attack_category
                ORDER BY cnt DESC
                """
            ).fetchall()
            recent_events = db.execute(
                """
                SELECT id, timestamp, source_name, source_ip, attack_category, prediction, threat_score, alert_level
                FROM analyzed_events
                ORDER BY id DESC
                LIMIT 60
                """
            ).fetchall()
            active_model = db.execute(
                """
                SELECT model_name, accuracy, precision, recall, f1_score, dataset_name, trained_at
                FROM model_runs
                WHERE is_active = 1
                ORDER BY id DESC
                LIMIT 1
                """
            ).fetchone()
        return {
            "total_events": int(totals["total_events"] or 0),
            "normal_events": int(totals["normal_events"] or 0),
            "suspicious_events": int(totals["suspicious_events"] or 0),
            "open_alerts": int(open_alerts or 0),
            "critical_alerts": int(critical_alerts or 0),
            "categories": [(r["attack_category"], int(r["cnt"])) for r in categories],
            "recent_events": [dict(r) for r in reversed(recent_events)],
            "active_model": dict(active_model) if active_model else None,
        }

    def list_events(self, prediction_filter: str = "All", search: str = "", limit: int = 200) -> list[dict[str, Any]]:
        query = (
            "SELECT id, timestamp, source_name, source_ip, username, protocol, "
            "attack_category, prediction, threat_score, alert_level, model_name "
            "FROM analyzed_events WHERE 1=1"
        )
        params: list[Any] = []
        if prediction_filter != "All":
            query += " AND prediction = ?"
            params.append(prediction_filter)
        if search.strip():
            like = f"%{search.strip()}%"
            query += " AND (source_ip LIKE ? OR username LIKE ? OR attack_category LIKE ? OR source_name LIKE ?)"
            params.extend([like, like, like, like])
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self.connect() as db:
            rows = db.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def list_alerts(self, status_filter: str = "All", level_filter: str = "All", search: str = "", limit: int = 300) -> list[dict[str, Any]]:
        query = "SELECT * FROM alerts WHERE 1=1"
        params: list[Any] = []
        if status_filter != "All":
            query += " AND status = ?"
            params.append(status_filter)
        if level_filter != "All":
            query += " AND alert_level = ?"
            params.append(level_filter)
        if search.strip():
            like = f"%{search.strip()}%"
            query += " AND (source_ip LIKE ? OR username LIKE ? OR attack_category LIKE ? OR reason LIKE ?)"
            params.extend([like, like, like, like])
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self.connect() as db:
            rows = db.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def update_alert_status(self, alert_id: int, new_status: str) -> None:
        with self.connect() as db:
            db.execute("UPDATE alerts SET status = ? WHERE id = ?", (new_status, alert_id))

    def get_latest_alert_id(self) -> int:
        with self.connect() as db:
            row = db.execute("SELECT COALESCE(MAX(id), 0) AS max_id FROM alerts").fetchone()
        return int(row["max_id"]) if row else 0

    def list_alerts_since(self, after_id: int) -> list[dict[str, Any]]:
        with self.connect() as db:
            rows = db.execute("SELECT * FROM alerts WHERE id > ? ORDER BY id ASC", (int(after_id),)).fetchall()
        return [dict(r) for r in rows]

    def get_win_cursors(self) -> dict[str, int]:
        with self.connect() as db:
            rows = db.execute("SELECT channel, cursor_id FROM win_cursors").fetchall()
        return {r["channel"]: int(r["cursor_id"]) for r in rows}

    def save_win_cursors(self, cursors: dict[str, int]) -> None:
        if not cursors:
            return
        with self.connect() as db:
            for ch, cid in cursors.items():
                db.execute("INSERT OR REPLACE INTO win_cursors (channel, cursor_id) VALUES (?, ?)", (ch, int(cid)))

    def clear_history(self) -> None:
        with self.connect() as db:
            db.execute("DELETE FROM analyzed_events")
            db.execute("DELETE FROM alerts")
