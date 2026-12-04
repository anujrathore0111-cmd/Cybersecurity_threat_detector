"""Cross-platform live device activity & network monitor using psutil + optional log tailing."""

from __future__ import annotations

import getpass
import ipaddress
import platform
import socket
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any

import psutil

from threat_detector.features import parse_raw_log_lines
from threat_detector.storage import utc_now_iso


PORT_LABELS = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    123: "NTP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "Postgres",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}


def port_service_label(port: int) -> str:
    svc = PORT_LABELS.get(port)
    return f"{port} ({svc})" if svc else str(port)


def label_hostname(host: str) -> str:
    low = host.lower()
    hints = [
        ("1e100.net", "Google / YouTube"),
        ("googlevideo.com", "YouTube Video CDN"),
        ("youtube.com", "YouTube"),
        ("microsoft.com", "Microsoft"),
        ("msn.com", "Microsoft"),
        ("azure", "Microsoft Azure"),
        ("trafficmanager.net", "Azure / Microsoft"),
        ("github", "GitHub"),
        ("cloudfront.net", "AWS CloudFront"),
        ("amazonaws.com", "Amazon AWS"),
        ("cloudflare", "Cloudflare"),
        ("akamai", "Akamai CDN"),
        ("fbcdn.net", "Meta / Instagram"),
        ("whatsapp", "WhatsApp"),
    ]
    for pattern, tag in hints:
        if pattern in low:
            return f"{host} ({tag})"
    return host


class LiveActivitySampler:
    """Samples live cross-platform network connections, I/O deltas, and optional log tailing."""

    def __init__(self):
        try:
            self._last_io = psutil.net_io_counters()
        except (psutil.AccessDenied, PermissionError, OSError, RuntimeError):
            self._last_io = None
        self._last_time = time.monotonic()
        self._watched_log: Path | None = None
        self._log_offset: int = 0
        self._pending_demo_records: list[dict[str, Any]] = []
        self._dns_cache: dict[str, str] = {}
        self._dns_pending: set[str] = set()
        self._dns_lock = threading.Lock()
        self._dns_pool = ThreadPoolExecutor(max_workers=3, thread_name_prefix="rdns")
        self._seen_flows: dict[tuple[str, str, int], dict[str, Any]] = {}

    def _resolve_host_async(self, ip: str) -> str:
        with self._dns_lock:
            cached = self._dns_cache.get(ip)
        if cached is not None:
            return cached

        try:
            addr = ipaddress.ip_address(ip)
            if addr.is_loopback:
                res = "Localhost"
            elif addr.is_private or addr.is_link_local:
                res = "LAN / Private"
            else:
                res = ""
            if res:
                with self._dns_lock:
                    self._dns_cache[ip] = res
                return res
        except ValueError:
            return "-"

        with self._dns_lock:
            if ip in self._dns_pending or len(self._dns_cache) > 400:
                return "Resolving..."
            self._dns_pending.add(ip)

        def _lookup():
            try:
                host, _, _ = socket.gethostbyaddr(ip)
                resolved = label_hostname(host) if host else "External IP"
            except Exception:
                resolved = "External IP"
            with self._dns_lock:
                self._dns_cache[ip] = resolved
                self._dns_pending.discard(ip)

        self._dns_pool.submit(_lookup)
        return "Resolving..."

    def set_watched_log(self, log_path: Path | None) -> None:
        if log_path is None:
            self._watched_log = None
            self._log_offset = 0
            return
        p = Path(log_path)
        self._watched_log = p
        self._log_offset = p.stat().st_size if p.exists() else 0

    def queue_demo_attack(self, attack_type: str) -> None:
        """Queue a safe in-memory simulated attack burst for live demonstration."""
        now = utc_now_iso()
        presets = {
            "Brute Force": {
                "timestamp": now,
                "source_ip": "185.220.101.45",
                "username": "admin",
                "protocol": "SSH",
                "service": "ssh",
                "dst_port": 22,
                "auth_status": "FAILED",
                "connection_frequency": 64.0,
                "packet_count": 96,
                "bytes_transferred": 6800,
                "failed_login_rate": 0.94,
                "request_frequency": 42.0,
                "connection_duration": 1.4,
                "unique_dst_ports": 1,
                "failed_login_count": 28,
            },
            "Port Scan": {
                "timestamp": now,
                "source_ip": "91.240.118.172",
                "username": "-",
                "protocol": "TCP",
                "service": "probe",
                "dst_port": 445,
                "auth_status": "REJECTED",
                "connection_frequency": 145.0,
                "packet_count": 180,
                "bytes_transferred": 4200,
                "failed_login_rate": 0.42,
                "request_frequency": 95.0,
                "connection_duration": 0.3,
                "unique_dst_ports": 38,
                "failed_login_count": 6,
            },
            "DDoS Flood": {
                "timestamp": now,
                "source_ip": "103.75.201.4",
                "username": "-",
                "protocol": "UDP",
                "service": "http",
                "dst_port": 80,
                "auth_status": "DROPPED",
                "connection_frequency": 240.0,
                "packet_count": 1850,
                "bytes_transferred": 1420000,
                "failed_login_rate": 0.22,
                "request_frequency": 210.0,
                "connection_duration": 2.1,
                "unique_dst_ports": 2,
                "failed_login_count": 2,
            },
            "Anomalous Traffic": {
                "timestamp": now,
                "source_ip": "45.155.205.91",
                "username": getpass.getuser(),
                "protocol": "TCP",
                "service": "custom",
                "dst_port": 4444,
                "auth_status": "ANOMALY",
                "connection_frequency": 52.0,
                "packet_count": 680,
                "bytes_transferred": 640000,
                "failed_login_rate": 0.15,
                "request_frequency": 36.0,
                "connection_duration": 120.0,
                "unique_dst_ports": 7,
                "failed_login_count": 3,
            },
        }
        if attack_type in presets:
            self._pending_demo_records.append(presets[attack_type])

    def _read_new_log_records(self) -> list[dict[str, Any]]:
        if not self._watched_log or not self._watched_log.exists():
            return []
        try:
            size = self._watched_log.stat().st_size
            if size < self._log_offset:
                self._log_offset = 0
            if size == self._log_offset:
                return []
            with self._watched_log.open("r", encoding="utf-8", errors="replace") as handle:
                handle.seek(self._log_offset)
                chunk = handle.read()
                self._log_offset = handle.tell()
            lines = [ln for ln in chunk.splitlines() if ln.strip()]
            return parse_raw_log_lines(lines) if lines else []
        except OSError:
            return []

    def sample(self) -> dict[str, Any]:
        """Collect system telemetry, active socket groups, log events, and demo bursts."""
        now_mono = time.monotonic()
        elapsed = max(now_mono - self._last_time, 0.5)
        try:
            io_now = psutil.net_io_counters()
        except (psutil.AccessDenied, PermissionError, OSError, RuntimeError):
            io_now = None
        if io_now is not None and self._last_io is not None:
            bytes_delta = max(0, (io_now.bytes_sent - self._last_io.bytes_sent) + (io_now.bytes_recv - self._last_io.bytes_recv))
            pkts_delta = max(0, (io_now.packets_sent - self._last_io.packets_sent) + (io_now.packets_recv - self._last_io.packets_recv))
        else:
            bytes_delta = 0
            pkts_delta = 0
        self._last_io = io_now
        self._last_time = now_mono

        cpu_pct = psutil.cpu_percent(interval=None)
        mem_pct = psutil.virtual_memory().percent

        ip_conns: dict[str, int] = defaultdict(int)
        ip_ports: dict[str, set[int]] = defaultdict(set)
        ip_procs: dict[str, str] = {}
        proc_names: dict[int, str] = {}
        connection_rows: list[dict[str, Any]] = []
        access_limited = False

        ts = utc_now_iso()
        local_clock = datetime.now().strftime("%H:%M:%S")
        current_flow_keys: dict[tuple[str, str, int], tuple[str, Any]] = {}

        try:
            conns = psutil.net_connections(kind="inet")
            for conn in conns:
                if not conn.raddr:
                    continue
                rip = conn.raddr.ip
                rport = int(conn.raddr.port)
                pid = conn.pid
                proc_label = "-"
                if pid:
                    if pid not in proc_names:
                        try:
                            proc_names[pid] = psutil.Process(pid).name()
                        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                            proc_names[pid] = f"PID {pid}"
                    proc_label = proc_names[pid]
                    ip_procs.setdefault(rip, proc_label)
                ip_conns[rip] += 1
                ip_ports[rip].add(rport)
                fkey = (proc_label, rip, rport)
                current_flow_keys[fkey] = (conn.status, pid or "-")
        except (psutil.AccessDenied, PermissionError, OSError, RuntimeError):
            access_limited = True

        # Update persistent access log: preserve original Accessed At time per (app, remote_ip, port)
        for fkey, (sock_status, pid_val) in current_flow_keys.items():
            proc_label, rip, rport = fkey
            if fkey not in self._seen_flows:
                self._seen_flows[fkey] = {
                    "time": local_clock,
                    "first_mono": now_mono,
                    "last_mono": now_mono,
                    "process": proc_label,
                    "remote_ip": rip,
                    "host": self._resolve_host_async(rip),
                    "remote_port": port_service_label(rport),
                    "status": sock_status,
                    "pid": pid_val,
                }
            else:
                entry = self._seen_flows[fkey]
                entry["last_mono"] = now_mono
                entry["host"] = self._resolve_host_async(rip)
                entry["status"] = sock_status
                entry["pid"] = pid_val

        for fkey, entry in self._seen_flows.items():
            if fkey not in current_flow_keys:
                entry["status"] = "Closed"

        # Trim oldest closed entries if history grows past 80
        if len(self._seen_flows) > 80:
            ordered_keys = sorted(self._seen_flows.keys(), key=lambda k: self._seen_flows[k]["last_mono"], reverse=True)
            for old_k in ordered_keys[80:]:
                if old_k not in current_flow_keys:
                    del self._seen_flows[old_k]

        ordered_flows = sorted(self._seen_flows.values(), key=lambda e: e["first_mono"], reverse=True)[:60]
        for entry in ordered_flows:
            dur_sec = max(0, int(entry["last_mono"] - entry["first_mono"]))
            dur_str = f"{dur_sec}s" if dur_sec < 60 else f"{dur_sec // 60}m {dur_sec % 60}s"
            connection_rows.append(
                {
                    "time": entry["time"],
                    "duration": dur_str,
                    "remote_ip": entry["remote_ip"],
                    "host": entry["host"],
                    "remote_port": entry["remote_port"],
                    "status": entry["status"],
                    "pid": entry["pid"],
                    "process": entry["process"],
                }
            )

        records: list[dict[str, Any]] = []
        current_user = getpass.getuser()

        if ip_conns:
            total_remote = max(sum(ip_conns.values()), 1)
            for rip, cnt in list(ip_conns.items())[:60]:
                share = cnt / total_remote
                ports = ip_ports[rip]
                sample_port = next(iter(ports), 443)
                # Cap per-flow sample bytes/packets to realistic per-tick HTTPS baseline unless socket count itself spikes
                flow_bytes = min(90000, max(120, int(bytes_delta * share)))
                flow_pkts = min(110, max(1, int(pkts_delta * share)))
                records.append(
                    {
                        "timestamp": ts,
                        "source_ip": rip,
                        "username": ip_procs.get(rip) or current_user,
                        "protocol": "HTTPS" if sample_port == 443 else "TCP",
                        "service": "https" if sample_port == 443 else "ssh" if sample_port == 22 else "http",
                        "dst_port": sample_port,
                        "auth_status": "SUCCESS",
                        "connection_frequency": float(cnt),
                        "packet_count": flow_pkts,
                        "bytes_transferred": flow_bytes,
                        "failed_login_rate": 0.0,
                        "request_frequency": round(cnt / elapsed, 2),
                        "connection_duration": round(elapsed, 2),
                        "unique_dst_ports": float(len(ports)),
                        "failed_login_count": 0.0,
                    }
                )
        else:
            # Fallback aggregate network flow record when socket enumeration is restricted or idle
            records.append(
                {
                    "timestamp": ts,
                    "source_ip": "127.0.0.1",
                    "username": current_user,
                    "protocol": "TCP",
                    "service": "http",
                    "dst_port": 443,
                    "auth_status": "SUCCESS",
                    "connection_frequency": float(max(1, min(12, pkts_delta // 25 + 1))),
                    "packet_count": max(4, int(pkts_delta)),
                    "bytes_transferred": max(320, int(bytes_delta)),
                    "failed_login_rate": 0.0,
                    "request_frequency": round(max(0.4, pkts_delta / elapsed / 10.0), 2),
                    "connection_duration": round(elapsed, 2),
                    "unique_dst_ports": 1.0,
                    "failed_login_count": 0.0,
                }
            )

        records.extend(self._read_new_log_records())
        if self._pending_demo_records:
            records.extend(self._pending_demo_records)
            self._pending_demo_records.clear()

        active_apps = sorted(set(ip_procs.values()))[:8]
        return {
            "local_time": local_clock,
            "platform": f"{platform.system()} {platform.release()}",
            "hostname": platform.node(),
            "cpu_percent": cpu_pct,
            "memory_percent": mem_pct,
            "bytes_per_sec": round(bytes_delta / elapsed, 1),
            "packets_per_sec": round(pkts_delta / elapsed, 1),
            "active_remote_ips": len(ip_conns),
            "active_connections": len(current_flow_keys),
            "active_apps": active_apps,
            "access_limited": access_limited,
            "connections": connection_rows,
            "records": records,
        }
