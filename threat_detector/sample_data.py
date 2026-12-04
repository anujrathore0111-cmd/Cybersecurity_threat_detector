"""Realistic cybersecurity network traffic & security-log dataset generator."""

from __future__ import annotations

import csv
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


ATTACK_PROFILES = {
    "Normal": {
        "weight": 0.62,
        "protocols": ["TCP", "UDP", "HTTPS", "SSH"],
        "services": ["http", "https", "dns", "ssh", "smtp"],
        "ports": [80, 443, 53, 22, 25, 8080],
        "conn_freq": (1, 24),
        "pkt_count": (6, 550),
        "bytes_range": (300, 550000),
        "failed_rate": (0.0, 0.12),
        "req_freq": (0.2, 42.0),
        "duration": (0.3, 45.0),
        "unique_ports": (1, 4),
        "failed_count": (0, 2),
        "status": "SUCCESS",
    },
    "Brute Force": {
        "weight": 0.14,
        "protocols": ["TCP", "SSH", "HTTPS"],
        "services": ["ssh", "rdp", "http-auth", "ftp"],
        "ports": [22, 3389, 21, 443],
        "conn_freq": (20, 120),
        "pkt_count": (20, 190),
        "bytes_range": (1600, 18000),
        "failed_rate": (0.45, 0.99),
        "req_freq": (14.0, 75.0),
        "duration": (0.1, 5.5),
        "unique_ports": (1, 3),
        "failed_count": (5, 45),
        "status": "FAILED",
    },
    "Anomalous Traffic": {
        "weight": 0.10,
        "protocols": ["TCP", "UDP", "ICMP"],
        "services": ["custom", "irc", "unknown", "https"],
        "ports": [4444, 8443, 9001, 1337, 443],
        "conn_freq": (18, 95),
        "pkt_count": (140, 950),
        "bytes_range": (120000, 1200000),
        "failed_rate": (0.02, 0.35),
        "req_freq": (12.0, 65.0),
        "duration": (18.0, 240.0),
        "unique_ports": (2, 12),
        "failed_count": (0, 8),
        "status": "ANOMALY",
    },
    "Port Scan": {
        "weight": 0.08,
        "protocols": ["TCP", "UDP"],
        "services": ["probe", "ssh", "telnet", "smb"],
        "ports": [21, 22, 23, 25, 80, 135, 445, 3389],
        "conn_freq": (32, 220),
        "pkt_count": (30, 260),
        "bytes_range": (1000, 12000),
        "failed_rate": (0.15, 0.65),
        "req_freq": (22.0, 140.0),
        "duration": (0.05, 2.5),
        "unique_ports": (7, 64),
        "failed_count": (1, 14),
        "status": "REJECTED",
    },
    "DDoS Flood": {
        "weight": 0.06,
        "protocols": ["UDP", "TCP", "ICMP"],
        "services": ["http", "dns", "ntp"],
        "ports": [80, 443, 53, 123],
        "conn_freq": (65, 350),
        "pkt_count": (380, 2800),
        "bytes_range": (180000, 2400000),
        "failed_rate": (0.05, 0.45),
        "req_freq": (55.0, 320.0),
        "duration": (0.2, 10.0),
        "unique_ports": (1, 5),
        "failed_count": (0, 6),
        "status": "DROPPED",
    },
}

NORMAL_IPS = ["192.168.1.15", "192.168.1.24", "192.168.1.42", "10.0.0.18", "10.0.0.35"]
ATTACK_IPS = ["185.220.101.45", "45.155.205.91", "91.240.118.172", "103.75.201.4", "172.16.88.204"]
USERS = ["devesh", "anuj", "ayush", "service_api", "admin", "root", "guest"]


def generate_records(
    n_rows: int = 1200,
    seed: int = 42,
    inject_dirty: bool = True,
    include_labels: bool = True,
) -> list[dict[str, Any]]:
    """Generate synthetic network and security-log records aligned with the proposal."""
    rng = random.Random(seed)
    categories = list(ATTACK_PROFILES.keys())
    weights = [ATTACK_PROFILES[c]["weight"] for c in categories]
    base_time = datetime(2026, 12, 1, 8, 0, 0, tzinfo=timezone.utc)

    rows: list[dict[str, Any]] = []
    for i in range(n_rows):
        cat = rng.choices(categories, weights=weights, k=1)[0]
        prof = ATTACK_PROFILES[cat]
        is_attack = cat != "Normal"
        ts = base_time + timedelta(seconds=i * rng.randint(2, 12))
        if is_attack and rng.random() < 0.45:
            ts = ts.replace(hour=rng.choice([1, 2, 3, 23]))
        elif not is_attack and rng.random() < 0.14:
            ts = ts.replace(hour=rng.choice([1, 2, 3, 23]))

        conn_freq = round(rng.uniform(*prof["conn_freq"]), 2)
        pkt_count = int(rng.randint(*prof["pkt_count"]))
        bytes_tx = int(rng.randint(*prof["bytes_range"]))
        failed_rate = round(rng.uniform(*prof["failed_rate"]), 3)
        req_freq = round(rng.uniform(*prof["req_freq"]), 2)
        duration = round(rng.uniform(*prof["duration"]), 2)
        unique_ports = int(rng.randint(*prof["unique_ports"]))
        failed_count = int(rng.randint(*prof["failed_count"]))
        auth_status = prof["status"]
        dst_port = rng.choice(prof["ports"])
        service = rng.choice(prof["services"])

        # Inject realistic gray-zone traffic overlap so benign spikes and
        # low-and-slow attacks genuinely overlap like real enterprise telemetry.
        if (not is_attack and rng.random() < 0.14) or (is_attack and rng.random() < 0.18):
            conn_freq = round(rng.uniform(12.0, 42.0), 2)
            pkt_count = int(rng.randint(35, 320))
            bytes_tx = int(rng.randint(6000, 280000))
            failed_rate = round(rng.uniform(0.06, 0.58), 3)
            failed_count = int(rng.randint(1, 7))
            req_freq = round(rng.uniform(8.0, 34.0), 2)
            duration = round(rng.uniform(0.4, 16.0), 2)
            unique_ports = int(rng.randint(1, 5))
            dst_port = rng.choice([80, 443, 22, 53])
            service = rng.choice(["http", "https", "dns", "ssh"])
            auth_status = rng.choice(["SUCCESS", "FAILED", "REJECTED"])

        row: dict[str, Any] = {
            "timestamp": ts.isoformat(timespec="seconds"),
            "source_ip": rng.choice(ATTACK_IPS if is_attack else NORMAL_IPS),
            "username": rng.choice(["admin", "root", "guest"] if cat == "Brute Force" else USERS),
            "protocol": rng.choice(prof["protocols"]),
            "service": service,
            "dst_port": dst_port,
            "auth_status": auth_status,
            "connection_frequency": conn_freq,
            "packet_count": pkt_count,
            "bytes_transferred": bytes_tx,
            "failed_login_rate": failed_rate,
            "request_frequency": req_freq,
            "connection_duration": duration,
            "unique_dst_ports": unique_ports,
            "failed_login_count": failed_count,
        }
        if include_labels:
            row["attack_category"] = cat
            row["label"] = 1 if is_attack else 0
        rows.append(row)

    if inject_dirty and len(rows) >= 40:
        # Inject realistic missing values and duplicate records so preprocessing shows measurable cleaning.
        for idx in rng.sample(range(len(rows)), k=max(8, len(rows) // 45)):
            field = rng.choice(["bytes_transferred", "connection_duration", "protocol", "failed_login_rate", "username"])
            rows[idx][field] = ""
        for idx in rng.sample(range(len(rows)), k=max(5, len(rows) // 60)):
            rows.append(dict(rows[idx]))
        rng.shuffle(rows)

    return rows


def generate_raw_security_log_lines(seed: int = 99) -> list[str]:
    """Generate realistic auth/firewall text logs for raw log parsing demonstrations."""
    rng = random.Random(seed)
    lines: list[str] = []
    start = datetime(2026, 12, 4, 9, 10, 0)

    # Normal logins & HTTP requests
    for i in range(18):
        t = (start + timedelta(seconds=i * 15)).strftime("%Y-%m-%d %H:%M:%S")
        ip = rng.choice(NORMAL_IPS)
        user = rng.choice(["devesh", "anuj", "ayush"])
        lines.append(f"{t} AUTH SUCCESS user={user} src={ip} proto=SSH port=22 bytes={rng.randint(1200, 6400)} duration={rng.uniform(1.2, 12.5):.2f}")
        lines.append(f"{t} NET ALLOW src={ip} proto=HTTPS service=https port=443 packets={rng.randint(12, 60)} bytes={rng.randint(2500, 28000)} duration={rng.uniform(0.4, 5.5):.2f}")

    # Brute force burst from external IP
    attacker = "185.220.101.45"
    for i in range(16):
        t = (start + timedelta(minutes=5, seconds=i * 2)).strftime("%Y-%m-%d %H:%M:%S")
        lines.append(f"{t} AUTH FAILED user=admin src={attacker} proto=SSH port=22 bytes=1420 packets=14 duration=0.35")

    # Port scan burst from external IP
    scanner = "91.240.118.172"
    for idx, port in enumerate([21, 22, 23, 25, 80, 135, 139, 443, 445, 1433, 3306, 3389, 5900, 8080]):
        t = (start + timedelta(minutes=6, seconds=idx)).strftime("%Y-%m-%d %H:%M:%S")
        lines.append(f"{t} NET REJECTED src={scanner} proto=TCP service=probe port={port} packets=8 bytes=640 duration=0.08")

    # Anomalous high-byte outbound transfer
    for i in range(6):
        t = (start + timedelta(minutes=8, seconds=i * 4)).strftime("%Y-%m-%d %H:%M:%S")
        lines.append(f"{t} NET ANOMALY src=45.155.205.91 proto=TCP service=custom port=4444 packets=640 bytes=485000 duration=68.0")

    return lines


def ensure_sample_datasets(target_dir: Path) -> dict[str, Path]:
    """Create ready-to-use sample CSV and raw log files in target_dir if missing."""
    target_dir = Path(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)

    train_path = target_dir / "cybersecurity_network_logs.csv"
    if not train_path.exists():
        records = generate_records(n_rows=1200, seed=42, inject_dirty=True, include_labels=True)
        write_csv(train_path, records)

    unseen_path = target_dir / "unseen_network_scan.csv"
    if not unseen_path.exists():
        records = generate_records(n_rows=180, seed=777, inject_dirty=False, include_labels=False)
        write_csv(unseen_path, records)

    raw_log_path = target_dir / "sample_security.log"
    if not raw_log_path.exists():
        raw_log_path.write_text("\n".join(generate_raw_security_log_lines()) + "\n", encoding="utf-8")

    return {
        "training_csv": train_path,
        "unseen_csv": unseen_path,
        "raw_log": raw_log_path,
    }


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        return
    fieldnames = list(rows[0].keys())
    with Path(path).open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
