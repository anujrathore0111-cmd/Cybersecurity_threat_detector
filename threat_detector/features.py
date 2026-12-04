"""Feature engineering & raw log parsing aligned with the project proposal."""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime
from typing import Any


# Core features specified in Section 4 (Step 3 - Feature Engineering) of the proposal,
# plus supporting engineered attributes for robust classification and anomaly scoring.
PROPOSAL_CORE_FEATURES = [
    "connection_frequency",
    "packet_count",
    "bytes_transferred",
    "failed_login_rate",
    "request_frequency",
    "connection_duration",
]

ENGINEERED_FEATURES = PROPOSAL_CORE_FEATURES + [
    "bytes_per_packet",
    "failed_login_count",
    "unique_dst_ports",
    "is_privileged_port",
    "off_hours_activity",
]

CATEGORICAL_FEATURES = ["protocol", "service", "auth_status"]

PRIVILEGED_OR_SENSITIVE_PORTS = {20, 21, 22, 23, 25, 53, 80, 135, 139, 443, 445, 1433, 3306, 3389, 4444, 5900}


def _to_float(value: Any, default: float | None = None) -> float | None:
    if value is None:
        return default
    text = str(value).strip()
    if text == "" or text.lower() in {"nan", "none", "null", "na", "-"}:
        return default
    try:
        val = float(text)
        if val != val or val in (float("inf"), float("-inf")):
            return default
        return val
    except ValueError:
        return default


def _extract_hour(timestamp_val: Any) -> int | None:
    if not timestamp_val:
        return None
    text = str(timestamp_val).strip()
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            return datetime.strptime(text[:19], fmt).hour
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).hour
    except ValueError:
        return None


# Flexible column alias mapping so external public datasets (NSL-KDD, CICIDS, custom logs)
# map cleanly into the unified feature space.
COLUMN_ALIASES: dict[str, list[str]] = {
    "timestamp": ["timestamp", "time", "date_time", "event_time", "created_at"],
    "source_ip": ["source_ip", "src_ip", "srcip", "ip", "client_ip", "remote_ip"],
    "username": ["username", "user", "account", "user_name"],
    "protocol": ["protocol", "protocol_type", "proto"],
    "service": ["service", "app_protocol", "dst_service"],
    "dst_port": ["dst_port", "dport", "destination_port", "port"],
    "auth_status": ["auth_status", "status", "flag", "action", "result"],
    "connection_frequency": ["connection_frequency", "count", "conn_freq", "flow_iat_mean", "connections_per_min"],
    "packet_count": ["packet_count", "packets", "tot_fwd_pkts", "total_packets", "spkts"],
    "bytes_transferred": ["bytes_transferred", "src_bytes", "bytes", "total_bytes", "sbytes"],
    "failed_login_rate": ["failed_login_rate", "serror_rate", "fail_rate", "failed_ratio"],
    "request_frequency": ["request_frequency", "req_freq", "srv_count", "flow_pkts_s", "requests_per_sec"],
    "connection_duration": ["connection_duration", "duration", "flow_duration", "dur"],
    "unique_dst_ports": ["unique_dst_ports", "unique_ports", "dst_host_count"],
    "failed_login_count": ["failed_login_count", "num_failed_logins", "failed_logins"],
    "attack_category": ["attack_category", "attack_cat", "category", "attack_type", "class"],
    "label": ["label", "is_attack", "target", "malicious", "class_label"],
}


def normalize_record_keys(raw_row: dict[str, Any]) -> dict[str, Any]:
    """Normalize arbitrary CSV column names onto standard proposal field names."""
    lowered = {str(k).strip().lower().replace(" ", "_"): v for k, v in raw_row.items() if k is not None}
    normalized: dict[str, Any] = {}
    for canonical, aliases in COLUMN_ALIASES.items():
        for alias in aliases:
            if alias in lowered:
                normalized[canonical] = lowered[alias]
                break

    # Support datasets that split src/dst bytes or fwd/bwd packets
    if "bytes_transferred" not in normalized:
        sb = _to_float(lowered.get("src_bytes"), 0.0) or 0.0
        db = _to_float(lowered.get("dst_bytes"), 0.0) or 0.0
        if "src_bytes" in lowered or "dst_bytes" in lowered:
            normalized["bytes_transferred"] = sb + db
    if "packet_count" not in normalized and ("tot_fwd_pkts" in lowered or "tot_bwd_pkts" in lowered):
        fp = _to_float(lowered.get("tot_fwd_pkts"), 0.0) or 0.0
        bp = _to_float(lowered.get("tot_bwd_pkts"), 0.0) or 0.0
        normalized["packet_count"] = fp + bp

    # Carry forward any extra numeric columns not already mapped
    for k, v in lowered.items():
        if k not in normalized:
            normalized.setdefault(k, v)
    return normalized


def engineer_features(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Compute engineered security & traffic features for every normalized record."""
    ip_counts: dict[str, int] = defaultdict(int)
    ip_ports: dict[str, set[int]] = defaultdict(set)
    ip_failed: dict[str, int] = defaultdict(int)

    normalized_rows = [normalize_record_keys(r) for r in records]
    for row in normalized_rows:
        ip = str(row.get("source_ip") or "-").strip()
        ip_counts[ip] += 1
        port = _to_float(row.get("dst_port"))
        if port is not None:
            ip_ports[ip].add(int(port))
        status_text = str(row.get("auth_status") or "").upper()
        if any(tok in status_text for tok in ("FAIL", "REJECT", "DENY", "DROP", "INVALID")):
            ip_failed[ip] += 1

    engineered: list[dict[str, Any]] = []
    for row in normalized_rows:
        out = dict(row)
        ip = str(out.get("source_ip") or "-").strip()
        total_ip_events = max(ip_counts[ip], 1)

        pkt = _to_float(out.get("packet_count"))
        byt = _to_float(out.get("bytes_transferred"))
        dur = _to_float(out.get("connection_duration"))
        conn_freq = _to_float(out.get("connection_frequency"))
        req_freq = _to_float(out.get("request_frequency"))
        fail_rate = _to_float(out.get("failed_login_rate"))
        fail_cnt = _to_float(out.get("failed_login_count"))
        uniq_ports = _to_float(out.get("unique_dst_ports"))
        port = _to_float(out.get("dst_port"), 0.0) or 0.0

        if conn_freq is None:
            conn_freq = float(total_ip_events)
        if req_freq is None and pkt is not None and dur is not None:
            req_freq = round(pkt / max(dur, 0.25), 3)
        if fail_cnt is None:
            fail_cnt = float(ip_failed[ip])
        if fail_rate is None:
            fail_rate = round(ip_failed[ip] / total_ip_events, 3) if ip != "-" else 0.0
        if uniq_ports is None:
            uniq_ports = float(max(len(ip_ports[ip]), 1))

        # Derived metrics
        bytes_per_packet = None
        if byt is not None and pkt is not None:
            bytes_per_packet = round(byt / max(pkt, 1.0), 3)

        hour = _extract_hour(out.get("timestamp"))
        off_hours = 1.0 if (hour is not None and (hour < 6 or hour >= 22)) else 0.0
        priv_port = 1.0 if int(port) in PRIVILEGED_OR_SENSITIVE_PORTS else 0.0

        out["connection_frequency"] = conn_freq
        out["packet_count"] = pkt
        out["bytes_transferred"] = byt
        out["failed_login_rate"] = fail_rate
        out["request_frequency"] = req_freq
        out["connection_duration"] = dur
        out["bytes_per_packet"] = bytes_per_packet
        out["failed_login_count"] = fail_cnt
        out["unique_dst_ports"] = uniq_ports
        out["is_privileged_port"] = priv_port
        out["off_hours_activity"] = off_hours
        engineered.append(out)
    return engineered


LOG_KV_RE = re.compile(r"(\w+)=([^\s]+)")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}\b")
SSH_FAIL_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)", re.IGNORECASE)
SSH_OK_RE = re.compile(r"Accepted \S+ for (\S+) from (\S+)", re.IGNORECASE)


def parse_raw_log_lines(lines: list[str]) -> list[dict[str, Any]]:
    """Parse raw text logs (key=value, SSH auth logs, firewall logs) into structured event dicts."""
    parsed: list[dict[str, Any]] = []
    ip_seen: dict[str, int] = defaultdict(int)
    ip_failed: dict[str, int] = defaultdict(int)
    ip_ports: dict[str, set[int]] = defaultdict(set)

    intermediate: list[dict[str, Any]] = []
    for line in lines:
        text = line.strip()
        if not text:
            continue
        kv = {k.lower(): v for k, v in LOG_KV_RE.findall(text)}
        ts_match = TS_RE.search(text)
        timestamp = ts_match.group(0).replace(" ", "T") if ts_match else ""

        src_ip = kv.get("src") or kv.get("src_ip") or kv.get("ip") or ""
        if not src_ip:
            ip_m = IP_RE.search(text)
            src_ip = ip_m.group(0) if ip_m else "-"

        username = kv.get("user") or kv.get("username") or "-"
        proto = (kv.get("proto") or kv.get("protocol") or "TCP").upper()
        service = kv.get("service") or ("ssh" if "ssh" in text.lower() else "http" if "http" in text.lower() else "system")
        port = int(_to_float(kv.get("port") or kv.get("dport"), 0.0) or 0)
        packets = _to_float(kv.get("packets"), 10.0) or 10.0
        nbytes = _to_float(kv.get("bytes"), 1200.0) or 1200.0
        duration = _to_float(kv.get("duration"), 0.5) or 0.5

        upper = text.upper()
        ssh_fail = SSH_FAIL_RE.search(text)
        ssh_ok = SSH_OK_RE.search(text)
        if ssh_fail:
            username, src_ip = ssh_fail.group(1), ssh_fail.group(2)
            auth_status = "FAILED"
            service, proto, port = "ssh", "SSH", 22
        elif ssh_ok:
            username, src_ip = ssh_ok.group(1), ssh_ok.group(2)
            auth_status = "SUCCESS"
            service, proto, port = "ssh", "SSH", 22
        elif any(tok in upper for tok in ("FAILED", "INVALID", "UNAUTHORIZED", "DENIED")):
            auth_status = "FAILED"
        elif "REJECT" in upper:
            auth_status = "REJECTED"
        elif "DROP" in upper or "FLOOD" in upper:
            auth_status = "DROPPED"
        elif "ANOMAL" in upper:
            auth_status = "ANOMALY"
        else:
            auth_status = "SUCCESS"

        ip_seen[src_ip] += 1
        if auth_status in {"FAILED", "REJECTED", "DROPPED"}:
            ip_failed[src_ip] += 1
        if port > 0:
            ip_ports[src_ip].add(port)

        intermediate.append(
            {
                "timestamp": timestamp,
                "source_ip": src_ip,
                "username": username,
                "protocol": proto,
                "service": service,
                "dst_port": port,
                "auth_status": auth_status,
                "packet_count": packets,
                "bytes_transferred": nbytes,
                "connection_duration": duration,
                "raw_line": text,
            }
        )

    for rec in intermediate:
        ip = rec["source_ip"]
        cnt = ip_seen[ip]
        fails = ip_failed[ip]
        # Aggregate per-source burst frequency so burst attacks in raw logs surface clearly
        rec["connection_frequency"] = float(cnt * 3) if cnt > 3 else float(cnt)
        rec["failed_login_count"] = float(fails)
        rec["failed_login_rate"] = round(fails / max(cnt, 1), 3)
        rec["request_frequency"] = round((rec["packet_count"] / max(rec["connection_duration"], 0.15)) + (cnt * 1.5), 2)
        rec["unique_dst_ports"] = float(max(len(ip_ports[ip]), 1))
        parsed.append(rec)

    return parsed
