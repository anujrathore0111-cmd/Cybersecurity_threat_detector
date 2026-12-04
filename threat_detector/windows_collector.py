"""Windows Security/System/Defender event log and USB PnP collector (cross-platform safe)."""

from __future__ import annotations

import base64
import json
import os
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from threat_detector.storage import utc_now_iso


CHANNELS = [
    "Security",
    "System",
    "Microsoft-Windows-Windows Defender/Operational",
]

COLLECT_PS = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$state = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__CURSOR_B64__')) | ConvertFrom-Json
$channels = @('Security', 'System', 'Microsoft-Windows-Windows Defender/Operational')
$results = @()
foreach ($channel in $channels) {
    $cursor = 0L
    if ($state.PSObject.Properties[$channel]) { $cursor = [long]$state.$channel }
    $result = @{ channel=$channel; cursor=$cursor; status='connected'; detail='Connected'; events=@() }
    try {
        $log = Get-WinEvent -ListLog $channel -ErrorAction Stop
        if (-not $log.IsEnabled) { throw 'Channel disabled in Windows.' }
        $latest = $null
        try { $latest = Get-WinEvent -LogName $channel -MaxEvents 1 -ErrorAction Stop }
        catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
        if ($latest -and $latest.RecordId -lt $cursor) { $cursor = 0L }
        if ($cursor -gt 0) { $position = "EventRecordID > $cursor" }
        else { $position = 'TimeCreated[timediff(@SystemTime) <= 900000]' }
        $selection = switch ($channel) {
            'Security' { '(EventID=4624 or EventID=4625 or EventID=4634 or EventID=4647 or EventID=4800 or EventID=4801 or EventID=1102 or EventID=4720)' }
            'System' { '(EventID=7045 or Level=1 or Level=2)' }
            default { '(EventID=1116 or EventID=1117 or EventID=5001 or EventID=5007)' }
        }
        $batch = @()
        try {
            $batch = @(Get-WinEvent -LogName $channel -FilterXPath "*[System[($position) and $selection]]" -Oldest -MaxEvents 200 -ErrorAction Stop)
        } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
        $result.events = @($batch | ForEach-Object {
            $item = $_
            [xml]$xml = $item.ToXml()
            $fields = @{}
            foreach ($entry in $xml.Event.EventData.Data) {
                if ($entry.Name) { $fields[[string]$entry.Name] = [string]$entry.'#text' }
            }
            @{
                record_id=[long]$item.RecordId; event_id=[int]$item.Id
                timestamp=$item.TimeCreated.ToUniversalTime().ToString('o')
                device=[string]$item.MachineName; provider=[string]$item.ProviderName
                level=[int]$item.Level; message=[string]$item.Message; fields=$fields
            }
        })
        if ($batch.Count -gt 0) { $result.cursor = [long]$batch[-1].RecordId }
        elseif ($latest) { $result.cursor = [long]$latest.RecordId }
    } catch {
        $result.status = 'error'
        $result.detail = $_.Exception.Message
    }
    $results += $result
}
@{ sources=$results } | ConvertTo-Json -Depth 8 -Compress
"""

USB_PS = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$devices = @(Get-CimInstance Win32_PnPEntity -ErrorAction Stop | Where-Object { $_.PNPDeviceID -like 'USB\*' -and $_.Present -ne $false } | ForEach-Object {
    @{ id=[string]$_.PNPDeviceID; name=[string]$_.Name; kind=[string]$_.PNPClass }
})
@{ devices=$devices } | ConvertTo-Json -Depth 4 -Compress
"""


def _run_powershell(script: str, timeout: int = 30) -> dict[str, Any]:
    if os.name != "nt":
        raise RuntimeError("Windows Event/USB collection is only available on Windows.")
    executable = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    res = subprocess.run(
        [str(executable), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        creationflags=creation_flags,
    )
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip()[:600] or f"PowerShell exited with code {res.returncode}")
    out = res.stdout.lstrip("\ufeff").strip()
    return json.loads(out) if out else {}


class WindowsTelemetryCollector:
    """Collects Windows Security/System/Defender logs + USB plug/unplug events safely."""

    def __init__(self):
        self._previous_usb: dict[str, dict[str, Any]] | None = None
        self._recent_4625: dict[str, list[datetime]] = {}
        self.source_statuses: dict[str, dict[str, str]] = {
            "Security": {"status": "pending", "detail": "Waiting for first check"},
            "System": {"status": "pending", "detail": "Waiting for first check"},
            "Defender": {"status": "pending", "detail": "Waiting for first check"},
            "USB": {"status": "pending", "detail": "Waiting for first check"},
        }

    def collect(self, cursors: dict[str, int]) -> dict[str, Any]:
        """Poll Windows event logs + USB devices and return normalized records & new cursors."""
        if os.name != "nt":
            for k in self.source_statuses:
                self.source_statuses[k] = {"status": "unavailable", "detail": "Windows-only source (using cross-platform monitor)"}
            return {"records": [], "cursors": cursors, "sources": dict(self.source_statuses), "usb_count": 0}

        records: list[dict[str, Any]] = []
        updated_cursors = dict(cursors)

        # 1. Windows Event Logs (Security, System, Defender)
        try:
            cursor_b64 = base64.b64encode(json.dumps(cursors).encode("utf-8")).decode("ascii")
            payload = _run_powershell(COLLECT_PS.replace("__CURSOR_B64__", cursor_b64), timeout=30)
            for src in payload.get("sources", []):
                ch = src.get("channel", "")
                short_name = "Defender" if "Defender" in ch else ch
                status = src.get("status", "error")
                detail = src.get("detail", "")
                if status == "error" and ("access" in detail.lower() or "privilege" in detail.lower() or "unauthorized" in detail.lower()):
                    detail = "Permission denied — run as Administrator to read Security logs."
                self.source_statuses[short_name] = {"status": status, "detail": detail[:180]}
                if ch:
                    updated_cursors[ch] = int(src.get("cursor", cursors.get(ch, 0)))
                for ev in src.get("events", []):
                    rec = self._convert_event(ch, ev)
                    if rec is not None:
                        records.append(rec)
        except Exception as exc:
            msg = str(exc)[:180]
            for name in ("Security", "System", "Defender"):
                self.source_statuses[name] = {"status": "error", "detail": msg}

        # 2. USB PnP Devices
        usb_count = 0
        try:
            usb_data = _run_powershell(USB_PS, timeout=20)
            devices = usb_data.get("devices", [])
            current = {d["id"]: d for d in devices if d.get("id")}
            usb_count = len(current)
            if self._previous_usb is None:
                self.source_statuses["USB"] = {
                    "status": "connected",
                    "detail": f"{usb_count} USB devices present (baseline set)",
                }
            else:
                ts = utc_now_iso()
                for key in current.keys() - self._previous_usb.keys():
                    dev = current[key]
                    dev_name = dev.get("name") or "Unknown USB Device"
                    records.append(
                        {
                            "timestamp": ts,
                            "source_name": "Windows USB",
                            "source_ip": "LOCAL-USB",
                            "username": dev_name,
                            "protocol": "USB",
                            "attack_category": "USB Connected",
                            "prediction": "Suspicious",
                            "threat_score": 55.0,
                            "alert_level": "Medium",
                            "model_name": "Windows USB Monitor",
                            "anomaly_score": 55.0,
                            "reason": f"USB device connected: {dev_name} ({dev.get('kind') or 'USB'}).",
                            "recommendation": "Verify this USB device is authorized before opening files.",
                            "details": {"device_id": key, "kind": dev.get("kind", "")},
                        }
                    )
                for key in self._previous_usb.keys() - current.keys():
                    dev = self._previous_usb[key]
                    dev_name = dev.get("name") or "Unknown USB Device"
                    records.append(
                        {
                            "timestamp": ts,
                            "source_name": "Windows USB",
                            "source_ip": "LOCAL-USB",
                            "username": dev_name,
                            "protocol": "USB",
                            "attack_category": "USB Disconnected",
                            "prediction": "Normal",
                            "threat_score": 15.0,
                            "alert_level": "Low",
                            "model_name": "Windows USB Monitor",
                            "anomaly_score": 15.0,
                            "reason": f"USB device disconnected: {dev_name}.",
                            "recommendation": "No action required.",
                            "details": {"device_id": key, "kind": dev.get("kind", "")},
                        }
                    )
                self.source_statuses["USB"] = {
                    "status": "connected",
                    "detail": f"{usb_count} USB devices connected",
                }
            self._previous_usb = current
        except Exception as exc:
            self.source_statuses["USB"] = {"status": "error", "detail": str(exc)[:180]}

        return {
            "records": records,
            "cursors": updated_cursors,
            "sources": dict(self.source_statuses),
            "usb_count": usb_count,
        }

    def _convert_event(self, channel: str, ev: dict[str, Any]) -> dict[str, Any] | None:
        event_id = int(ev.get("event_id", 0))
        ts = str(ev.get("timestamp") or utc_now_iso())
        fields = ev.get("fields") or {}
        username = fields.get("TargetUserName") or fields.get("SubjectUserName") or "-"
        src_ip = fields.get("IpAddress") or "-"
        if src_ip in {"-", "::1", "127.0.0.1", ""}:
            src_ip = "LOCAL"

        try:
            ev_dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except ValueError:
            ev_dt = datetime.now(timezone.utc)

        # Security Channel
        if channel == "Security":
            if event_id == 4625:
                key = src_ip if src_ip != "LOCAL" else username
                hist = [t for t in self._recent_4625.get(key, []) if ev_dt - t <= timedelta(minutes=5)]
                hist.append(ev_dt)
                self._recent_4625[key] = hist
                is_brute = len(hist) >= 3
                return {
                    "timestamp": ts,
                    "source_name": "Windows Security",
                    "source_ip": src_ip,
                    "username": username,
                    "protocol": "WIN-4625",
                    "attack_category": "Brute Force (Win 4625)" if is_brute else "Failed Login (Win 4625)",
                    "prediction": "Suspicious",
                    "threat_score": 88.0 if is_brute else 62.0,
                    "alert_level": "High" if is_brute else "Medium",
                    "model_name": "Windows Security Rules",
                    "anomaly_score": 85.0 if is_brute else 55.0,
                    "reason": (
                        f"Windows recorded {len(hist)} failed login attempts within 5 minutes for {key}."
                        if is_brute
                        else f"Windows Security Event 4625: failed login attempt for account '{username}' from {src_ip}."
                    ),
                    "recommendation": "Check whether the login attempt was authorized and verify account/IP activity.",
                    "details": {"event_id": 4625, "record_id": ev.get("record_id"), "logon_type": fields.get("LogonType", "")},
                }

            if event_id == 4624:
                # Ignore noisy SYSTEM/service logons without real user or remote IP unless failures preceded
                key = src_ip if src_ip != "LOCAL" else username
                recent_fails = [t for t in self._recent_4625.get(key, []) if ev_dt - t <= timedelta(minutes=5)]
                if username.endswith("$") or username in {"SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "-"}:
                    return None
                if len(recent_fails) >= 3:
                    return {
                        "timestamp": ts,
                        "source_name": "Windows Security",
                        "source_ip": src_ip,
                        "username": username,
                        "protocol": "WIN-4624",
                        "attack_category": "Login After Failures",
                        "prediction": "Suspicious",
                        "threat_score": 92.0,
                        "alert_level": "Critical",
                        "model_name": "Windows Security Rules",
                        "anomaly_score": 90.0,
                        "reason": f"Successful Windows login (4624) for '{username}' right after {len(recent_fails)} failed attempts.",
                        "recommendation": "Verify immediately that this login was performed by the account owner.",
                        "details": {"event_id": 4624, "record_id": ev.get("record_id")},
                    }
                return {
                    "timestamp": ts,
                    "source_name": "Windows Security",
                    "source_ip": src_ip,
                    "username": username,
                    "protocol": "WIN-4624",
                    "attack_category": "Login Success (4624)",
                    "prediction": "Normal",
                    "threat_score": 12.0,
                    "alert_level": "Low",
                    "model_name": "Windows Security Rules",
                    "anomaly_score": 10.0,
                    "reason": f"Windows login succeeded for '{username}' from {src_ip}.",
                    "recommendation": "No action required.",
                    "details": {"event_id": 4624, "record_id": ev.get("record_id")},
                }

            if event_id in {4634, 4647, 4800, 4801}:
                if username.endswith("$") or username in {"SYSTEM", "-"}:
                    return None
                labels = {4634: "Logoff (4634)", 4647: "User Sign-Out (4647)", 4800: "Workstation Locked (4800)", 4801: "Workstation Unlocked (4801)"}
                return {
                    "timestamp": ts,
                    "source_name": "Windows Security",
                    "source_ip": "LOCAL",
                    "username": username,
                    "protocol": f"WIN-{event_id}",
                    "attack_category": labels[event_id],
                    "prediction": "Normal",
                    "threat_score": 8.0,
                    "alert_level": "Low",
                    "model_name": "Windows Security Rules",
                    "anomaly_score": 8.0,
                    "reason": labels[event_id],
                    "recommendation": "No action required.",
                    "details": {"event_id": event_id, "record_id": ev.get("record_id")},
                }

            if event_id == 1102:
                return {
                    "timestamp": ts,
                    "source_name": "Windows Security",
                    "source_ip": "LOCAL",
                    "username": username,
                    "protocol": "WIN-1102",
                    "attack_category": "Audit Log Cleared",
                    "prediction": "Suspicious",
                    "threat_score": 88.0,
                    "alert_level": "High",
                    "model_name": "Windows Security Rules",
                    "anomaly_score": 88.0,
                    "reason": "Windows Security audit log was cleared (Event 1102).",
                    "recommendation": "Verify whether an authorized administrator cleared the Security log.",
                    "details": {"event_id": 1102, "record_id": ev.get("record_id")},
                }

            if event_id == 4720:
                return {
                    "timestamp": ts,
                    "source_name": "Windows Security",
                    "source_ip": "LOCAL",
                    "username": username,
                    "protocol": "WIN-4720",
                    "attack_category": "New Account Created",
                    "prediction": "Suspicious",
                    "threat_score": 66.0,
                    "alert_level": "High",
                    "model_name": "Windows Security Rules",
                    "anomaly_score": 66.0,
                    "reason": f"New Windows user account '{username}' created (Event 4720).",
                    "recommendation": "Confirm this account creation was expected.",
                    "details": {"event_id": 4720, "record_id": ev.get("record_id")},
                }

        # System Channel
        if channel == "System":
            if event_id == 7045:
                svc_name = fields.get("ServiceName") or "Unknown Service"
                return {
                    "timestamp": ts,
                    "source_name": "Windows System",
                    "source_ip": "LOCAL",
                    "username": svc_name,
                    "protocol": "WIN-7045",
                    "attack_category": "New Service Installed",
                    "prediction": "Suspicious",
                    "threat_score": 60.0,
                    "alert_level": "Medium",
                    "model_name": "Windows System Rules",
                    "anomaly_score": 60.0,
                    "reason": f"New Windows service installed: {svc_name} (Event 7045).",
                    "recommendation": "Review the service path and confirm it belongs to trusted software.",
                    "details": {"event_id": 7045, "image_path": fields.get("ImagePath", "")},
                }
            return {
                "timestamp": ts,
                "source_name": "Windows System",
                "source_ip": "LOCAL",
                "username": str(ev.get("provider") or "System"),
                "protocol": f"WIN-{event_id}",
                "attack_category": f"System Event ({event_id})",
                "prediction": "Normal",
                "threat_score": 18.0,
                "alert_level": "Low",
                "model_name": "Windows System Rules",
                "anomaly_score": 18.0,
                "reason": str(ev.get("message") or f"Windows System event {event_id}")[:220],
                "recommendation": "Review System log if unexpected.",
                "details": {"event_id": event_id, "record_id": ev.get("record_id")},
            }

        # Defender Channel
        if "Defender" in channel:
            if event_id == 1116:
                return {
                    "timestamp": ts,
                    "source_name": "Windows Defender",
                    "source_ip": "LOCAL",
                    "username": fields.get("Threat Name") or "Malware",
                    "protocol": "DEF-1116",
                    "attack_category": "Defender Threat Detected",
                    "prediction": "Suspicious",
                    "threat_score": 96.0,
                    "alert_level": "Critical",
                    "model_name": "Windows Defender",
                    "anomaly_score": 96.0,
                    "reason": f"Microsoft Defender detected a threat (Event 1116): {fields.get('Threat Name', 'See Defender details')}.",
                    "recommendation": "Open Windows Security Protection History immediately.",
                    "details": {"event_id": 1116, "path": fields.get("Path", "")},
                }
            if event_id == 5001:
                return {
                    "timestamp": ts,
                    "source_name": "Windows Defender",
                    "source_ip": "LOCAL",
                    "username": "Defender",
                    "protocol": "DEF-5001",
                    "attack_category": "Antivirus Disabled",
                    "prediction": "Suspicious",
                    "threat_score": 86.0,
                    "alert_level": "High",
                    "model_name": "Windows Defender",
                    "anomaly_score": 86.0,
                    "reason": "Microsoft Defender real-time protection was disabled (Event 5001).",
                    "recommendation": "Re-enable Windows Defender real-time protection unless intentionally paused.",
                    "details": {"event_id": 5001},
                }
            if event_id in {1117, 5007}:
                is_rem = event_id == 1117
                return {
                    "timestamp": ts,
                    "source_name": "Windows Defender",
                    "source_ip": "LOCAL",
                    "username": "Defender",
                    "protocol": f"DEF-{event_id}",
                    "attack_category": "Defender Remediation" if is_rem else "Defender Config Changed",
                    "prediction": "Suspicious" if is_rem else "Normal",
                    "threat_score": 58.0 if is_rem else 20.0,
                    "alert_level": "Medium" if is_rem else "Low",
                    "model_name": "Windows Defender",
                    "anomaly_score": 58.0 if is_rem else 20.0,
                    "reason": f"Microsoft Defender Event {event_id} recorded.",
                    "recommendation": "Inspect Windows Security Protection History if needed.",
                    "details": {"event_id": event_id},
                }

        return None
