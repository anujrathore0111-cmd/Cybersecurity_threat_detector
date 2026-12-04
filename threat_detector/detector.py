"""Threat scoring, attack categorization, and explainable alert generation."""

from __future__ import annotations

from typing import Any

import numpy as np

from threat_detector.features import engineer_features
from threat_detector.models import TrainedBundle
from threat_detector.preprocessing import build_feature_matrix, clean_and_prepare
from threat_detector.storage import utc_now_iso


def classify_alert_level(threat_score: float, is_suspicious: bool) -> str:
    if not is_suspicious and threat_score < 45.0:
        return "Low"
    if threat_score >= 85.0:
        return "Critical"
    if threat_score >= 65.0:
        return "High"
    if threat_score >= 40.0:
        return "Medium"
    return "Low"


def _heuristic_category(row: dict[str, Any]) -> str:
    fail_rate = float(row.get("failed_login_rate", 0.0) or 0.0)
    fail_cnt = float(row.get("failed_login_count", 0.0) or 0.0)
    uniq_ports = float(row.get("unique_dst_ports", 1.0) or 1.0)
    req_freq = float(row.get("request_frequency", 0.0) or 0.0)
    conn_freq = float(row.get("connection_frequency", 0.0) or 0.0)
    nbytes = float(row.get("bytes_transferred", 0.0) or 0.0)

    if fail_rate >= 0.45 or fail_cnt >= 5:
        return "Brute Force"
    if uniq_ports >= 6:
        return "Port Scan"
    if req_freq >= 65 or conn_freq >= 85:
        return "DDoS Flood"
    if nbytes >= 80000:
        return "Anomalous Traffic"
    return "Anomalous Traffic"


def _build_explanation(row: dict[str, Any], category: str, score: float, anomaly_prob: float) -> tuple[str, str]:
    reasons: list[str] = []
    if float(row.get("failed_login_rate", 0.0)) >= 0.4 or float(row.get("failed_login_count", 0.0)) >= 5:
        reasons.append(
            f"high failed-login rate ({float(row.get('failed_login_rate', 0.0)):.0%}, "
            f"{int(float(row.get('failed_login_count', 0.0)))} failures)"
        )
    if float(row.get("connection_frequency", 0.0)) >= 25:
        reasons.append(f"elevated connection frequency ({float(row.get('connection_frequency', 0.0)):.1f})")
    if float(row.get("unique_dst_ports", 1.0)) >= 5:
        reasons.append(f"multi-port probing ({int(float(row.get('unique_dst_ports', 1.0)))} distinct ports)")
    if float(row.get("bytes_transferred", 0.0)) >= 80000:
        reasons.append(f"unusual data volume ({int(float(row.get('bytes_transferred', 0.0))):,} bytes)")
    if float(row.get("request_frequency", 0.0)) >= 25:
        reasons.append(f"rapid request rate ({float(row.get('request_frequency', 0.0)):.1f}/s)")
    if anomaly_prob >= 0.55:
        reasons.append(f"Isolation Forest anomaly score {anomaly_prob * 100:.0f}/100")

    if not reasons:
        reasons.append(f"pattern matched {category} with threat score {score:.1f}/100")

    rec_map = {
        "Brute Force": "Block or rate-limit the source IP, enforce account lockout/MFA, and verify targeted user logins.",
        "Port Scan": "Restrict exposed ports via firewall rules and inspect the source IP for reconnaissance activity.",
        "DDoS Flood": "Apply rate-limiting/traffic throttling and inspect upstream connections from the offending source.",
        "Anomalous Traffic": "Inspect destination ports, active processes, and outbound payloads for unauthorized transfer.",
    }
    reason_text = f"Detected {category}: " + ", ".join(reasons) + "."
    return reason_text, rec_map.get(category, "Investigate source IP, user account, and connection timeline.")


def score_records(
    bundle: TrainedBundle,
    raw_records: list[dict[str, Any]],
    source_name: str = "scan",
    model_name: str | None = None,
) -> list[dict[str, Any]]:
    """Run trained supervised model + Isolation Forest anomaly detector over new records."""
    if not raw_records:
        return []

    engineered = engineer_features(raw_records)
    cleaned, _ = clean_and_prepare(engineered, source_name=source_name)
    X_raw, _, _, _ = build_feature_matrix(cleaned)
    X_proc = bundle.preprocessor.transform(X_raw)

    chosen_name = model_name or bundle.active_model_name or "Random Forest"
    model = bundle.models.get(chosen_name) or bundle.models["Random Forest"]
    iso = bundle.models.get("Isolation Forest")

    # Supervised or Isolation Forest primary probability
    if chosen_name == "Isolation Forest" or not hasattr(model, "predict"):
        raw_iso = model.predict(X_proc)
        preds = np.where(raw_iso == -1, 1, 0)
        # decision_function < 0 means anomaly
        dec = -model.decision_function(X_proc)
        sup_probs = np.clip((dec + 0.15) * 1.8, 0.05, 0.99)
    else:
        preds = model.predict(X_proc)
        if hasattr(model, "predict_proba"):
            sup_probs = model.predict_proba(X_proc)[:, 1]
        else:
            sup_probs = preds.astype(float)

    if iso is not None:
        iso_dec = -iso.decision_function(X_proc)
        iso_probs = np.clip((iso_dec + 0.15) * 1.8, 0.02, 0.98)
        iso_flags = np.where(iso.predict(X_proc) == -1, 1, 0)
    else:
        iso_probs = sup_probs
        iso_flags = preds

    cat_preds = None
    if bundle.category_classifier is not None:
        cat_preds = bundle.category_classifier.predict(X_proc)

    results: list[dict[str, Any]] = []
    for idx, row in enumerate(cleaned):
        is_suspicious = bool(int(preds[idx]) == 1)
        if chosen_name != "Isolation Forest" and int(iso_flags[idx]) == 1 and float(sup_probs[idx]) >= 0.35:
            is_suspicious = True

        # Combine supervised probability (75%) and Isolation Forest anomaly score (25%)
        combined_score = (0.75 * float(sup_probs[idx]) + 0.25 * float(iso_probs[idx])) * 100.0
        if is_suspicious:
            combined_score = max(combined_score, 52.0)
        else:
            combined_score = min(combined_score, 44.0)
        combined_score = round(float(np.clip(combined_score, 1.0, 99.5)), 1)

        if is_suspicious:
            if cat_preds is not None and str(cat_preds[idx]) not in {"Normal", "Unknown"}:
                category = str(cat_preds[idx])
            else:
                category = _heuristic_category(row)
        else:
            category = "Normal"

        alert_level = classify_alert_level(combined_score, is_suspicious)
        reason, recommendation = (
            _build_explanation(row, category, combined_score, float(iso_probs[idx]))
            if is_suspicious
            else ("Traffic and login behavior remain within normal baseline thresholds.", "No action required.")
        )

        results.append(
            {
                "timestamp": str(row.get("timestamp") or utc_now_iso()),
                "source_name": source_name,
                "source_ip": str(row.get("source_ip") or "-"),
                "username": str(row.get("username") or "-"),
                "protocol": str(row.get("protocol") or "TCP"),
                "service": str(row.get("service") or "http"),
                "dst_port": int(float(row.get("dst_port") or 0)),
                "prediction": "Suspicious" if is_suspicious else "Normal",
                "attack_category": category,
                "threat_score": combined_score,
                "alert_level": alert_level,
                "model_name": chosen_name,
                "anomaly_score": round(float(iso_probs[idx]) * 100.0, 1),
                "reason": reason,
                "recommendation": recommendation,
                "details": {
                    "connection_frequency": float(row.get("connection_frequency", 0.0)),
                    "packet_count": float(row.get("packet_count", 0.0)),
                    "bytes_transferred": float(row.get("bytes_transferred", 0.0)),
                    "failed_login_rate": float(row.get("failed_login_rate", 0.0)),
                    "request_frequency": float(row.get("request_frequency", 0.0)),
                    "connection_duration": float(row.get("connection_duration", 0.0)),
                    "unique_dst_ports": float(row.get("unique_dst_ports", 1.0)),
                },
            }
        )
    return results
