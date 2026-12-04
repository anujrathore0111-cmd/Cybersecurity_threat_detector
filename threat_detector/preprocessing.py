"""Data loading, cleaning, missing-value handling, deduplication, encoding, and scaling."""

from __future__ import annotations

import csv
import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

from threat_detector.features import (
    CATEGORICAL_FEATURES,
    ENGINEERED_FEATURES,
    engineer_features,
    parse_raw_log_lines,
)


@dataclass
class PreprocessingReport:
    source_name: str
    raw_rows: int
    duplicates_removed: int
    cleaned_rows: int
    missing_values_filled: int
    categorical_columns: list[str]
    numeric_columns: list[str]
    normal_count: int
    suspicious_count: int
    category_counts: dict[str, int]
    has_labels: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_name": self.source_name,
            "raw_rows": self.raw_rows,
            "duplicates_removed": self.duplicates_removed,
            "cleaned_rows": self.cleaned_rows,
            "missing_values_filled": self.missing_values_filled,
            "categorical_columns": self.categorical_columns,
            "numeric_columns": self.numeric_columns,
            "normal_count": self.normal_count,
            "suspicious_count": self.suspicious_count,
            "category_counts": self.category_counts,
            "has_labels": self.has_labels,
        }


def load_records_from_file(path: Path) -> list[dict[str, Any]]:
    """Load CSV, JSON/JSONL, or raw security log text files into normalized feature dicts."""
    file_path = Path(path)
    suffix = file_path.suffix.lower()

    if suffix == ".csv":
        with file_path.open("r", encoding="utf-8-sig", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            raw_rows = [dict(row) for row in reader]
        return engineer_features(raw_rows)

    if suffix in {".json", ".jsonl"}:
        text = file_path.read_text(encoding="utf-8", errors="replace").strip()
        if not text:
            return []
        if text.startswith("["):
            data = json.loads(text)
            raw_rows = [dict(item) for item in data if isinstance(item, dict)]
        else:
            raw_rows = [json.loads(line) for line in text.splitlines() if line.strip()]
        return engineer_features(raw_rows)

    # Raw text log (.log, .txt, etc.)
    lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
    return engineer_features(parse_raw_log_lines(lines))


def _infer_label(row: dict[str, Any]) -> tuple[int | None, str]:
    """Extract binary label (0=Normal, 1=Suspicious) and attack category if present."""
    raw_cat = str(row.get("attack_category") or "").strip()
    raw_lbl = row.get("label")

    if raw_lbl is not None and str(raw_lbl).strip() != "":
        txt = str(raw_lbl).strip().lower()
        if txt in {"0", "0.0", "normal", "benign", "safe", "false"}:
            return 0, raw_cat or "Normal"
        if txt in {"1", "1.0", "attack", "suspicious", "malicious", "anomaly", "true"}:
            return 1, raw_cat if raw_cat and raw_cat.lower() != "normal" else "Suspicious"
        # Some datasets place the attack class name directly inside `label`
        return (0, "Normal") if txt == "normal" else (1, str(row.get("label")).strip())

    if raw_cat:
        if raw_cat.lower() in {"normal", "benign", "safe"}:
            return 0, "Normal"
        return 1, raw_cat

    return None, "Unknown"


def clean_and_prepare(
    records: list[dict[str, Any]],
    source_name: str = "dataset",
) -> tuple[list[dict[str, Any]], PreprocessingReport]:
    """Deduplicate, count/prepare missing fields, standardize labels, and summarize."""
    raw_count = len(records)
    seen: set[tuple[Any, ...]] = set()
    cleaned: list[dict[str, Any]] = []
    missing_count = 0

    for rec in records:
        row = dict(rec)
        # Signature excludes freeform raw_line so identical parsed events still dedup cleanly
        sig = (
            str(row.get("timestamp", "")),
            str(row.get("source_ip", "")),
            str(row.get("username", "")),
            str(row.get("protocol", "")),
            str(row.get("service", "")),
            str(row.get("dst_port", "")),
            str(row.get("connection_frequency", "")),
            str(row.get("packet_count", "")),
            str(row.get("bytes_transferred", "")),
            str(row.get("failed_login_rate", "")),
            str(row.get("connection_duration", "")),
        )
        if sig in seen:
            continue
        seen.add(sig)

        for col in ENGINEERED_FEATURES:
            if row.get(col) is None or str(row.get(col)).strip() == "":
                missing_count += 1
                row[col] = np.nan
            else:
                row[col] = float(row[col])

        for col in CATEGORICAL_FEATURES:
            val = str(row.get(col) or "").strip()
            if not val or val.lower() in {"nan", "none", "null"}:
                missing_count += 1
                row[col] = "UNKNOWN"
            else:
                row[col] = val.upper() if col in {"protocol", "auth_status"} else val.lower()

        lbl, cat = _infer_label(row)
        row["_binary_label"] = lbl
        row["_category_label"] = cat
        cleaned.append(row)

    # Impute missing values cleanly in cleaned dict copy for inspection/display
    numeric_medians: dict[str, float] = {}
    for col in ENGINEERED_FEATURES:
        vals = [float(r[col]) for r in cleaned if isinstance(r[col], (int, float)) and not np.isnan(r[col])]
        numeric_medians[col] = float(np.median(vals)) if vals else 0.0

    for row in cleaned:
        for col in ENGINEERED_FEATURES:
            val = row[col]
            if isinstance(val, float) and np.isnan(val):
                row[col] = round(numeric_medians[col], 4)

    has_labels = bool(cleaned) and all(r["_binary_label"] is not None for r in cleaned)
    normal_cnt = sum(1 for r in cleaned if r["_binary_label"] == 0)
    suspicious_cnt = sum(1 for r in cleaned if r["_binary_label"] == 1)
    cat_counter = Counter(r["_category_label"] for r in cleaned)

    report = PreprocessingReport(
        source_name=source_name,
        raw_rows=raw_count,
        duplicates_removed=raw_count - len(cleaned),
        cleaned_rows=len(cleaned),
        missing_values_filled=missing_count,
        categorical_columns=list(CATEGORICAL_FEATURES),
        numeric_columns=list(ENGINEERED_FEATURES),
        normal_count=normal_cnt,
        suspicious_count=suspicious_cnt,
        category_counts=dict(cat_counter),
        has_labels=has_labels,
    )
    return cleaned, report


def build_feature_matrix(
    cleaned_rows: list[dict[str, Any]],
) -> tuple[np.ndarray, list[str], np.ndarray | None, list[str]]:
    """Build numeric + categorical matrix (as object array for ColumnTransformer)."""
    all_cols = ENGINEERED_FEATURES + CATEGORICAL_FEATURES
    rows_matrix = []
    labels = []
    categories = []
    has_all_labels = True

    for row in cleaned_rows:
        feat_row = [float(row.get(c, 0.0)) for c in ENGINEERED_FEATURES] + [
            str(row.get(c, "UNKNOWN")) for c in CATEGORICAL_FEATURES
        ]
        rows_matrix.append(feat_row)
        if row.get("_binary_label") is None:
            has_all_labels = False
        else:
            labels.append(int(row["_binary_label"]))
            categories.append(str(row.get("_category_label", "Normal")))

    X = np.array(rows_matrix, dtype=object)
    y = np.array(labels, dtype=int) if has_all_labels and labels else None
    return X, all_cols, y, categories


def create_sklearn_preprocessor() -> ColumnTransformer:
    """Create a leak-free scikit-learn ColumnTransformer for numeric scaling + one-hot encoding."""
    num_indices = list(range(len(ENGINEERED_FEATURES)))
    cat_indices = list(range(len(ENGINEERED_FEATURES), len(ENGINEERED_FEATURES) + len(CATEGORICAL_FEATURES)))

    numeric_pipe = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            ("scaler", StandardScaler()),
        ]
    )
    categorical_pipe = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="most_frequent")),
            ("encoder", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
        ]
    )

    return ColumnTransformer(
        transformers=[
            ("num", numeric_pipe, num_indices),
            ("cat", categorical_pipe, cat_indices),
        ],
        remainder="drop",
    )
