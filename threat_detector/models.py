"""ML training, evaluation, comparison, and persistence for the 5 proposal algorithms."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.svm import SVC
from sklearn.tree import DecisionTreeClassifier

from threat_detector.features import CATEGORICAL_FEATURES, ENGINEERED_FEATURES
from threat_detector.preprocessing import (
    build_feature_matrix,
    clean_and_prepare,
    create_sklearn_preprocessor,
)


MODEL_ORDER = [
    "Random Forest",
    "Decision Tree",
    "Logistic Regression",
    "Support Vector Machine",
    "Isolation Forest",
]


@dataclass
class ModelEvaluation:
    model_name: str
    accuracy: float
    precision: float
    recall: float
    f1_score: float
    confusion_matrix: list[list[int]]
    support_normal: int
    support_suspicious: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_name": self.model_name,
            "accuracy": self.accuracy,
            "precision": self.precision,
            "recall": self.recall,
            "f1_score": self.f1_score,
            "confusion_matrix": self.confusion_matrix,
            "support_normal": self.support_normal,
            "support_suspicious": self.support_suspicious,
        }


@dataclass
class TrainedBundle:
    dataset_name: str
    preprocessor: Any
    models: dict[str, Any]
    category_classifier: Any | None
    evaluations: list[ModelEvaluation]
    feature_importances: list[tuple[str, float]] = field(default_factory=list)
    active_model_name: str = "Random Forest"
    train_size: int = 0
    test_size: int = 0

    def save(self, path: Path) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path, compress=3)

    @staticmethod
    def load(path: Path) -> "TrainedBundle":
        return joblib.load(Path(path))


def _evaluate_predictions(name: str, y_true: np.ndarray, y_pred: np.ndarray) -> ModelEvaluation:
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1]).tolist()
    return ModelEvaluation(
        model_name=name,
        accuracy=round(float(accuracy_score(y_true, y_pred)), 4),
        precision=round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        recall=round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        f1_score=round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        confusion_matrix=cm,
        support_normal=int(np.sum(y_true == 0)),
        support_suspicious=int(np.sum(y_true == 1)),
    )


def _aggregate_feature_importances(preprocessor: Any, rf_model: RandomForestClassifier) -> list[tuple[str, float]]:
    """Aggregate one-hot encoded importances back to human-readable feature names."""
    importances = rf_model.feature_importances_
    num_count = len(ENGINEERED_FEATURES)
    grouped: dict[str, float] = {}
    for idx, feat_name in enumerate(ENGINEERED_FEATURES):
        grouped[feat_name] = float(importances[idx]) if idx < len(importances) else 0.0

    cat_encoder = preprocessor.named_transformers_["cat"].named_steps["encoder"]
    offset = num_count
    for cat_name, cats in zip(CATEGORICAL_FEATURES, cat_encoder.categories_):
        span = len(cats)
        grouped[cat_name] = float(np.sum(importances[offset : offset + span]))
        offset += span

    return sorted(grouped.items(), key=lambda pair: pair[1], reverse=True)


def train_and_evaluate_all(
    cleaned_rows: list[dict[str, Any]],
    dataset_name: str = "cybersecurity_network_logs.csv",
    test_size: float = 0.25,
    random_state: int = 42,
) -> TrainedBundle:
    """Train Random Forest, Decision Tree, Logistic Regression, SVM, and Isolation Forest."""
    X_raw, _, y, categories = build_feature_matrix(cleaned_rows)
    if y is None or len(np.unique(y)) < 2:
        raise ValueError("Training requires a labeled dataset containing both Normal (0) and Suspicious (1) records.")

    X_train_raw, X_test_raw, y_train, y_test, cat_train, _ = train_test_split(
        X_raw,
        y,
        categories,
        test_size=test_size,
        random_state=random_state,
        stratify=y,
    )

    preprocessor = create_sklearn_preprocessor()
    X_train = preprocessor.fit_transform(X_train_raw)
    X_test = preprocessor.transform(X_test_raw)

    supervised_specs = {
        "Random Forest": RandomForestClassifier(
            n_estimators=160,
            max_depth=14,
            min_samples_split=4,
            class_weight="balanced",
            random_state=random_state,
            n_jobs=1,
        ),
        "Decision Tree": DecisionTreeClassifier(
            max_depth=10,
            min_samples_split=5,
            class_weight="balanced",
            random_state=random_state,
        ),
        "Logistic Regression": LogisticRegression(
            max_iter=1000,
            class_weight="balanced",
            random_state=random_state,
        ),
        "Support Vector Machine": CalibratedClassifierCV(
            SVC(
                kernel="rbf",
                C=1.5,
                class_weight="balanced",
                random_state=random_state,
            ),
            cv=3,
            ensemble=False,
        ),
    }

    trained_models: dict[str, Any] = {}
    evaluations: list[ModelEvaluation] = []

    for name, clf in supervised_specs.items():
        clf.fit(X_train, y_train)
        y_pred = clf.predict(X_test)
        trained_models[name] = clf
        evaluations.append(_evaluate_predictions(name, y_test, y_pred))

    # Isolation Forest: fit primarily on Normal records for true unsupervised anomaly detection
    normal_mask = y_train == 0
    X_iso_train = X_train[normal_mask] if np.sum(normal_mask) >= 20 else X_train
    contamination = float(np.clip(np.mean(y_train), 0.05, 0.45))
    iso = IsolationForest(
        n_estimators=150,
        contamination=contamination,
        random_state=random_state,
        n_jobs=1,
    )
    iso.fit(X_iso_train)
    iso_raw_pred = iso.predict(X_test)  # -1 = anomaly, 1 = normal
    iso_binary_pred = np.where(iso_raw_pred == -1, 1, 0)
    trained_models["Isolation Forest"] = iso
    evaluations.append(_evaluate_predictions("Isolation Forest", y_test, iso_binary_pred))

    # Train auxiliary multi-class category classifier on suspicious samples
    cat_classifier = None
    susp_mask = y_train == 1
    susp_cats = [c for c, flag in zip(cat_train, susp_mask) if flag and c not in {"Unknown", "Normal"}]
    if len(set(susp_cats)) >= 2:
        X_susp = X_train[susp_mask]
        y_susp_cats = [c for c, flag in zip(cat_train, susp_mask) if flag]
        cat_classifier = RandomForestClassifier(
            n_estimators=100,
            max_depth=12,
            random_state=random_state,
            n_jobs=1,
        )
        cat_classifier.fit(X_susp, y_susp_cats)

    importances = _aggregate_feature_importances(preprocessor, trained_models["Random Forest"])

    return TrainedBundle(
        dataset_name=dataset_name,
        preprocessor=preprocessor,
        models=trained_models,
        category_classifier=cat_classifier,
        evaluations=evaluations,
        feature_importances=importances,
        active_model_name="Random Forest",
        train_size=int(len(y_train)),
        test_size=int(len(y_test)),
    )


def quick_train_from_records(records: list[dict[str, Any]], dataset_name: str) -> TrainedBundle:
    cleaned, _ = clean_and_prepare(records, source_name=dataset_name)
    return train_and_evaluate_all(cleaned, dataset_name=dataset_name)
