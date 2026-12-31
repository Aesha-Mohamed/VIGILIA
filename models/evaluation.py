"""Shared evaluation and persistence utilities for ML models."""

import json
import time
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from models.model_utils import FEATURE_COLUMNS, PROCESSED_DIR


PROJECT_ROOT = Path(__file__).resolve().parents[1]
ARTIFACT_DIR = PROJECT_ROOT / "models" / "artifacts"
REPORT_DIR = PROJECT_ROOT / "output" / "ml_reports"


def load_training_data():
    """Load and validate the prepared train/test datasets."""

    train_path = PROCESSED_DIR / "train.csv"
    test_path = PROCESSED_DIR / "test.csv"

    if not train_path.exists() or not test_path.exists():
        raise FileNotFoundError(
            "Prepared train.csv and test.csv are required. "
            "Run python -m models.model_utils first."
        )

    import pandas as pd

    train = pd.read_csv(train_path)
    test = pd.read_csv(test_path)

    X_train = train[FEATURE_COLUMNS]
    y_train = train["label"].astype(int)

    X_test = test[FEATURE_COLUMNS]
    y_test = test["label"].astype(int)

    if set(y_train.unique()) != {0, 1}:
        raise ValueError("Training data must contain both classes.")

    if set(y_test.unique()) != {0, 1}:
        raise ValueError("Testing data must contain both classes.")

    overlap = set(train["domain_group"]) & set(test["domain_group"])

    if overlap:
        raise ValueError(
            f"Train/test domain leakage detected: {len(overlap)} groups."
        )

    if X_train.isna().any().any() or X_test.isna().any().any():
        raise ValueError("Missing feature values detected.")

    if not np.isfinite(X_train.to_numpy()).all():
        raise ValueError("Non-finite training features detected.")

    if not np.isfinite(X_test.to_numpy()).all():
        raise ValueError("Non-finite testing features detected.")

    return X_train, y_train, X_test, y_test


def evaluate_and_save(
    model,
    model_name,
    X_test,
    y_test,
    model_parameters,
):
    """Evaluate a fitted model and save its artifact and metrics."""

    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    # Phishing is the positive class (label 1).
    y_pred = model.predict(X_test)
    phishing_index = list(model.classes_).index(1)
    y_probability = model.predict_proba(X_test)[:, phishing_index]

    tn, fp, fn, tp = confusion_matrix(
        y_test,
        y_pred,
        labels=[0, 1],
    ).ravel()

    false_positive_rate = (
        fp / (fp + tn) if (fp + tn) else 0.0
    )

    # Warm-up before measuring inference latency.
    model.predict_proba(X_test.iloc[:100])

    repetitions = 5
    start = time.perf_counter()

    for _ in range(repetitions):
        model.predict_proba(X_test)

    elapsed = time.perf_counter() - start

    latency_ms_per_url = (
        elapsed / (repetitions * len(X_test)) * 1000
    )

    metrics = {
        "model": model_name,
        "positive_class": "phishing",
        "feature_count": len(X_test.columns),
        "test_records": len(X_test),
        "accuracy": float(accuracy_score(y_test, y_pred)),
        "precision": float(precision_score(y_test, y_pred, zero_division=0)),
        "recall": float(recall_score(y_test, y_pred, zero_division=0)),
        "f1_score": float(f1_score(y_test, y_pred, zero_division=0)),
        "false_positive_rate": float(false_positive_rate),
        "roc_auc": float(roc_auc_score(y_test, y_probability)),
        "pr_auc": float(average_precision_score(y_test, y_probability)),
        "true_negative": int(tn),
        "false_positive": int(fp),
        "false_negative": int(fn),
        "true_positive": int(tp),
        "confusion_matrix": [
            [int(tn), int(fp)],
            [int(fn), int(tp)],
        ],
        "inference_latency_ms_per_url": float(latency_ms_per_url),
        "model_parameters": model_parameters,
        "feature_columns": list(X_test.columns),
    }

    metrics["classification_report"] = classification_report(
        y_test,
        y_pred,
        labels=[0, 1],
        target_names=["legitimate", "phishing"],
        output_dict=True,
        zero_division=0,
    )

    artifact_path = ARTIFACT_DIR / f"{model_name}.joblib"
    report_path = REPORT_DIR / f"{model_name}_metrics.json"

    joblib.dump(model, artifact_path)

    with report_path.open("w", encoding="utf-8") as file:
        json.dump(metrics, file, indent=4)

    print(f"\n--- {model_name.upper()} RESULTS ---")

    for metric in (
        "accuracy",
        "precision",
        "recall",
        "f1_score",
        "false_positive_rate",
        "roc_auc",
        "pr_auc",
        "inference_latency_ms_per_url",
    ):
        print(f"{metric}: {metrics[metric]:.6f}")

    print("\nConfusion matrix:")
    print(metrics["confusion_matrix"])

    print(f"\nModel saved: {artifact_path}")
    print(f"Metrics saved: {report_path}")

    return metrics
