"""Isolated Random Forest experiment using additional hostname features."""

from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

from models.evaluation import evaluate_and_save
from models.hostname_features import (
    HOSTNAME_FEATURE_COLUMNS,
    extract_hostname_features,
)
from models.model_utils import FEATURE_COLUMNS, PROCESSED_DIR


EXPERIMENT_DIR = PROCESSED_DIR / "hostname_experiment"

EXPERIMENT_FEATURE_COLUMNS = (
    FEATURE_COLUMNS + HOSTNAME_FEATURE_COLUMNS
)


def build_experiment_datasets():
    """Add hostname features while preserving the original split."""

    EXPERIMENT_DIR.mkdir(parents=True, exist_ok=True)

    for split_name in ("train", "test"):
        source_path = PROCESSED_DIR / f"{split_name}.csv"

        if not source_path.exists():
            raise FileNotFoundError(source_path)

        data = pd.read_csv(source_path)

        required = (
            ["url", "domain_group", "label"]
            + FEATURE_COLUMNS
        )

        missing = set(required) - set(data.columns)

        if missing:
            raise ValueError(
                f"{split_name} dataset is missing: {sorted(missing)}"
            )

        hostname_records = [
            extract_hostname_features(url)
            for url in data["url"]
        ]

        hostname_data = pd.DataFrame(
            hostname_records,
            index=data.index,
        )

        result = pd.concat(
            [data.copy(), hostname_data],
            axis=1,
        )

        if result[EXPERIMENT_FEATURE_COLUMNS].isna().any().any():
            raise ValueError(
                f"Missing experimental features in {split_name}."
            )

        if not np.isfinite(
            result[EXPERIMENT_FEATURE_COLUMNS].to_numpy(dtype=float)
        ).all():
            raise ValueError(
                f"Non-finite experimental features in {split_name}."
            )

        output_path = EXPERIMENT_DIR / f"{split_name}.csv"

        result.to_csv(output_path, index=False)

        print(
            f"{split_name}: {len(result):,} records saved to {output_path}"
        )

    train = pd.read_csv(EXPERIMENT_DIR / "train.csv")
    test = pd.read_csv(EXPERIMENT_DIR / "test.csv")

    overlap = set(train["domain_group"]) & set(test["domain_group"])

    if overlap:
        raise RuntimeError(
            f"Domain leakage detected: {len(overlap)} groups."
        )

    print("\nDataset preparation completed.")
    print(f"Experimental feature count: {len(EXPERIMENT_FEATURE_COLUMNS)}")
    print(f"Train records: {len(train):,}")
    print(f"Test records: {len(test):,}")
    print(f"Domain overlap: {len(overlap)}")

    return train, test


def train_experiment():
    """Train and evaluate the isolated hostname experiment."""

    train_path = EXPERIMENT_DIR / "train.csv"
    test_path = EXPERIMENT_DIR / "test.csv"

    if not train_path.exists() or not test_path.exists():
        raise FileNotFoundError(
            "Run build_experiment_datasets() first."
        )

    train = pd.read_csv(train_path)
    test = pd.read_csv(test_path)

    X_train = train[EXPERIMENT_FEATURE_COLUMNS]
    y_train = train["label"].astype(int)

    X_test = test[EXPERIMENT_FEATURE_COLUMNS]
    y_test = test["label"].astype(int)

    if set(y_train.unique()) != {0, 1}:
        raise ValueError("Training data must contain both classes.")

    if set(y_test.unique()) != {0, 1}:
        raise ValueError("Testing data must contain both classes.")

    model = RandomForestClassifier(
        n_estimators=200,
        max_features="sqrt",
        min_samples_leaf=2,
        random_state=42,
        n_jobs=-1,
    )

    print("\nTraining hostname experiment...")
    model.fit(X_train, y_train)

    metrics = evaluate_and_save(
        model=model,
        model_name="random_forest_hostname_experiment",
        X_test=X_test,
        y_test=y_test,
        model_parameters=model.get_params(),
    )

    importances = pd.DataFrame({
        "feature": EXPERIMENT_FEATURE_COLUMNS,
        "importance": model.feature_importances_,
    }).sort_values("importance", ascending=False)

    print("\nTop 15 feature importances:")
    print(importances.head(15).to_string(index=False))

    return metrics


if __name__ == "__main__":
    build_experiment_datasets()
    train_experiment()