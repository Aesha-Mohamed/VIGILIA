
"""Feature ablation experiments for hostname-based phishing detection."""

import pandas as pd
from sklearn.ensemble import RandomForestClassifier

from models.hostname_experiment import (
    EXPERIMENT_DIR,
    EXPERIMENT_FEATURE_COLUMNS,
)
from models.model_utils import FEATURE_COLUMNS


def run_ablation():
    train = pd.read_csv(EXPERIMENT_DIR / "train.csv")
    test = pd.read_csv(EXPERIMENT_DIR / "test.csv")

    hostname_features = [
        feature
        for feature in EXPERIMENT_FEATURE_COLUMNS
        if feature not in FEATURE_COLUMNS
    ]

    experiments = {
        "baseline_18": FEATURE_COLUMNS,
        "all_26": EXPERIMENT_FEATURE_COLUMNS,
        "without_https_and_path": [
            feature for feature in EXPERIMENT_FEATURE_COLUMNS
            if feature not in ("uses_https", "path_length")
        ],
        "hostname_only": hostname_features,
    }

    results = []

    for name, columns in experiments.items():
        model = RandomForestClassifier(
            n_estimators=200,
            max_features="sqrt",
            min_samples_leaf=2,
            random_state=42,
            n_jobs=-1,
        )

        X_train = train[columns]
        y_train = train["label"].astype(int)

        X_test = test[columns]
        y_test = test["label"].astype(int)

        model.fit(X_train, y_train)

        predictions = model.predict(X_test)

        from sklearn.metrics import (
            accuracy_score,
            precision_score,
            recall_score,
            f1_score,
            confusion_matrix,
            roc_auc_score,
            average_precision_score,
        )

        probabilities = model.predict_proba(X_test)[:, 1]

        tn, fp, fn, tp = confusion_matrix(
            y_test,
            predictions,
            labels=[0, 1],
        ).ravel()

        results.append({
            "experiment": name,
            "features": len(columns),
            "accuracy": accuracy_score(y_test, predictions),
            "precision": precision_score(
                y_test, predictions, zero_division=0
            ),
            "recall": recall_score(
                y_test, predictions, zero_division=0
            ),
            "f1": f1_score(
                y_test, predictions, zero_division=0
            ),
            "roc_auc": roc_auc_score(y_test, probabilities),
            "pr_auc": average_precision_score(y_test, probabilities),
            "false_positives": int(fp),
            "false_negatives": int(fn),
            "true_negatives": int(tn),
            "true_positives": int(tp),
        })

        print(f"Completed: {name}")

    report = pd.DataFrame(results)

    print("\n========== ABLATION RESULTS ==========")
    print(report.to_string(index=False))

    output_path = EXPERIMENT_DIR / "ablation_results.csv"
    report.to_csv(output_path, index=False)

    print(f"\nResults saved to: {output_path}")

    return report


if __name__ == "__main__":
    run_ablation()
