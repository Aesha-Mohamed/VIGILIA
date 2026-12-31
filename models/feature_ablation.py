from pathlib import Path

import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from models.evaluation import load_training_data


OUTPUT_DIR = Path("output/ml_reports")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)


EXPERIMENTS = {
    "A_baseline": [],
    "B_without_https": ["uses_https"],
    "C_without_path_length": ["path_length"],
    "D_without_both": ["uses_https", "path_length"],
}


def main():
    X_train, y_train, X_test, y_test = load_training_data()

    results = []

    for experiment_name, removed_features in EXPERIMENTS.items():

        print("\n" + "=" * 65)
        print(experiment_name)
        print("=" * 65)

        remaining_features = [
            col for col in X_train.columns
            if col not in removed_features
        ]

        if not remaining_features:
            raise ValueError("No features remain.")

        model = RandomForestClassifier(
            n_estimators=200,
            max_features="sqrt",
            min_samples_leaf=2,
            random_state=42,
            n_jobs=-1,
        )

        model.fit(X_train[remaining_features], y_train)

        predictions = model.predict(X_test[remaining_features])
        probabilities = model.predict_proba(
            X_test[remaining_features]
        )[:, 1]

        tn, fp, fn, tp = confusion_matrix(
            y_test,
            predictions,
            labels=[0, 1],
        ).ravel()

        fpr = fp / (fp + tn) if (fp + tn) else 0.0

        metrics = {
            "experiment": experiment_name,
            "removed_features": ", ".join(removed_features) or "None",
            "feature_count": len(remaining_features),
            "accuracy": accuracy_score(y_test, predictions),
            "precision": precision_score(
                y_test, predictions, zero_division=0
            ),
            "recall": recall_score(
                y_test, predictions, zero_division=0
            ),
            "f1_score": f1_score(
                y_test, predictions, zero_division=0
            ),
            "false_positive_rate": fpr,
            "roc_auc": roc_auc_score(y_test, probabilities),
            "pr_auc": average_precision_score(y_test, probabilities),
            "true_negative": tn,
            "false_positive": fp,
            "false_negative": fn,
            "true_positive": tp,
        }

        results.append(metrics)

        for key, value in metrics.items():
            if isinstance(value, float):
                print(f"{key}: {value:.6f}")
            else:
                print(f"{key}: {value}")

    comparison = pd.DataFrame(results)

    output_path = OUTPUT_DIR / "feature_ablation_comparison.csv"
    comparison.to_csv(output_path, index=False)

    print("\n" + "=" * 65)
    print("FINAL COMPARISON")
    print("=" * 65)

    display_columns = [
        "experiment",
        "feature_count",
        "accuracy",
        "precision",
        "recall",
        "f1_score",
        "false_positive_rate",
        "roc_auc",
        "pr_auc",
    ]

    print(comparison[display_columns].to_string(index=False))

    print(f"\nComparison saved to: {output_path}")
    print("\nExisting model artifacts were not modified.")


if __name__ == "__main__":
    main()
