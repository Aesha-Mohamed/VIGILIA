"""Train and compare the baseline phishing URL classifiers."""

from models.logistic_regression import train as train_logistic_regression
from models.random_forest import train as train_random_forest


def main():
    results = {}

    print("\n==============================")
    print("1. LOGISTIC REGRESSION")
    print("==============================")

    results["logistic_regression"] = train_logistic_regression()

    print("\n==============================")
    print("2. RANDOM FOREST")
    print("==============================")

    results["random_forest"] = train_random_forest()

    print("\n==============================")
    print("MODEL COMPARISON")
    print("==============================")

    metrics = [
        "accuracy",
        "precision",
        "recall",
        "f1_score",
        "false_positive_rate",
        "roc_auc",
        "pr_auc",
        "inference_latency_ms_per_url",
    ]

    print(f"{'Metric':35} {'Logistic Regression':>22} {'Random Forest':>18}")

    for metric in metrics:
        lr_value = results["logistic_regression"][metric]
        rf_value = results["random_forest"][metric]

        print(f"{metric:35} {lr_value:22.6f} {rf_value:18.6f}")


if __name__ == "__main__":
    main()