"""Logistic Regression phishing URL classifier."""

from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from models.evaluation import (
    evaluate_and_save,
    load_training_data,
)


def train():
    X_train, y_train, X_test, y_test = load_training_data()

    model = Pipeline([
        ("scaler", StandardScaler()),
        (
            "classifier",
            LogisticRegression(
                max_iter=1000,
                solver="lbfgs",
                random_state=42,
            ),
        ),
    ])

    print("Training Logistic Regression...")
    model.fit(X_train, y_train)

    parameters = model.named_steps["classifier"].get_params()

    return evaluate_and_save(
        model=model,
        model_name="logistic_regression",
        X_test=X_test,
        y_test=y_test,
        model_parameters=parameters,
    )


if __name__ == "__main__":
    train()
