"""Random Forest phishing URL classifier."""

from sklearn.ensemble import RandomForestClassifier

from models.evaluation import (
    evaluate_and_save,
    load_training_data,
)


def train():
    X_train, y_train, X_test, y_test = load_training_data()

    model = RandomForestClassifier(
        n_estimators=200,
        max_features="sqrt",
        min_samples_leaf=2,
        random_state=42,
        n_jobs=-1,
    )

    print("Training Random Forest...")
    model.fit(X_train, y_train)

    parameters = model.get_params()

    return evaluate_and_save(
        model=model,
        model_name="random_forest",
        X_test=X_test,
        y_test=y_test,
        model_parameters=parameters,
    )


if __name__ == "__main__":
    train()
