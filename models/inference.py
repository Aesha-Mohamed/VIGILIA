"""URL-based phishing inference using the trained Random Forest model."""

from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from models.model_utils import FEATURE_COLUMNS
from src.url_analyzer import extract_url_features, normalize_url


MODEL_PATH = (
    Path(__file__).resolve().parent
    / "artifacts"
    / "random_forest.joblib"
)

MODEL_NAME = "random_forest"
DEFAULT_THRESHOLD = 0.5


@lru_cache(maxsize=1)
def load_model():
    """Load and cache the trained Random Forest model."""

    if not MODEL_PATH.is_file():
        raise FileNotFoundError(
            f"Trained ML model not found: {MODEL_PATH}"
        )

    model = joblib.load(MODEL_PATH)

    if not hasattr(model, "predict_proba"):
        raise TypeError(
            "The loaded model does not support predict_proba()."
        )

    if not hasattr(model, "classes_"):
        raise TypeError(
            "The loaded model does not expose its trained classes."
        )

    if 1 not in model.classes_ or 0 not in model.classes_:
        raise ValueError(
            "The model must contain both classes: "
            "0 = legitimate and 1 = phishing."
        )

    return model


def predict_url(
    url: str,
    threshold: float = DEFAULT_THRESHOLD,
) -> dict:
    """
    Predict whether a URL is phishing using lexical URL features.

    Project label mapping:
        0 = legitimate
        1 = phishing

    This function does not perform network requests.
    """

    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string.")

    if (
        isinstance(threshold, bool)
        or not isinstance(threshold, (int, float))
        or not np.isfinite(threshold)
        or not 0 <= threshold <= 1
    ):
        raise ValueError("Threshold must be a number between 0 and 1.")

    normalized_url = normalize_url(url)

    if normalized_url is None:
        raise ValueError("Invalid URL: URL normalization failed.")

    features = extract_url_features(normalized_url)

    if features is None:
        raise ValueError("Invalid URL: URL features could not be extracted.")

    missing_features = [
        name for name in FEATURE_COLUMNS
        if name not in features
    ]

    if missing_features:
        raise ValueError(
            f"URL feature extraction is missing: {missing_features}"
        )

    # Preserve the exact feature order used during training.
    feature_row = pd.DataFrame(
        [[features[name] for name in FEATURE_COLUMNS]],
        columns=FEATURE_COLUMNS,
    )

    model = load_model()

    probabilities = model.predict_proba(feature_row)[0]

    class_indices = {
        int(class_label): index
        for index, class_label in enumerate(model.classes_)
    }

    phishing_probability = float(probabilities[class_indices[1]])
    legitimate_probability = float(probabilities[class_indices[0]])

    if (
        not np.isfinite(phishing_probability)
        or not np.isfinite(legitimate_probability)
        or not np.isclose(
            phishing_probability + legitimate_probability,
            1.0,
            atol=1e-6,
        )
    ):
        raise ValueError("The model returned invalid class probabilities.")

    is_phishing = phishing_probability >= threshold

    return {
        "url": url,
        "prediction": 1 if is_phishing else 0,
        "label": "phishing" if is_phishing else "legitimate",
        "phishing_probability": phishing_probability,
        "legitimate_probability": legitimate_probability,
        "threshold": float(threshold),
        "model": MODEL_NAME,
    }
