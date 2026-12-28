"""Tests for the standalone ML inference service."""

import numpy as np
import pytest

from models import inference
from models.model_utils import FEATURE_COLUMNS


class FakeModel:
    """Small model substitute for isolated inference tests."""

    classes_ = np.array([0, 1])

    def __init__(self, probabilities=(0.1, 0.9)):
        self.probabilities = np.array(probabilities, dtype=float)
        self.received_columns = None

    def predict_proba(self, data):
        self.received_columns = list(data.columns)
        return np.array([self.probabilities])


@pytest.fixture(autouse=True)
def clear_model_cache():
    """Prevent a cached model from leaking between tests."""
    inference.load_model.cache_clear()
    yield
    inference.load_model.cache_clear()


def test_predict_url_returns_phishing_result(monkeypatch):
    fake_model = FakeModel((0.1, 0.9))

    monkeypatch.setattr(inference, "load_model", lambda: fake_model)

    result = inference.predict_url("https://example.com/login")

    assert result["prediction"] == 1
    assert result["label"] == "phishing"
    assert result["phishing_probability"] == pytest.approx(0.9)
    assert result["legitimate_probability"] == pytest.approx(0.1)


def test_predict_url_returns_legitimate_result(monkeypatch):
    fake_model = FakeModel((0.9, 0.1))

    monkeypatch.setattr(inference, "load_model", lambda: fake_model)

    result = inference.predict_url("https://example.com/")

    assert result["prediction"] == 0
    assert result["label"] == "legitimate"


def test_model_receives_features_in_training_order(monkeypatch):
    fake_model = FakeModel()

    monkeypatch.setattr(inference, "load_model", lambda: fake_model)

    inference.predict_url("https://example.com/login")

    assert fake_model.received_columns == FEATURE_COLUMNS


@pytest.mark.parametrize("url", ["", "   ", None, 123])
def test_rejects_empty_or_non_string_url(url):
    with pytest.raises(ValueError):
        inference.predict_url(url)


def test_rejects_invalid_url():
    with pytest.raises(ValueError, match="Invalid URL"):
        inference.predict_url("https:///login")


@pytest.mark.parametrize("threshold", [-0.1, 1.1, float("nan"), float("inf"), True])
def test_rejects_invalid_threshold(threshold):
    with pytest.raises(ValueError):
        inference.predict_url(
            "https://example.com/login",
            threshold=threshold,
        )


def test_custom_threshold_changes_classification(monkeypatch):
    fake_model = FakeModel((0.6, 0.4))

    monkeypatch.setattr(inference, "load_model", lambda: fake_model)

    default_result = inference.predict_url("https://example.com/")
    custom_result = inference.predict_url(
        "https://example.com/",
        threshold=0.3,
    )

    assert default_result["label"] == "legitimate"
    assert custom_result["label"] == "phishing"


def test_load_model_reports_missing_artifact(monkeypatch, tmp_path):
    missing_path = tmp_path / "missing.joblib"

    monkeypatch.setattr(inference, "MODEL_PATH", missing_path)

    with pytest.raises(FileNotFoundError):
        inference.load_model()


def test_load_model_caches_loaded_artifact(monkeypatch, tmp_path):
    import joblib

    model_path = tmp_path / "fake_model.joblib"
    fake_model = FakeModel()

    joblib.dump(fake_model, model_path)
    monkeypatch.setattr(inference, "MODEL_PATH", model_path)

    first = inference.load_model()
    second = inference.load_model()

    assert first is second
