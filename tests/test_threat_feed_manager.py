
"""
Tests for the Threat Feed Manager configuration loader.
"""

import json

import pytest

from src.threat_feed_manager import (
    get_enabled_feeds,
    get_feed_by_id,
    load_feed_config,
)


def create_config_file(tmp_path, config):
    """Create a temporary feed configuration for testing."""

    config_path = tmp_path / "threat_feeds.json"

    config_path.write_text(
        json.dumps(config),
        encoding="utf-8"
    )

    return config_path


def sample_config():
    """Return a minimal valid feed configuration."""

    return {
        "schema_version": 1,
        "feeds": [
            {
                "id": "test_feed",
                "name": "Test Feed",
                "enabled": True,
                "type": "url",
                "format": "text",
                "url": "https://example.com/feed.txt",
                "update_interval_minutes": 60
            },
            {
                "id": "disabled_feed",
                "name": "Disabled Feed",
                "enabled": False,
                "type": "domain",
                "format": "text",
                "url": "https://example.com/domains.txt",
                "update_interval_minutes": 120
            }
        ]
    }


def test_load_valid_configuration(tmp_path):
    """A valid configuration should load successfully."""

    config = sample_config()
    config_path = create_config_file(tmp_path, config)

    result = load_feed_config(config_path)

    assert result == config


def test_missing_configuration_file(tmp_path):
    """A missing configuration should raise FileNotFoundError."""

    missing_path = tmp_path / "missing.json"

    with pytest.raises(FileNotFoundError):
        load_feed_config(missing_path)


def test_invalid_json(tmp_path):
    """Malformed JSON should raise ValueError."""

    config_path = tmp_path / "invalid.json"
    config_path.write_text("{invalid json", encoding="utf-8")

    with pytest.raises(ValueError):
        load_feed_config(config_path)


def test_unsupported_schema_version(tmp_path):
    """Unsupported schema versions should be rejected."""

    config = sample_config()
    config["schema_version"] = 2

    config_path = create_config_file(tmp_path, config)

    with pytest.raises(ValueError):
        load_feed_config(config_path)


def test_duplicate_feed_ids(tmp_path):
    """Feed IDs must be unique."""

    config = sample_config()
    config["feeds"][1]["id"] = "test_feed"

    config_path = create_config_file(tmp_path, config)

    with pytest.raises(ValueError, match="Duplicate feed ID"):
        load_feed_config(config_path)


def test_invalid_feed_type(tmp_path):
    """Unsupported indicator types should be rejected."""

    config = sample_config()
    config["feeds"][0]["type"] = "unknown"

    config_path = create_config_file(tmp_path, config)

    with pytest.raises(ValueError):
        load_feed_config(config_path)


def test_invalid_feed_format(tmp_path):
    """Unsupported feed formats should be rejected."""

    config = sample_config()
    config["feeds"][0]["format"] = "xml"

    config_path = create_config_file(tmp_path, config)

    with pytest.raises(ValueError):
        load_feed_config(config_path)


def test_invalid_feed_url(tmp_path):
    """Non-HTTPS feed URLs should be rejected."""

    config = sample_config()
    config["feeds"][0]["url"] = "http://example.com/feed.txt"

    config_path = create_config_file(tmp_path, config)

    with pytest.raises(ValueError):
        load_feed_config(config_path)


def test_invalid_update_interval(tmp_path):
    """Update intervals must be positive integers."""

    config = sample_config()
    config["feeds"][0]["update_interval_minutes"] = 0

    config_path = create_config_file(tmp_path, config)

    with pytest.raises(ValueError):
        load_feed_config(config_path)


def test_boolean_update_interval_rejected(tmp_path):
    """Boolean values must not be accepted as update intervals."""

    config = sample_config()
    config["feeds"][0]["update_interval_minutes"] = True

    config_path = create_config_file(tmp_path, config)

    with pytest.raises(ValueError):
        load_feed_config(config_path)


def test_get_enabled_feeds(tmp_path):
    """Only enabled feeds should be returned."""

    config = sample_config()
    config_path = create_config_file(tmp_path, config)

    loaded_config = load_feed_config(config_path)

    enabled = get_enabled_feeds(loaded_config)

    assert len(enabled) == 1
    assert enabled[0]["id"] == "test_feed"


def test_get_feed_by_id(tmp_path):
    """A feed should be retrievable using its unique ID."""

    config = sample_config()
    config_path = create_config_file(tmp_path, config)

    loaded_config = load_feed_config(config_path)

    feed = get_feed_by_id("test_feed", loaded_config)

    assert feed is not None
    assert feed["name"] == "Test Feed"


def test_get_nonexistent_feed(tmp_path):
    """A nonexistent feed ID should return None."""

    config = sample_config()
    config_path = create_config_file(tmp_path, config)

    loaded_config = load_feed_config(config_path)

    assert get_feed_by_id("not_found", loaded_config) is None
#==============================

# ---------------------------------------------------------
# Tests for downloading plain-text threat intelligence feeds
# ---------------------------------------------------------

class FakeResponse:
    """Simulate an HTTP response without making a real request."""

    def __init__(
        self,
        content,
        content_type="text/plain; charset=utf-8"
    ):
        # Store the simulated response headers.
        self.headers = {"Content-Type": content_type}

        # Store the URL returned by the simulated server.
        self.url = "https://example.com/feed.txt"

        # Store the response content as byte chunks.
        self.content = content

        # Track whether the response was closed.
        self.closed = False

    def raise_for_status(self):
        """Simulate a successful HTTP status."""
        return None

    def iter_content(self, chunk_size=8192):
        """Return the simulated content in chunks."""
        yield self.content

    def close(self):
        """Mark the response as closed."""
        self.closed = True


def test_download_text_feed_success(monkeypatch):
    """A valid text feed should download successfully."""

    from src.threat_feed_manager import download_text_feed

    # Prepare a simulated text feed.
    fake_response = FakeResponse(
        b"https://malicious-example.com/login\n"
        b"https://another-example.com/\n"
    )

    # Replace requests.get so no real HTTP request is made.
    monkeypatch.setattr(
        "src.threat_feed_manager.requests.get",
        lambda *args, **kwargs: fake_response
    )

    # Define a valid feed configuration.
    feed = {
        "id": "test_feed",
        "format": "text",
        "url": "https://example.com/feed.txt"
    }

    # Download the simulated feed.
    result = download_text_feed(feed)

    # Verify the returned metadata and content.
    assert result["feed_id"] == "test_feed"
    assert "malicious-example.com" in result["content"]
    assert result["bytes_downloaded"] > 0

    # Verify that the response was closed.
    assert fake_response.closed is True


def test_download_rejects_non_text_content(monkeypatch):
    """HTML or unsupported response types should be rejected."""

    from src.threat_feed_manager import download_text_feed

    fake_response = FakeResponse(
        b"some content",
        content_type="application/json"
    )

    monkeypatch.setattr(
        "src.threat_feed_manager.requests.get",
        lambda *args, **kwargs: fake_response
    )

    feed = {
        "id": "test_feed",
        "format": "text",
        "url": "https://example.com/feed.txt"
    }

    with pytest.raises(ValueError, match="Unexpected feed content type"):
        download_text_feed(feed)

    assert fake_response.closed is True


def test_download_rejects_empty_feed(monkeypatch):
    """An empty response should not be accepted as a valid feed."""

    from src.threat_feed_manager import download_text_feed

    fake_response = FakeResponse(b"")

    monkeypatch.setattr(
        "src.threat_feed_manager.requests.get",
        lambda *args, **kwargs: fake_response
    )

    feed = {
        "id": "test_feed",
        "format": "text",
        "url": "https://example.com/feed.txt"
    }

    with pytest.raises(ValueError, match="empty"):
        download_text_feed(feed)

    assert fake_response.closed is True


def test_download_rejects_html_error_page(monkeypatch):
    """An HTML page must not be mistaken for a text feed."""

    from src.threat_feed_manager import download_text_feed

    fake_response = FakeResponse(
        b"<!DOCTYPE html><html><body>Error</body></html>"
    )

    monkeypatch.setattr(
        "src.threat_feed_manager.requests.get",
        lambda *args, **kwargs: fake_response
    )

    feed = {
        "id": "test_feed",
        "format": "text",
        "url": "https://example.com/feed.txt"
    }

    with pytest.raises(ValueError, match="HTML page"):
        download_text_feed(feed)

    assert fake_response.closed is True


def test_download_rejects_oversized_feed(monkeypatch):
    """A feed exceeding the size limit should be rejected."""

    from src.threat_feed_manager import download_text_feed

    fake_response = FakeResponse(b"A" * 100)

    monkeypatch.setattr(
        "src.threat_feed_manager.requests.get",
        lambda *args, **kwargs: fake_response
    )

    feed = {
        "id": "test_feed",
        "format": "text",
        "url": "https://example.com/feed.txt"
    }

    # Set a small size limit to test the protection.
    with pytest.raises(ValueError, match="maximum size"):
        download_text_feed(
            feed,
            max_bytes=50
        )

    assert fake_response.closed is True


def test_download_rejects_invalid_url():
    """The downloader must reject URLs that do not use HTTPS."""

    from src.threat_feed_manager import download_text_feed

    feed = {
        "id": "test_feed",
        "format": "text",
        "url": "http://example.com/feed.txt"
    }

    with pytest.raises(ValueError, match="HTTPS"):
        download_text_feed(feed)


def test_download_rejects_unsupported_format():
    """The text downloader must reject unsupported feed formats."""

    from src.threat_feed_manager import download_text_feed

    feed = {
        "id": "test_feed",
        "format": "json_api",
        "url": "https://example.com/feed.json"
    }

    with pytest.raises(ValueError, match="plain-text"):
        download_text_feed(feed)


def test_download_uses_configured_timeout(monkeypatch):
    """The downloader should pass its timeout to requests.get."""

    from src.threat_feed_manager import download_text_feed

    fake_response = FakeResponse(b"https://example.com/login\n")

    # Capture the arguments passed to requests.get.
    captured = {}

    def fake_get(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return fake_response

    monkeypatch.setattr(
        "src.threat_feed_manager.requests.get",
        fake_get
    )

    feed = {
        "id": "test_feed",
        "format": "text",
        "url": "https://example.com/feed.txt"
    }

    download_text_feed(feed, timeout=30)

    # Verify the timeout and streaming settings.
    assert captured["timeout"] == 30
    assert captured["stream"] is True
    assert captured["headers"]["User-Agent"] == (
        "PhishingDetectionSystem/1.0"
    )

    assert fake_response.closed is True
#==================================
