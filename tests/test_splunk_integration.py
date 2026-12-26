
"""Unit tests for the Splunk HEC integration."""

from datetime import datetime
from unittest.mock import Mock, patch

import requests
import pytest

from src.splunk_integration import (
    create_siem_event,
    validate_siem_event,
    format_hec_payload,
    send_to_splunk,
    forward_analysis_to_splunk,
)


@pytest.fixture
def sample_analysis():
    """Provide a representative Detection Engine result."""
    return {
        "header_analysis": {},
        "url_analysis": [
            {
                "url": "https://example-phishing.test/login",
                "features": {},
                "patterns": {},
                "lookalike": {},
            },
            {
                "url": "https://example-phishing.test/login",
                "features": {},
                "patterns": {},
                "lookalike": {},
            },
        ],
        "threat_intelligence": [
            {
                "url": "https://example-phishing.test/login",
                "threat_intelligence": {
                    "status": "matched",
                    "matches": [],
                },
            }
        ],
        "content_analysis": {},
        "risk_assessment": {
            "risk_score": 85,
            "raw_score": 90,
            "adjusted_score": 90,
            "severity": "critical",
            "total_findings": 2,
            "category_counts": {"url": 1, "threat_intelligence": 1},
            "findings": [
                {
                    "rule_id": "TI-001",
                    "category": "threat_intelligence",
                    "title": "Known malicious indicator",
                    "description": "The URL matched a local threat feed.",
                    "points": 50,
                    "evidence": {
                        "url": "https://example-phishing.test/login"
                    },
                },
                {
                    "rule_id": "URL-005",
                    "category": "url",
                    "title": "Lookalike domain",
                    "description": "A lookalike domain was detected.",
                    "points": 25,
                    "evidence": {
                        "url": "https://example-phishing.test/login"
                    },
                },
            ],
        },
    }


@pytest.fixture
def splunk_config():
    """Provide non-secret test configuration."""
    return {
        "base_url": "https://127.0.0.1:8088",
        "token": "test-hec-token",
        "index": "main",
        "source": "phishing_detection_system",
        "sourcetype": "_json",
        "timeout": 10,
        "verify": True,
    }


def test_create_siem_event_contains_analysis(sample_analysis):
    event = create_siem_event(sample_analysis, mitre_mappings=[])

    assert event["event_type"] == "phishing_analysis"
    assert event["risk_assessment"]["risk_score"] == 85
    assert event["risk_assessment"]["severity"] == "critical"
    assert len(event["findings"]) == 2
    assert event["rule_ids"] == ["TI-001", "URL-005"]
    assert event["mitre_attack"] == []


def test_create_siem_event_deduplicates_urls(sample_analysis):
    event = create_siem_event(sample_analysis, mitre_mappings=[])

    assert event["iocs"]["urls"] == [
        "https://example-phishing.test/login"
    ]


def test_create_siem_event_includes_only_approved_email_metadata(
    sample_analysis,
):
    metadata = {
        "sender": "security@example.test",
        "subject": "Account verification",
        "message_id": "<message@example.test>",
        "raw_email": "This must not be forwarded.",
        "password": "must-not-be-forwarded",
    }

    event = create_siem_event(
        sample_analysis,
        email_metadata=metadata,
        mitre_mappings=[],
    )

    assert event["email_metadata"] == {
        "sender": "security@example.test",
        "subject": "Account verification",
        "message_id": "<message@example.test>",
    }
    assert "raw_email" not in event
    assert "password" not in event


def test_create_siem_event_does_not_modify_analysis(sample_analysis):
    original_findings = list(
        sample_analysis["risk_assessment"]["findings"]
    )
    original_score = sample_analysis["risk_assessment"]["risk_score"]

    create_siem_event(sample_analysis, mitre_mappings=[])

    assert sample_analysis["risk_assessment"]["findings"] == original_findings
    assert sample_analysis["risk_assessment"]["risk_score"] == original_score


def test_create_siem_event_rejects_invalid_input():
    with pytest.raises(ValueError):
        create_siem_event("invalid")


def test_create_siem_event_rejects_invalid_findings(sample_analysis):
    sample_analysis["risk_assessment"]["findings"] = "invalid"

    with pytest.raises(ValueError):
        create_siem_event(sample_analysis)


def test_validate_siem_event_accepts_valid_event(sample_analysis):
    event = create_siem_event(sample_analysis, mitre_mappings=[])

    assert validate_siem_event(event) is True


def test_validate_siem_event_rejects_missing_field(sample_analysis):
    event = create_siem_event(sample_analysis, mitre_mappings=[])
    del event["event_id"]

    with pytest.raises(ValueError, match="event_id"):
        validate_siem_event(event)


def test_validate_siem_event_rejects_invalid_findings(sample_analysis):
    event = create_siem_event(sample_analysis, mitre_mappings=[])
    event["findings"] = "invalid"

    with pytest.raises(ValueError, match="findings"):
        validate_siem_event(event)


def test_format_hec_payload_uses_expected_metadata(
    sample_analysis,
    splunk_config,
):
    event = create_siem_event(sample_analysis, mitre_mappings=[])
    payload = format_hec_payload(event, splunk_config)

    assert payload["host"] == "phishing_detection_system"
    assert payload["source"] == "phishing_detection_system"
    assert payload["sourcetype"] == "_json"
    assert payload["index"] == "main"
    assert payload["event"] == event
    assert isinstance(payload["time"], float)


@patch("src.splunk_integration.requests.post")
def test_send_to_splunk_success(
    mock_post,
    sample_analysis,
    splunk_config,
):
    response = Mock()
    response.status_code = 200
    response.json.return_value = {"text": "Success", "code": 0}
    mock_post.return_value = response

    event = create_siem_event(sample_analysis, mitre_mappings=[])
    result = send_to_splunk(event, splunk_config)

    assert result["status"] == "success"
    mock_post.assert_called_once()

    args, kwargs = mock_post.call_args
    assert args[0] == (
        "https://127.0.0.1:8088/services/collector/event"
    )
    assert kwargs["headers"]["Authorization"] == (
        "Splunk test-hec-token"
    )
    assert kwargs["verify"] is True
    assert kwargs["timeout"] == 10


@patch("src.splunk_integration.requests.post")
def test_send_to_splunk_uses_configured_ca_bundle(
    mock_post,
    sample_analysis,
    splunk_config,
):
    response = Mock()
    response.status_code = 200
    response.json.return_value = {"text": "Success", "code": 0}
    mock_post.return_value = response

    splunk_config["verify"] = "certificates/splunk-ca.pem"
    event = create_siem_event(sample_analysis, mitre_mappings=[])

    send_to_splunk(event, splunk_config)

    assert mock_post.call_args.kwargs["verify"] == (
        "certificates/splunk-ca.pem"
    )


def test_send_to_splunk_returns_not_configured(
    sample_analysis,
):
    event = create_siem_event(sample_analysis, mitre_mappings=[])

    result = send_to_splunk(
        event,
        {
            "base_url": "",
            "token": "",
        },
    )

    assert result["status"] == "not_configured"


@patch("src.splunk_integration.requests.post")
def test_send_to_splunk_rejects_http(
    mock_post,
    sample_analysis,
    splunk_config,
):
    splunk_config["base_url"] = "http://127.0.0.1:8088"
    event = create_siem_event(sample_analysis, mitre_mappings=[])

    result = send_to_splunk(event, splunk_config)

    assert result["status"] == "failed"
    assert "HTTPS" in result["message"]
    mock_post.assert_not_called()


@patch("src.splunk_integration.requests.post")
def test_send_to_splunk_handles_http_error(
    mock_post,
    sample_analysis,
    splunk_config,
):
    mock_post.side_effect = requests.HTTPError("HTTP error")
    event = create_siem_event(sample_analysis, mitre_mappings=[])

    result = send_to_splunk(event, splunk_config)

    assert result["status"] == "failed"
    assert result["message"].startswith("Splunk connection error:")


@patch("src.splunk_integration.requests.post")
def test_send_to_splunk_handles_timeout(
    mock_post,
    sample_analysis,
    splunk_config,
):
    mock_post.side_effect = requests.Timeout()
    event = create_siem_event(sample_analysis, mitre_mappings=[])

    result = send_to_splunk(event, splunk_config)

    assert result["status"] == "failed"
    assert "Timeout" in result["message"]


@patch("src.splunk_integration.requests.post")
def test_send_to_splunk_handles_invalid_response(
    mock_post,
    sample_analysis,
    splunk_config,
):
    response = Mock()
    response.status_code = 200
    response.json.side_effect = ValueError("Invalid JSON")
    mock_post.return_value = response

    event = create_siem_event(sample_analysis, mitre_mappings=[])

    result = send_to_splunk(event, splunk_config)

    assert result["status"] == "failed"
    assert "invalid JSON" in result["message"]


@patch("src.splunk_integration.requests.post")
def test_send_to_splunk_handles_hec_rejection(
    mock_post,
    sample_analysis,
    splunk_config,
):
    response = Mock()
    response.status_code = 200
    response.json.return_value = {
        "text": "Invalid token",
        "code": 4,
    }
    mock_post.return_value = response

    event = create_siem_event(sample_analysis, mitre_mappings=[])

    result = send_to_splunk(event, splunk_config)

    assert result["status"] == "failed"
    assert "did not confirm" in result["message"]


@patch("src.splunk_integration.requests.post")
def test_forward_analysis_to_splunk_does_not_raise_on_delivery_failure(
    mock_post,
    sample_analysis,
    monkeypatch,
):
    from src import splunk_integration

    monkeypatch.setattr(
        splunk_integration,
        "get_splunk_config",
        lambda: {
            "base_url": "https://127.0.0.1:8088",
            "token": "test-token",
            "index": "main",
            "source": "phishing_detection_system",
            "sourcetype": "_json",
            "timeout": 10,
            "verify": True,
        },
    )
    mock_post.side_effect = requests.ConnectionError()

    result = splunk_integration.forward_analysis_to_splunk(sample_analysis)

    assert result["status"] == "failed"


def test_forward_analysis_rejects_invalid_result():
    result = forward_analysis_to_splunk(None)

    assert result["status"] == "failed"
    assert "Could not create SIEM event" in result["message"]
    assert result["status_code"] is None


def test_format_hec_payload_uses_event_timestamp(
    sample_analysis,
    splunk_config,
):
    """Ensure the HEC payload preserves the original event timestamp."""
    event = create_siem_event(sample_analysis, mitre_mappings=[])

    # Use a fixed timestamp so the expected value is deterministic.
    event["timestamp"] = "2026-01-02T03:04:05+00:00"

    payload = format_hec_payload(event, splunk_config)

    expected_timestamp = datetime.fromisoformat(
        event["timestamp"]
    ).timestamp()

    assert payload["time"] == expected_timestamp


def test_send_to_splunk_handles_unexpected_response_format(
    monkeypatch,
    sample_analysis,
    splunk_config,
):
    """Ensure an unexpected JSON response doesn't cause an exception."""
    # Reuse the same configuration and mock setup
    # from your existing send_to_splunk success test.

    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = []
    mock_response.raise_for_status.return_value = None

    monkeypatch.setattr(
        "src.splunk_integration.requests.post",
        Mock(return_value=mock_response),
    )
    event = create_siem_event(sample_analysis, mitre_mappings=[])

    result = send_to_splunk(event, splunk_config)

    assert result["status"] == "failed"
    assert result["message"] == (
        "Splunk returned an unexpected response format."
    )
    assert result["status_code"] == 200


def test_forward_analysis_to_splunk_passes_explicit_mitre_mappings(
    sample_analysis,
):
    """Forwarding must preserve the MITRE mappings supplied by orchestration."""

    mappings = [
        {
            "technique_id": "T1566.002",
            "technique_name": "Spearphishing Link",
        }
    ]

    with patch(
        "src.splunk_integration.send_to_splunk"
    ) as mock_send:
        mock_send.return_value = {
            "status": "success",
            "message": "Event accepted by Splunk HEC.",
        }

        result = forward_analysis_to_splunk(
            sample_analysis,
            email_metadata={"sender": "test@example.test"},
            mitre_mappings=mappings,
        )

    assert result["status"] == "success"

    forwarded_event = mock_send.call_args.args[0]
    assert forwarded_event["mitre_attack"] == mappings

def test_forward_analysis_to_splunk_automatically_maps_mitre(
    sample_analysis,
):
    """Forwarding without supplied mappings must use the automatic mapper."""

    with patch(
        "src.splunk_integration.send_to_splunk"
    ) as mock_send:
        mock_send.return_value = {
            "status": "success",
            "message": "Event accepted by Splunk HEC.",
        }

        result = forward_analysis_to_splunk(sample_analysis)

    assert result["status"] == "success"

    forwarded_event = mock_send.call_args.args[0]
    assert isinstance(forwarded_event["mitre_attack"], list)