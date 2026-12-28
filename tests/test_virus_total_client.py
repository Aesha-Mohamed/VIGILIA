
import hashlib
from unittest.mock import Mock, patch

from src.virus_total_client import lookup_file_hash


TEST_HASH = hashlib.sha256(b"test attachment").hexdigest()


@patch("src.virus_total_client.requests.get")
@patch("src.virus_total_client.os.getenv")
def test_malicious_file_hash(mock_getenv, mock_request):
    mock_getenv.side_effect = lambda key, default=None: (
        "test-api-key" if key == "VIRUSTOTAL_API_KEY" else default
    )

    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 5,
                    "suspicious": 1,
                    "harmless": 10,
                    "undetected": 20,
                    "timeout": 0,
                }
            }
        }
    }
    mock_request.return_value = mock_response

    result = lookup_file_hash(TEST_HASH)

    assert result["status"] == "malicious"
    assert result["detection_stats"]["malicious"] == 5


@patch("src.virus_total_client.requests.get")
@patch("src.virus_total_client.os.getenv")
def test_clean_file_hash(mock_getenv, mock_request):
    mock_getenv.side_effect = lambda key, default=None: (
        "test-api-key" if key == "VIRUSTOTAL_API_KEY" else default
    )

    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 20,
                    "undetected": 30,
                    "timeout": 0,
                }
            }
        }
    }
    mock_request.return_value = mock_response

    result = lookup_file_hash(TEST_HASH)

    assert result["status"] == "clean"


@patch("src.virus_total_client.requests.get")
@patch("src.virus_total_client.os.getenv")
def test_suspicious_only_is_unknown(mock_getenv, mock_request):
    mock_getenv.side_effect = lambda key, default=None: (
        "test-api-key" if key == "VIRUSTOTAL_API_KEY" else default
    )

    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 0,
                    "suspicious": 2,
                    "harmless": 0,
                    "undetected": 0,
                    "timeout": 0,
                }
            }
        }
    }
    mock_request.return_value = mock_response

    result = lookup_file_hash(TEST_HASH)

    assert result["status"] == "unknown"


@patch("src.virus_total_client.os.getenv", return_value=None)
def test_missing_api_key(mock_getenv):
    result = lookup_file_hash(TEST_HASH)

    assert result["status"] == "error"
    assert "not configured" in result["error"]


def test_invalid_hash():
    result = lookup_file_hash("not-a-valid-hash")

    assert result["status"] == "error"
    assert result["error"] == "Invalid SHA-256 hash."


@patch("src.virus_total_client.requests.get")
@patch("src.virus_total_client.os.getenv")
def test_hash_not_found(mock_getenv, mock_request):
    mock_getenv.side_effect = lambda key, default=None: (
        "test-api-key" if key == "VIRUSTOTAL_API_KEY" else default
    )

    mock_response = Mock()
    mock_response.status_code = 404
    mock_request.return_value = mock_response

    result = lookup_file_hash(TEST_HASH)

    assert result["status"] == "unknown"



@patch("src.virus_total_client.requests.get")
@patch("src.virus_total_client.os.getenv")
def test_timeout_only_report_is_unknown(mock_getenv, mock_request):
    mock_getenv.side_effect = lambda key, default=None: (
        "test-api-key" if key == "VIRUSTOTAL_API_KEY" else default
    )

    mock_response = Mock()
    mock_response.status_code = 200
    mock_response.json.return_value = {
        "data": {
            "attributes": {
                "last_analysis_stats": {
                    "malicious": 0,
                    "suspicious": 0,
                    "harmless": 0,
                    "undetected": 0,
                    "timeout": 10,
                }
            }
        }
    }
    mock_request.return_value = mock_response

    result = lookup_file_hash(TEST_HASH)

    assert result["status"] == "unknown"
    assert result["detection_stats"]["timeout"] == 10