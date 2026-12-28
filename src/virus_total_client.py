
"""
VirusTotal file reputation client.

Looks up existing file reports by SHA-256.
This module never uploads or downloads attachment files.
"""

import os
import re

import requests
from dotenv import load_dotenv


from pathlib import Path

load_dotenv(Path(__file__).resolve().parents[1] / ".env")

VIRUSTOTAL_API_URL = "https://www.virustotal.com/api/v3/files"
DEFAULT_TIMEOUT = 10


def lookup_file_hash(sha256: str) -> dict:
    """
    Retrieve a VirusTotal report for a SHA-256 hash.

    Returns a normalized result with:
      status: malicious, clean, unknown, or error
      sha256: queried hash
      source: VirusTotal
      detection_stats: available analysis counts
      error: error details when applicable

    No file is uploaded or downloaded.
    """

    result = {
        "status": "unknown",
        "sha256": sha256,
        "source": "VirusTotal",
        "detection_stats": None,
        "error": None,
    }

    # Validate the hash before making an API request.
    if not isinstance(sha256, str) or not re.fullmatch(
        r"[a-fA-F0-9]{64}", sha256
    ):
        result["status"] = "error"
        result["error"] = "Invalid SHA-256 hash."
        return result

    api_key = os.getenv("VIRUSTOTAL_API_KEY")

    if not api_key:
        result["status"] = "error"
        result["error"] = "VirusTotal API key is not configured."
        return result

    try:
        timeout = float(
            os.getenv("VIRUSTOTAL_TIMEOUT", DEFAULT_TIMEOUT)
        )

        response = requests.get(
            f"{VIRUSTOTAL_API_URL}/{sha256.lower()}",
            headers={
                "accept": "application/json",
                "x-apikey": api_key,
            },
            timeout=timeout,
        )

        if response.status_code == 404:
            result["status"] = "unknown"
            result["error"] = "File hash not found in VirusTotal."
            return result

        if response.status_code == 429:
            result["status"] = "error"
            result["error"] = "VirusTotal API rate limit exceeded."
            return result

        response.raise_for_status()

        payload = response.json()
        attributes = payload.get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats")

        if not isinstance(stats, dict):
            result["status"] = "unknown"
            result["error"] = "VirusTotal report has no analysis statistics."
            return result

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)

        result["detection_stats"] = {
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0),
            "timeout": stats.get("timeout", 0),
        }

        # Positive malicious detections establish a malicious verdict.
        if malicious > 0:
            result["status"] = "malicious"

        # Suspicious-only results are not treated as confirmed malicious.
        elif suspicious > 0:
            result["status"] = "unknown"
            result["error"] = (
                "VirusTotal reports suspicious detections, "
                "but no confirmed malicious detections."
            )

        # A clean verdict requires at least one completed
        # harmless or undetected analysis and no malicious
        # or suspicious detections. Timeouts are not evidence
        # of a clean file.
        elif (
            stats.get("harmless", 0) + stats.get("undetected", 0) > 0
        ):
            result["status"] = "clean"

        return result

    except requests.exceptions.Timeout:
        result["status"] = "error"
        result["error"] = "VirusTotal request timed out."

    except requests.exceptions.HTTPError as exc:
        result["status"] = "error"
        result["error"] = f"VirusTotal HTTP error: {exc}"

    except requests.exceptions.RequestException as exc:
        result["status"] = "error"
        result["error"] = f"VirusTotal connection error: {exc}"

    except (ValueError, TypeError) as exc:
        result["status"] = "error"
        result["error"] = f"Invalid VirusTotal response: {exc}"

    return result
