
"""
Splunk SIEM integration using HTTP Event Collector (HEC).

This module converts phishing analysis results into structured SIEM events
and optionally forwards them to Splunk. SIEM delivery failures never modify
or interrupt the original detection analysis.
"""

import os
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

import requests
from dotenv import load_dotenv

from src.mitre_attack_mapper import map_mitre_attack


# Load local environment variables from the project .env file.
load_dotenv()


HEC_EVENT_ENDPOINT = "/services/collector/event"


def get_splunk_config() -> dict:
    """
    Read Splunk connection settings from environment variables.

    TLS certificate verification is enabled by default. SPLUNK_CA_CERT
    can point to a trusted CA certificate bundle when required.
    """
    base_url = os.getenv("SPLUNK_HEC_URL", "").strip().rstrip("/")
    token = os.getenv("SPLUNK_HEC_TOKEN", "").strip()

    try:
        timeout = float(os.getenv("SPLUNK_TIMEOUT", "10"))
    except ValueError:
        timeout = 10.0

    ca_cert = os.getenv("SPLUNK_CA_CERT", "").strip()

    return {
        "base_url": base_url,
        "token": token,
        "index": os.getenv("SPLUNK_INDEX", "main").strip(),
        "source": os.getenv(
            "SPLUNK_SOURCE", "phishing_detection_system"
        ).strip(),
        "sourcetype": os.getenv("SPLUNK_SOURCETYPE", "_json").strip(),
        "timeout": timeout,
        "verify": ca_cert if ca_cert else True,
    }


def create_siem_event(
    analysis_result: dict,
    email_metadata: Optional[dict] = None,
    mitre_mappings: Optional[list] = None,
    parsed_email: Optional[dict] = None,
) -> dict:
    """
    Convert a Detection Engine result into a normalized SIEM event.

    Raw email bodies and attachment contents are deliberately excluded.
    Email metadata is optional and should contain only approved fields.
    """
    if not isinstance(analysis_result, dict):
        raise ValueError("analysis_result must be a dictionary.")

    risk = analysis_result.get("risk_assessment", {})
    if not isinstance(risk, dict):
        raise ValueError("risk_assessment must be a dictionary.")

    findings = risk.get("findings", [])
    if not isinstance(findings, list):
        raise ValueError("risk_assessment findings must be a list.")

    # Reuse the existing conservative MITRE mapper unless mappings
    # have already been supplied by the caller.
    if mitre_mappings is None:
        mitre_mappings = map_mitre_attack(
            analysis_result,
            parsed_email=parsed_email,
        )

    if not isinstance(mitre_mappings, list):
        raise ValueError("mitre_mappings must be a list.")

    # Collect URLs observed by the URL analysis layer.
    url_analysis = analysis_result.get("url_analysis", [])
    urls = []

    if isinstance(url_analysis, list):
        for item in url_analysis:
            if isinstance(item, dict):
                url = item.get("url")
                if isinstance(url, str) and url not in urls:
                    urls.append(url)

    # Extract a compact list of rule identifiers for quick SIEM searches.
    rule_ids = []
    for finding in findings:
        if isinstance(finding, dict):
            rule_id = finding.get("rule_id")
            if isinstance(rule_id, str) and rule_id not in rule_ids:
                rule_ids.append(rule_id)

    # Only explicitly approved metadata fields are forwarded.
    safe_metadata = {}
    if isinstance(email_metadata, dict):
        for field in ("sender", "subject", "message_id"):
            value = email_metadata.get(field)
            if isinstance(value, str):
                safe_metadata[field] = value

    event = {
        "event_id": str(uuid.uuid4()),
        "event_type": "phishing_analysis",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "risk_assessment": {
            "risk_score": risk.get("risk_score"),
            "raw_score": risk.get("raw_score"),
            "severity": risk.get("severity"),
            "total_findings": risk.get("total_findings"),
            "category_counts": risk.get("category_counts", {}),
        },
        "email_metadata": safe_metadata,
        "findings": findings,
        "rule_ids": rule_ids,
        "iocs": {
            "urls": urls,
        },
        "threat_intelligence": analysis_result.get(
            "threat_intelligence", []
        ),
        "mitre_attack": mitre_mappings,
    }

    return event


def validate_siem_event(event: dict) -> bool:
    """
    Validate the minimum structure required for a SIEM event.

    Raises ValueError with a useful explanation when validation fails.
    """
    if not isinstance(event, dict):
        raise ValueError("SIEM event must be a dictionary.")

    required_fields = (
        "event_id",
        "event_type",
        "timestamp",
        "risk_assessment",
        "findings",
        "rule_ids",
        "iocs",
        "threat_intelligence",
        "mitre_attack",
    )

    for field in required_fields:
        if field not in event:
            raise ValueError(f"Missing required SIEM event field: {field}")

    if not isinstance(event["risk_assessment"], dict):
        raise ValueError("risk_assessment must be a dictionary.")

    if not isinstance(event["findings"], list):
        raise ValueError("findings must be a list.")

    if not isinstance(event["rule_ids"], list):
        raise ValueError("rule_ids must be a list.")

    if not isinstance(event["iocs"], dict):
        raise ValueError("iocs must be a dictionary.")

    if not isinstance(event["threat_intelligence"], (list, dict)):
        raise ValueError("threat_intelligence must be a list or dictionary.")

    if not isinstance(event["mitre_attack"], list):
        raise ValueError("mitre_attack must be a list.")

    return True


def format_hec_payload(event: dict, config: Optional[dict] = None) -> dict:
    """
    Wrap a normalized event in the Splunk HEC JSON event envelope.

    The event timestamp is supplied separately as HEC metadata.
    """
    validate_siem_event(event)

    config = config or get_splunk_config()

    return {
        "time": datetime.fromisoformat(
            event["timestamp"].replace("Z", "+00:00")
        ).timestamp(),
        "host": config.get("source", "phishing_detection_system"),
        "source": config.get("source", "phishing_detection_system"),
        "sourcetype": config.get("sourcetype", "_json"),
        "index": config.get("index", "main"),
        "event": event,
    }


def send_to_splunk(
    event: dict,
    config: Optional[dict] = None,
) -> dict:
    """
    Send one SIEM event to Splunk HEC.

    Returns a delivery result and never raises network-related exceptions
    to the caller. TLS verification remains enabled unless a CA bundle
    path is explicitly configured.
    """
    config = config or get_splunk_config()

    base_url = config.get("base_url", "").strip().rstrip("/")
    token = config.get("token", "").strip()

    if not base_url or not token:
        return {
            "status": "not_configured",
            "message": "Splunk HEC URL or token is not configured.",
            "status_code": None,
        }

    try:
        validate_siem_event(event)

        if not base_url.lower().startswith("https://"):
            return {
                "status": "failed",
                "message": "Splunk HEC URL must use HTTPS.",
                "status_code": None,
            }

        payload = format_hec_payload(event, config)
        endpoint = f"{base_url}{HEC_EVENT_ENDPOINT}"

        response = requests.post(
            endpoint,
            json=payload,
            headers={
                "Authorization": f"Splunk {token}",
                "Content-Type": "application/json",
            },
            timeout=config.get("timeout", 10),
            verify=config.get("verify", True),
        )

        response.raise_for_status()

        try:
            response_data = response.json()
        except ValueError:
            return {
                "status": "failed",
                "message": "Splunk returned an invalid JSON response.",
                "status_code": response.status_code,
            }

        # Ensure Splunk returned a JSON object before checking its fields.
        if not isinstance(response_data, dict):
            return {
                "status": "failed",
                "message": "Splunk returned an unexpected response format.",
                "status_code": response.status_code,
            }

        if (
            response_data.get("text") == "Success"
            and response_data.get("code") == 0
        ):
            return {
                "status": "success",
                "message": "Event accepted by Splunk HEC.",
                "status_code": response.status_code,
            }

        return {
            "status": "failed",
            "message": "Splunk HEC did not confirm event acceptance.",
            "status_code": response.status_code,
        }

    except ValueError as exc:
        return {
            "status": "failed",
            "message": str(exc),
            "status_code": None,
        }

    except requests.RequestException as exc:
        # Avoid returning request headers or credentials in error details.
        return {
            "status": "failed",
            "message": f"Splunk connection error: {type(exc).__name__}",
            "status_code": None,
        }


def forward_analysis_to_splunk(
    analysis_result: dict,
    email_metadata: Optional[dict] = None,
    mitre_mappings: Optional[list] = None,
) -> dict:
    """
    Create and forward a normalized analysis event to Splunk.

    Accepts MITRE mappings from the orchestration layer so the
    same mappings can be included in both the case report and SIEM event.
    """

    try:
        event = create_siem_event(
            analysis_result=analysis_result,
            email_metadata=email_metadata,
            mitre_mappings=mitre_mappings,
        )

    except (ValueError, TypeError) as exc:
        return {
            "status": "failed",
            "message": f"Could not create SIEM event: {exc}",
            "status_code": None,
        }

    return send_to_splunk(event)
