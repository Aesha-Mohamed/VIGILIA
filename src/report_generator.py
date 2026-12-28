"""
Case and incident report generation module.

This module combines parsed email metadata, Detection Engine results,
threat-intelligence enrichment, and MITRE ATT&CK mappings into a
structured case report.

Reports can be exported as JSON for machine processing and Markdown
for analyst review.

The module does not perform response actions. It only recommends
actions based on the available detection evidence.
"""

import json
import ipaddress
import re
import uuid
from html import escape

from copy import deepcopy
from datetime import datetime, timezone
from email.utils import parseaddr
from pathlib import Path
from urllib.parse import urlsplit
from typing import Optional

from jinja2 import Environment, FileSystemLoader

from src.mitre_attack_mapper import map_mitre_attack

# Only these email headers are included in the report.
# Raw email bodies and attachment contents are deliberately excluded.
EMAIL_METADATA_FIELDS = (
    "from",
    "to",
    "cc",
    "subject",
    "date",
    "reply_to",
    "return_path",
    "message_id",
)

def _unique_strings(values: list) -> list:
    """
    Return unique non-empty strings while preserving their original order.

    This helper prevents duplicate IOCs from appearing in the report.
    """
    unique_values = []

    for value in values:
        if isinstance(value, str):
            cleaned_value = value.strip()

            if cleaned_value and cleaned_value not in unique_values:
                unique_values.append(cleaned_value)

    return unique_values

def _extract_email_metadata(parsed_email: dict) -> dict:
    """
    Extract approved email header fields and attachment metadata.

    The parsed body is intentionally excluded to avoid copying the
    complete email content into the incident report.
    """
    headers = parsed_email.get("headers", {})

    if not isinstance(headers, dict):
        headers = {}

    # Copy only the explicitly approved email header fields.
    metadata = {
        field: headers.get(field)
        for field in EMAIL_METADATA_FIELDS
        if headers.get(field) is not None
    }

    # Include attachment metadata without including attachment contents.
    attachments = parsed_email.get("attachments", [])

    if not isinstance(attachments, list):
        attachments = []

    metadata["attachments"] = [
        {
            "filename": attachment.get("filename"),
            "content_type": attachment.get("content_type"),
            "size": attachment.get("size"),
            "extension": attachment.get("extension"),
            "sha256": attachment.get("sha256"),
            "detected_type": attachment.get("detected_type"),
            "signature_mismatch": attachment.get("signature_mismatch"),
        }
        for attachment in attachments
        if isinstance(attachment, dict)
    ]

    return metadata

def _extract_iocs(parsed_email: dict, email_metadata: dict) -> dict:
    """
    Collect indicators of compromise available from the parsed email.

    URLs are taken from the Email Parser output. Hostnames are extracted
    locally from those URLs; no DNS lookups or network requests occur.
    """
    # Retrieve the URLs extracted by the Email Parser.
    parsed_urls = parsed_email.get("urls", [])

    if not isinstance(parsed_urls, list):
        parsed_urls = []

    urls = _unique_strings(parsed_urls)

    # Collect hostnames from URLs without visiting their destinations.
    domains = []

    for url in urls:
        try:
            hostname = urlsplit(url).hostname

            if not hostname:
                continue

            hostname = hostname.lower().rstrip(".")

            # Keep hostnames, but do not classify literal IP addresses
            # as domain names.
            try:
                ipaddress.ip_address(hostname)
            except ValueError:
                if hostname not in domains:
                    domains.append(hostname)

        except ValueError:
            # Ignore malformed URLs instead of failing report generation.
            continue

    # Extract the sender address from the visible From header.
    sender_header = email_metadata.get("from", "")
    sender_address = parseaddr(sender_header)[1] if isinstance(
        sender_header, str
    ) else ""

    sender_addresses = _unique_strings([sender_address])

    return {
        "urls": urls,
        "domains": domains,
        "sender_addresses": sender_addresses,
    }

def _generate_response_recommendations(
    severity: str,
    findings: list,
    iocs: dict,
) -> list:
    """
    Generate response recommendations based on the analysis results.

    These are suggestions for an analyst. No blocking, quarantining,
    account changes, or other response actions are performed here.
    """
    recommendations = []

    # Normalize the severity before selecting recommendations.
    normalized_severity = (
        severity.lower() if isinstance(severity, str) else "unknown"
    )

    # High and critical cases require prompt analyst attention.
    if normalized_severity in ("critical", "high"):
        recommendations.extend([
            (
                "Prioritize this case for analyst investigation and "
                "review the supporting detection evidence."
            ),
            (
                "If the malicious indicators are confirmed, block the "
                "relevant URLs or domains using approved security controls."
            ),
            (
                "Search available email and security logs for other "
                "messages containing the same indicators."
            ),
            (
                "If the message reached users, consider notifying affected "
                "users and following the organization's incident-response "
                "procedure."
            ),
            (
                "Preserve the original email and relevant logs for "
                "investigation and evidence handling."
            ),
        ])

    # Medium cases need investigation before containment decisions.
    elif normalized_severity == "medium":
        recommendations.extend([
            (
                "Review the findings and supporting evidence before "
                "deciding whether containment is required."
            ),
            (
                "Verify the sender identity and inspect the identified "
                "URLs using approved analysis procedures."
            ),
            (
                "Search available logs for related messages or repeated "
                "indicators."
            ),
            (
                "Preserve the original email and investigation evidence."
            ),
        ])

    # Low cases still require context-aware review.
    elif normalized_severity == "low":
        recommendations.extend([
            (
                "Review the available findings and confirm whether they "
                "have a legitimate explanation."
            ),
            (
                "Retain the analysis results for reference and monitoring."
            ),
        ])

    # Avoid inventing a severity when the input does not provide one.
    else:
        recommendations.append(
            "Manually review the analysis results because the severity "
            "level is missing or unrecognized."
        )

    # Add an IOC-specific recommendation when indicators are available.
    if any(iocs.values()):
        recommendations.append(
            "Use the extracted indicators of compromise for controlled "
            "searches across available security logs and monitoring tools."
        )

    # Make the absence of findings clear to the analyst.
    if not findings:
        recommendations.append(
            "No detection findings were reported. Do not interpret this "
            "alone as proof that the email is safe."
        )

    return recommendations

def create_case_report(
    parsed_email: dict,
    analysis_result: dict,
    mitre_mappings: Optional[list] = None,
) -> dict:
    """
    Build a consolidated incident case from existing analysis results.

    Args:
        parsed_email:
            Dictionary returned by the Email Parser.

        analysis_result:
            Dictionary returned by analyze_parsed_email().

        mitre_mappings:
            Optional MITRE mapping results. If omitted, the existing
            MITRE mapper is called automatically.

    Returns:
        A structured dictionary containing case information,
        email metadata, risk assessment, findings, IOCs,
        threat intelligence, MITRE mappings, and recommendations.

    Raises:
        ValueError: If required input structures are invalid.
    """
    # Validate the two main inputs before processing their contents.
    if not isinstance(parsed_email, dict):
        raise ValueError("parsed_email must be a dictionary.")

    if not isinstance(analysis_result, dict):
        raise ValueError("analysis_result must be a dictionary.")

    # Retrieve and validate the risk assessment from the Detection Engine.
    risk_assessment = analysis_result.get("risk_assessment")

    if not isinstance(risk_assessment, dict):
        raise ValueError("analysis_result must contain a risk_assessment dictionary.")

    findings = risk_assessment.get("findings", [])

    if not isinstance(findings, list):
        raise ValueError("risk_assessment findings must be a list.")

    # Keep only dictionary findings in the report.
    valid_findings = [
        finding
        for finding in findings
        if isinstance(finding, dict)
    ]

    # Extract the approved email metadata.
    email_metadata = _extract_email_metadata(parsed_email)

    # Collect URLs, domains, and sender addresses as IOCs.
    iocs = _extract_iocs(parsed_email, email_metadata)

    # Generate MITRE mappings when the caller has not supplied them.
    if mitre_mappings is None:
        mitre_mappings = map_mitre_attack(
            analysis_result,
            parsed_email=parsed_email,
        )

    if not isinstance(mitre_mappings, list):
        raise ValueError("mitre_mappings must be a list.")

    # Retrieve threat-intelligence enrichment results.
    threat_intelligence = analysis_result.get(
        "threat_intelligence", []
    )

    if not isinstance(threat_intelligence, (list, dict)):
        raise ValueError(
            "threat_intelligence must be a list or dictionary."
        )

    # Read the final verdict from the Detection Engine.
    severity = risk_assessment.get("severity", "unknown")

    # Generate recommendations without performing response actions.
    recommendations = _generate_response_recommendations(
        severity=severity,
        findings=valid_findings,
        iocs=iocs,
    )

    # Generate a unique identifier for this incident case.
    case_id = str(uuid.uuid4())

    # Record the report creation time in UTC.
    created_at = datetime.now(timezone.utc).isoformat()

    # Preserve ML output separately from the rule-based risk assessment.
    ml_assessment = analysis_result.get("ml_assessment")

    if not isinstance(ml_assessment, dict):
        ml_assessment = {
            "status": "disabled",
            "model": "random_forest",
            "purpose": "informational_only",
            "score_impact": 0,
            "results": [],
            "errors": [],
        }

    # Build the complete structured case report.
    report = {
        "schema_version": "1.0",
        "case": {
            "case_id": case_id,
            "created_at": created_at,
            "status": "open",
            "title": (
                f"Phishing analysis case - "
                f"{severity.upper() if isinstance(severity, str) else 'UNKNOWN'}"
            ),
        },
        "email": email_metadata,
        "assessment": {
            "risk_score": risk_assessment.get("risk_score"),
            "raw_score": risk_assessment.get("raw_score"),
            "adjusted_score": risk_assessment.get("adjusted_score"),
            "severity": severity,
            "total_findings": risk_assessment.get(
                "total_findings", len(valid_findings)
            ),
            "category_counts": deepcopy(
                risk_assessment.get("category_counts", {})
            ),
        },
        "ml_assessment": deepcopy(ml_assessment),
        "findings": deepcopy(valid_findings),
        "iocs": iocs,
        "analysis": {
            key: deepcopy(analysis_result.get(key + "_analysis"))
            for key in ("header", "url", "content", "attachment")
        },
        "threat_intelligence": deepcopy(threat_intelligence),
        "mitre_attack": deepcopy(mitre_mappings),
        "response_recommendations": recommendations,
        "limitations": [
            (
                "The risk score is a rule-based heuristic and is not "
                "a calibrated probability of malicious activity."
            ),
            (
                "Recommendations are provided for analyst review. "
                "No containment or remediation actions are performed "
                "by this report generator."
            ),
            (
                "An absence of threat-intelligence matches does not "
                "establish that an indicator is safe."
            ),
        ],
    }

    return report

def generate_markdown_report(report: dict) -> str:
    """
    Convert a structured case report into a readable Markdown document.

    The generated document is intended for SOC analyst review.
    """
    # Validate the report before accessing its sections.
    if not isinstance(report, dict):
        raise ValueError("report must be a dictionary.")

    case = report.get("case", {})
    email = report.get("email", {})
    assessment = report.get("assessment", {})
    iocs = report.get("iocs", {})

    if not all(
        isinstance(section, dict)
        for section in (case, email, assessment, iocs)
    ):
        raise ValueError("Report contains invalid section structures.")

    # Start the Markdown report with its case identification.
    lines = [
        "# Phishing Incident Report",
        "",
        "## Case Information",
        "",
        f"- **Case ID:** {case.get('case_id', 'N/A')}",
        f"- **Created At (UTC):** {case.get('created_at', 'N/A')}",
        f"- **Status:** {case.get('status', 'N/A')}",
        f"- **Title:** {case.get('title', 'N/A')}",
        "",
        "## Email Summary",
        "",
    ]

    # Display the available email metadata.
    email_labels = {
        "from": "From",
        "to": "To",
        "cc": "CC",
        "subject": "Subject",
        "date": "Date",
        "reply_to": "Reply-To",
        "return_path": "Return-Path",
        "message_id": "Message ID",
    }

    for field, label in email_labels.items():
        value = email.get(field)

        if value is not None:
            lines.append(f"- **{label}:** {value}")

    # Display attachment metadata without attachment contents.
    attachments = email.get("attachments", [])

    lines.extend(["", "### Attachments", ""])

    if attachments:
        for attachment in attachments:
            if isinstance(attachment, dict):
                lines.append(
                    "- **Filename:** "
                    f"{attachment.get('filename', 'N/A')} | "
                    f"**Type:** {attachment.get('content_type', 'N/A')} | "
                    f"**Size:** {attachment.get('size', 0)} bytes"
                )
    else:
        lines.append("No attachment metadata available.")

    # Display the risk score and severity.
    lines.extend([
        "",
        "## Risk Assessment",
        "",
        f"- **Risk Score:** {assessment.get('risk_score', 'N/A')}/100",
        f"- **Severity:** {assessment.get('severity', 'N/A')}",
        f"- **Raw Score:** {assessment.get('raw_score', 'N/A')}",
        f"- **Total Findings:** {assessment.get('total_findings', 0)}",
        "",
        "## Detection Findings",
        "",
    ])

    # List each finding with its rule, explanation, and evidence.
    findings = report.get("findings", [])

    if findings:
        for index, finding in enumerate(findings, start=1):
            if not isinstance(finding, dict):
                continue

            lines.extend([
                f"### {index}. {finding.get('title', 'Untitled finding')}",
                "",
                f"- **Rule ID:** {finding.get('rule_id', 'N/A')}",
                f"- **Category:** {finding.get('category', 'N/A')}",
                f"- **Points:** {finding.get('points', 'N/A')}",
                f"- **Description:** {finding.get('description', 'N/A')}",
                "",
                "**Evidence:**",
                "",
                "```json",
                json.dumps(
                    finding.get("evidence", {}),
                    indent=2,
                    ensure_ascii=False,
                    default=str,
                ),
                "```",
                "",
            ])
    else:
        lines.append("No detection findings were reported.")
        
        
    # Display static attachment analysis separately from general findings.
    analysis = report.get("analysis", {})
    if not isinstance(analysis, dict):
        analysis = {}

    attachment_analysis = analysis.get("attachment", {})
    if not isinstance(attachment_analysis, dict):
        attachment_analysis = {}

    analyzed_attachments = attachment_analysis.get("attachments", [])
    if not isinstance(analyzed_attachments, list):
        analyzed_attachments = []

    lines.extend([
        "## Attachment Analysis",
        "",
        "Static inspection only. Attachments were not opened, extracted, "
        "or executed.",
        "",
        f"- **Attachments analyzed:** "
        f"{attachment_analysis.get('total', len(analyzed_attachments))}",
        "",
    ])

    if not analyzed_attachments:
        lines.append("No attachments found.")
        lines.append("")
    else:
        for index, attachment in enumerate(
            analyzed_attachments, start=1
        ):
            if not isinstance(attachment, dict):
                continue

            lines.extend([
                f"### Attachment {index}: "
                f"{attachment.get('filename') or 'Unnamed attachment'}",
                "",
                f"- **Declared MIME type:** "
                f"{attachment.get('content_type') or 'Unknown'}",
                f"- **Extension:** "
                f"{attachment.get('extension') or 'Unknown'}",
                f"- **Size:** {attachment.get('size', 'Unknown')} bytes",
                f"- **SHA-256:** `{attachment.get('sha256') or 'Unavailable'}`",
                f"- **Recognized signature:** "
                f"{attachment.get('detected_type') or 'Unknown'}",
                f"- **Signature mismatch:** "
                f"{'Yes' if attachment.get('signature_mismatch') else 'No'}",
                f"- **Dangerous extension:** "
                f"{'Yes' if attachment.get('dangerous_extension') else 'No'}",
                f"- **Double extension:** "
                f"{'Yes' if attachment.get('double_extension') else 'No'}",
                "",
            ])

    lines.extend([
        "SHA-256 values are provided for identification and evidence only; "
        "they do not establish whether a file is malicious.",
        "",
    ])

    
    # Display experimental ML predictions separately from rule findings.
    ml = report.get("ml_assessment", {})
    if not isinstance(ml, dict):
        ml = {}

    ml_results = ml.get("results", [])
    if not isinstance(ml_results, list):
        ml_results = []

    ml_errors = ml.get("errors", [])
    if not isinstance(ml_errors, list):
        ml_errors = []

    ml_score = ml.get("score")
    highest_probability = ml.get("highest_url_phishing_probability")

    score_text = (
        f"{float(ml_score):.2f}%"
        if isinstance(ml_score, (int, float))
        else "N/A"
    )
    highest_text = (
        f"{float(highest_probability):.2f}%"
        if isinstance(highest_probability, (int, float))
        else "N/A"
    )

    lines.extend([
        "## Experimental ML Assessment (Informational Only)",
        "",
        f"- **Status:** {ml.get('status', 'disabled')}",
        f"- **Model:** {ml.get('model', 'N/A')}",
        f"- **Purpose:** {ml.get('purpose', 'informational_only')}",
        f"- **Average URL phishing probability:** {score_text}",
        f"- **Highest URL phishing probability:** {highest_text}",
        f"- **URLs found:** {ml.get('total_urls', len(ml_results))}",
        f"- **URLs assessed:** {ml.get('assessed_urls', len(ml_results))}",
        f"- **Predicted phishing:** {ml.get('phishing_urls', 'N/A')}",
        f"- **Predicted legitimate:** {ml.get('legitimate_urls', 'N/A')}",
        f"- **Prediction failures:** {len(ml_errors)}",
        f"- **Rule-based risk-score impact:** {ml.get('score_impact', 0)}",
        "",
        "The average URL phishing probability is the arithmetic mean "
        "of the phishing probabilities for successfully assessed URLs. "
        "It is not a calibrated probability that the entire email is phishing.",
        "",
        "ML predictions are experimental supporting information. "
        "They do not change the rule-based risk score, severity, "
        "or detection findings.",
        "",
    ])

    if ml_results:
        for result in ml_results:
            if not isinstance(result, dict):
                continue

            phishing_probability = result.get("phishing_probability")
            legitimate_probability = result.get("legitimate_probability")

            phishing_text = (
                f"{float(phishing_probability) * 100:.2f}%"
                if isinstance(phishing_probability, (int, float))
                else "N/A"
            )
            legitimate_text = (
                f"{float(legitimate_probability) * 100:.2f}%"
                if isinstance(legitimate_probability, (int, float))
                else "N/A"
            )

            lines.extend([
                f"### URL: {result.get('url', 'N/A')}",
                f"- **Prediction:** {result.get('prediction', 'N/A')}",
                f"- **Label:** {result.get('label', 'N/A')}",
                f"- **Phishing probability:** {phishing_text}",
                f"- **Legitimate probability:** {legitimate_text}",
                f"- **Decision threshold:** {result.get('threshold', 'N/A')}",
                f"- **Model:** {result.get('model', ml.get('model', 'N/A'))}",
                "",
            ])
    elif ml.get("status") == "no_urls":
        lines.append("No URLs were found for ML assessment.")
        lines.append("")
    else:
        lines.append("No ML prediction results available.")
        lines.append("")

    if ml_errors:
        lines.append("**ML errors:**")
        for error in ml_errors:
            if isinstance(error, dict):
                error_url = error.get("url")
                error_message = error.get("error", "Unknown error")
                prefix = f"{error_url}: " if error_url else ""
                lines.append(f"- {prefix}{error_message}")
            else:
                lines.append(f"- {error}")
        lines.append("")

    
    # Display extracted indicators of compromise.
    lines.extend([
        "## Indicators of Compromise (IOCs)",
        "",
    ])

    for ioc_type in ("urls", "domains", "sender_addresses"):
        values = iocs.get(ioc_type, [])

        lines.append(f"### {ioc_type.replace('_', ' ').title()}")

        if values:
            lines.extend(f"- `{value}`" for value in values)
        else:
            lines.append("None identified.")

        lines.append("")

    # Include threat-intelligence enrichment details.
    lines.extend([
        "## Threat Intelligence",
        "",
        "```json",
        json.dumps(
            report.get("threat_intelligence", []),
            indent=2,
            ensure_ascii=False,
            default=str,
        ),
        "```",
        "",
    ])

    # Include the supported MITRE ATT&CK mappings.
    lines.extend([
        "## MITRE ATT&CK Mapping",
        "",
    ])

    mitre_mappings = report.get("mitre_attack", [])

    if mitre_mappings:
        for mapping in mitre_mappings:
            if not isinstance(mapping, dict):
                continue

            lines.extend([
                f"- **Technique:** "
                f"{mapping.get('technique_id', 'N/A')} - "
                f"{mapping.get('technique_name', 'N/A')}",
                f"- **Tactic:** {mapping.get('tactic', 'N/A')}",
                f"- **Reason:** {mapping.get('mapping_reason', 'N/A')}",
                "",
            ])
    else:
        lines.append("No supported MITRE ATT&CK mapping was established.")
        lines.append("")

    # Present the recommendations as proposed analyst actions.
    lines.extend([
        "## Recommended Response Actions",
        "",
    ])

    recommendations = report.get("response_recommendations", [])

    if recommendations:
        lines.extend(
            f"{index}. {recommendation}"
            for index, recommendation in enumerate(
                recommendations, start=1
            )
        )
    else:
        lines.append("No response recommendations available.")

    # Explain important limitations of the analysis.
    lines.extend([
        "",
        "## Analysis Limitations",
        "",
    ])

    limitations = report.get("limitations", [])

    if limitations:
        lines.extend(f"- {limitation}" for limitation in limitations)
    else:
        lines.append("No limitations were provided.")

    # Return the complete Markdown report as one string.
    return "\n".join(lines) + "\n"


def generate_html_report(report: dict) -> str:
    """
    Render the detailed, standalone HTML case report.

    Jinja autoescaping protects against untrusted email values.
    """
    if not isinstance(report, dict):
        raise ValueError("report must be a dictionary.")

    for section in ("case", "assessment"):
        if not isinstance(report.get(section, {}), dict):
            raise ValueError(f"report must contain a valid {section} section.")

    templates = Path(__file__).resolve().parent.parent / "dashboard" / "templates"
    environment = Environment(loader=FileSystemLoader(templates), autoescape=True)
    environment.filters["defang"] = lambda value: (
        str(value).replace("http", "hxxp").replace(".", "[.]")
    )

    return environment.get_template("report.html").render(r=report)


def save_case_report(
    report: dict,
    output_dir: str | Path = "output",
) -> dict:
    """
    Save a case report in JSON, Markdown, and HTML formats.

    Each case receives its own directory under output_dir/cases.
    All three files share the same case identifier.

    Returns:
        A dictionary containing the case directory and generated
        file paths.
    """
    # Validate the report and retrieve its case identifier.
    if not isinstance(report, dict):
        raise ValueError("report must be a dictionary.")

    case = report.get("case", {})

    if not isinstance(case, dict):
        raise ValueError("report must contain a valid case section.")

    case_id = case.get("case_id")

    if not isinstance(case_id, str) or not case_id.strip():
        raise ValueError("report must contain a valid case_id.")

    # Sanitize the identifier before using it as a directory name.
    safe_case_id = re.sub(r"[^A-Za-z0-9_-]", "_", case_id)

    # Create a separate directory for this case.
    cases_directory = Path(output_dir) / "cases"
    case_directory = cases_directory / safe_case_id
    case_directory.mkdir(parents=True, exist_ok=True)

    # Construct the three report paths.
    json_path = case_directory / "case.json"
    markdown_path = case_directory / "report.md"
    html_path = case_directory / "report.html"

    # Generate report content before writing the files.
    markdown_content = generate_markdown_report(report)
    html_content = generate_html_report(report)

    # Save the structured report as readable JSON.
    with json_path.open("w", encoding="utf-8") as json_file:
        json.dump(
            report,
            json_file,
            indent=4,
            ensure_ascii=False,
            default=str,
        )

    # Save the analyst-readable Markdown report.
    markdown_path.write_text(
        markdown_content,
        encoding="utf-8",
    )

    # Save the standalone HTML report.
    html_path.write_text(
        html_content,
        encoding="utf-8",
    )

    return {
        "case_dir": str(case_directory),
        "json_path": str(json_path),
        "markdown_path": str(markdown_path),
        "html_path": str(html_path),
    }