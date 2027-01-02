
"""
Evidence-driven MITRE ATT&CK mapping for phishing-related activity.

Mappings are based on email delivery context and corroborating detection
evidence. Risk severity alone is never used to assign a technique.
"""
import re

MITRE_PHISHING = {
    "technique_id": "T1566",
    "technique_name": "Phishing",
    "tactic": "Initial Access",
}

PHISHING_SUBTECHNIQUES = {
    "T1566.001": {
        "technique_name": "Spearphishing Attachment",
        "description": (
            "Adversaries may send spearphishing emails with a malicious "
            "attachment to gain access to victim systems."
        ),
        "automatic_mapping_supported": False,
    },
    "T1566.002": {
        "technique_name": "Spearphishing Link",
        "description": (
            "Adversaries may send spearphishing emails containing a link "
            "to a malicious website."
        ),
        "automatic_mapping_supported": True,
    },
    "T1566.003": {
        "technique_name": "Spearphishing via Service",
        "description": (
            "Adversaries may send spearphishing messages through services."
        ),
        "automatic_mapping_supported": False,
    },
    "T1566.004": {
        "technique_name": "Spearphishing Voice",
        "description": (
            "Adversaries may use voice communications to deliver "
            "spearphishing attempts."
        ),
        "automatic_mapping_supported": False,
    },
}

# Findings that provide direct phishing-context evidence for a link.
STRONG_LINK_EVIDENCE_RULES = {
    "CNT-002",  # Credential request
    "CNT-004",  # HTML password field
    "CNT-007",  # HTML link mismatch
}

# These are supporting indicators, but are not sufficient alone.
SUPPORTING_LINK_EVIDENCE_RULES = {
    "CNT-001",  # Urgency
    "CNT-003",  # Impersonation
}

THREAT_INTEL_RULE = "TI-001"


def _unique_strings(values):
    """Return unique non-empty strings while preserving order."""
    if not isinstance(values, list):
        return []

    result = []

    for value in values:
        if isinstance(value, str) and value.strip():
            cleaned = value.strip()
            if cleaned not in result:
                result.append(cleaned)

    return result


def _extract_finding_urls(evidence):
    """Extract URL evidence from a detection finding."""
    if not isinstance(evidence, dict):
        return []

    urls = []

    single_url = evidence.get("url")
    if isinstance(single_url, str):
        urls.append(single_url)

    multiple_urls = evidence.get("urls")
    if isinstance(multiple_urls, list):
        urls.extend(multiple_urls)

    return _unique_strings(urls)


def _collect_findings(analysis_result):
    """Return valid detection findings."""
    if not isinstance(analysis_result, dict):
        return []

    risk = analysis_result.get("risk_assessment")

    if not isinstance(risk, dict):
        return []

    findings = risk.get("findings")

    if not isinstance(findings, list):
        return []

    return [
        finding
        for finding in findings
        if isinstance(finding, dict)
    ]


def _build_supporting_finding(finding):
    """Preserve relevant finding information for analyst review."""
    evidence = finding.get("evidence", {})

    if not isinstance(evidence, dict):
        evidence = {}

    return {
        "rule_id": finding.get("rule_id"),
        "title": finding.get("title"),
        "description": finding.get("description"),
        "evidence": evidence,
    }


def map_mitre_attack(
    analysis_result: dict,
    parsed_email: dict | None = None,
) -> list:
    """
    Map supported phishing activity using detection evidence.

    T1566.002 requires:
      1. At least one URL observed in the parsed email or confirmed
         malicious URL evidence from TI-001.
      2. Either a confirmed TI-001 match, at least one strong phishing
         indicator, or a combination of two supporting indicators.

    Attachments alone are not sufficient for T1566.001 because this
    pipeline does not currently establish malicious attachment activity.

    Confidence is a qualitative evidence-strength label, not a
    statistically calibrated probability.
    """

    if not isinstance(analysis_result, dict):
        return []

    if parsed_email is not None and not isinstance(parsed_email, dict):
        parsed_email = None

    findings = _collect_findings(analysis_result)

    if not findings:
        return []

    # Collect URLs actually extracted from the email.
    email_urls = []

    if isinstance(parsed_email, dict):
        email_urls = _unique_strings(parsed_email.get("urls", []))

    # Identify threat-intelligence confirmations.
    ti_findings = []
    confirmed_malicious_urls = []

    for finding in findings:
        if finding.get("rule_id") != THREAT_INTEL_RULE:
            continue

        evidence = finding.get("evidence", {})
        urls = _extract_finding_urls(evidence)

        if not urls:
            continue

        ti_findings.append(finding)
        confirmed_malicious_urls.extend(urls)

    confirmed_malicious_urls = _unique_strings(
        confirmed_malicious_urls
    )

    # A TI finding can establish URL evidence even when parsed_email
    # was not supplied by a standalone mapper caller.
    observed_urls = _unique_strings(
        email_urls + confirmed_malicious_urls
    )

    if not observed_urls:
        return []

    # Identify direct and supporting phishing-context findings.
    strong_findings = []
    supporting_findings = []

    for finding in findings:
        rule_id = finding.get("rule_id")

        if rule_id in STRONG_LINK_EVIDENCE_RULES:
            strong_findings.append(finding)

        elif rule_id in SUPPORTING_LINK_EVIDENCE_RULES:
            supporting_findings.append(finding)

    # Only TI, strong evidence, or two corroborating indicators
    # can establish a sufficiently supported link-based mapping.
    has_ti_confirmation = bool(ti_findings)
    has_strong_evidence = bool(strong_findings)
    has_correlated_support = len(supporting_findings) >= 2

    if not (
        has_ti_confirmation
        or has_strong_evidence
        or has_correlated_support
    ):
        return []

    relevant_findings = (
        ti_findings + strong_findings + supporting_findings
    )

    supporting_records = [
        _build_supporting_finding(finding)
        for finding in relevant_findings
    ]

    related_rule_ids = list(dict.fromkeys(
        finding.get("rule_id")
        for finding in relevant_findings
        if finding.get("rule_id")
    ))

    # Confidence reflects the quantity and strength of evidence.
    if has_ti_confirmation or (
        has_strong_evidence and (
            len(strong_findings) + len(supporting_findings) >= 2
        )
    ):
        confidence = "high"
    else:
        confidence = "medium"

    technique = PHISHING_SUBTECHNIQUES["T1566.002"]

    if has_ti_confirmation:
        mapping_reason = (
            "The email contains a URL confirmed as malicious by "
            "threat intelligence."
        )
    elif has_strong_evidence:
        mapping_reason = (
            "The email contains a URL together with direct phishing "
            "evidence, such as credential requests, password fields, "
            "or mismatched HTML links."
        )
    else:
        mapping_reason = (
            "The email contains a URL and multiple corroborating "
            "phishing indicators."
        )

    return [
        {
            "technique_id": "T1566.002",
            "technique_name": technique["technique_name"],
            "parent_technique_id": MITRE_PHISHING["technique_id"],
            "parent_technique_name": MITRE_PHISHING["technique_name"],
            "tactic": MITRE_PHISHING["tactic"],
            "description": technique["description"],
            "mapping_confidence": confidence,
            "related_rule_ids": related_rule_ids,
            "evidence": {
                "email_urls": email_urls,
                "malicious_urls": confirmed_malicious_urls,
                "confirmed_malicious_urls": confirmed_malicious_urls,
                "supporting_findings": supporting_records,
            },
            "mapping_reason": mapping_reason,
        }
    ]



RISKY_EXTENSIONS = (
    ".html", ".htm", ".exe", ".js", ".vbs", ".scr", ".iso", ".img", ".zip",
    ".rar", ".docm", ".xlsm", ".lnk", ".bat", ".ps1", ".hta",
)
PHONE = re.compile(r"\+?\d[\d\s().-]{7,}\d")
CALL = re.compile(r"\b(call|phone|dial)\b", re.IGNORECASE)


def _mapping(technique_id, name, tactic, confidence, reason, rules):
    return {
        "technique_id": technique_id,
        "technique_name": name,
        "tactic": tactic,
        "mapping_confidence": confidence,
        "mapping_reason": reason,
        "related_rule_ids": sorted(rules),
    }


def map_additional(analysis_result: dict, parsed_email: dict) -> list:
    """Return mappings supported by the findings and the parsed email."""
    findings = (analysis_result.get("risk_assessment") or {}).get("findings") or []
    rules = {finding.get("rule_id") for finding in findings}
    text = "{} {}".format(
        (parsed_email.get("headers") or {}).get("subject") or "",
        (parsed_email.get("body") or {}).get("plain_text") or "",
    )
    risky = [
        item.get("filename") for item in parsed_email.get("attachments") or []
        if str(item.get("filename") or "").lower().endswith(RISKY_EXTENSIONS)
    ]
    mappings = []

    if risky and rules:
        mappings.append(_mapping(
            "T1566.001", "Phishing: Spearphishing Attachment", "Initial Access",
            "medium",
            f"Suspicious email with a high-risk attachment type: {', '.join(risky)}. "
            "The file was not executed.", rules))

    if CALL.search(text) and PHONE.search(text) and rules:
        mappings.append(_mapping(
            "T1566.004", "Phishing: Spearphishing Voice", "Initial Access", "medium",
            "The message pushes the reader to call a phone number (callback phishing).",
            rules))

    harvest = rules & {"CNT-002", "CNT-004"}
    if "CNT-004" in rules or ("CNT-002" in rules and parsed_email.get("urls")):
        mappings.append(_mapping(
            "T1598.003", "Phishing for Information: Spearphishing Link",
            "Reconnaissance", "high" if "CNT-004" in rules else "medium",
            "The message seeks credentials through a form or link.", harvest))

    headers = rules & {"HDR-001", "HDR-002", "HDR-003", "HDR-004"}
    if rules & {"URL-005", "HDR-005"} or ("CNT-003" in rules and headers):
        mappings.append(_mapping(
            "T1684.001", "Social Engineering: Impersonation", "Stealth", "medium",
            "Lookalike domain, or impersonation wording with header anomalies.",
            headers | (rules & {"URL-005", "HDR-005", "CNT-003"})))

    if "HDR-003" in rules:
        mappings.append(_mapping(
            "T1684.002", "Social Engineering: Email Spoofing", "Stealth", "high",
            "DMARC failed for the visible sender domain.",
            rules & {"HDR-001", "HDR-002", "HDR-003"}))
    
    for rule, technique_id, name, reason in (
        ("ATT-002", "T1036.007", "Masquerading: Double File Extension",
         "An attachment name hides its real type behind a second extension."),
        ("ATT-003", "T1036.008", "Masquerading: Masquerade File Type",
         "An attachment's content does not match its extension."),
        ("URL-005", "T1583.001", "Acquire Infrastructure: Domains",
         "A link uses a domain that imitates a trusted brand."),
    ):
        if rule in rules:
            tactic = "Resource Development" if rule == "URL-005" else "Stealth"
            confidence = "low" if rule == "URL-005" else "medium"
            mappings.append(_mapping(
                technique_id, name, tactic, confidence, reason, {rule}))

    return mappings




