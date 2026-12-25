"""
Detection Engine

Combines email header, URL, content, and threat-intelligence
evidence into an explainable phishing risk assessment.

This module coordinates existing analyzers. It does not
perform network-based URL inspection or modify their results.
"""

# Email parsing.
#from src.email_parser import parse_email_bytes

# Email header and authentication analysis.
from src.header_analyzer import (
    analyze_authentication_evidence,
    analyze_reply_to_evidence,
    analyze_authentication_alignment,
)

# URL analysis.
from src.url_analyzer import (
    extract_url_features,
    detect_suspicious_url_patterns,
    #analyze_redirect_chain,
    detect_lookalike_domain,
)

# Email content and HTML analysis.
from src.content_analyzer import (
    analyze_text_content,
    analyze_html_content,
)

# Local threat-intelligence enrichment.
from src.threat_intel import enrich_indicator


# Risk score boundaries used to determine the final severity.
# The score will be capped at 100.
SEVERITY_THRESHOLDS = {
    "low": (0, 29),
    "medium": (30, 59),
    "high": (60, 84),
    "critical": (85, 100),
}


def get_severity(score: int) -> str:
    """
    Convert a numeric risk score into a severity level.

    The score is restricted to the range 0-100.
    """

    # Prevent scores outside the supported range.
    score = max(0, min(100, score))

    # Find the severity level corresponding to the score.
    for severity, (minimum, maximum) in SEVERITY_THRESHOLDS.items():
        if minimum <= score <= maximum:
            return severity

    # This fallback should never be reached.
    return "low"


def create_finding(
    rule_id: str,
    category: str,
    title: str,
    description: str,
    points: int,
    evidence: dict,
) -> dict:
    """
    Create a standardized detection finding.

    Each finding records the rule that triggered, its contribution
    to the risk score, and the evidence supporting the decision.
    """

    return {
        "rule_id": rule_id,
        "category": category,
        "title": title,
        "description": description,
        "points": points,
        "evidence": evidence,
    }

# 1. header analysis coordination
def analyze_header_signals(
    parsed_email: dict,
    trusted_authserv_id: str | None = None,
) -> dict:
    """
    Collect email authentication and sender identity evidence.

    This function coordinates existing header analyzers without
    changing their original results or treating missing information
    as evidence of malicious activity.
    """

    # Extract parsed headers and authentication information.
    headers = parsed_email.get("headers", {})
    authentication = parsed_email.get("authentication", {})

    # Evaluate SPF, DKIM, and DMARC using authentication evidence.
    authentication_evidence = analyze_authentication_evidence(
        authentication,
        trusted_authserv_id=trusted_authserv_id,
    )

    # Check whether the Reply-To address differs from the From address.
    reply_to_evidence = analyze_reply_to_evidence(headers)

    # Evaluate SPF/DKIM alignment with the visible sender domain.
    alignment_evidence = analyze_authentication_alignment(
        headers,
        authentication,
        trusted_authserv_id=trusted_authserv_id,
    )

    # Return the original analysis results for the detection rules.
    return {
        "authentication": authentication_evidence,
        "reply_to": reply_to_evidence,
        "alignment": alignment_evidence,
    }


def evaluate_header_rules(header_signals: dict) -> list:
    """
    Evaluate header evidence and generate explainable findings.

    Only explicit authentication failures and confirmed Reply-To
    mismatches trigger these rules. Missing or unknown results
    do not increase the risk score.
    """

    findings = []

    # Retrieve authentication and Reply-To analysis results.
    authentication = header_signals.get("authentication", {})
    reply_to = header_signals.get("reply_to", {})

    # Define the authentication mechanisms and their risk weights.
    authentication_rules = {
        "spf": {
            "rule_id": "HDR-001",
            "title": "SPF authentication failed",
            "points": 15,
        },
        "dkim": {
            "rule_id": "HDR-002",
            "title": "DKIM authentication failed",
            "points": 15,
        },
        "dmarc": {
            "rule_id": "HDR-003",
            "title": "DMARC authentication failed",
            "points": 20,
        },
    }

    # Generate findings only when an explicit failure is reported.
    for mechanism, rule in authentication_rules.items():

        result = authentication.get(mechanism, {})
        status = result.get("status")

        # Only score authentication failures when the evidence
        # confirms that it came from an explicitly trusted server.
        if (
            status == "fail"
            and result.get("reason") == "result_found"
            and result.get("trusted_server") is not None
        ):
            findings.append(
                create_finding(
                    rule_id=rule["rule_id"],
                    category="header",
                    title=rule["title"],
                    description=(
                        f"The email reported an explicit "
                        f"{mechanism.upper()} authentication failure."
                    ),
                    points=rule["points"],
                    evidence=result,
                )
            )

    # Detect a confirmed mismatch between From and Reply-To.
    if reply_to.get("status") == "mismatch":
        findings.append(
            create_finding(
                rule_id="HDR-004",
                category="header",
                title="Reply-To address mismatch",
                description=(
                    "The Reply-To address uses a different domain "
                    "from the visible sender address."
                ),
                points=20,
                evidence=reply_to,
            )
        )

    return findings

# 2. Analyze URL Signals
def analyze_url_signals(urls: list) -> list:
    """
    Collect URL analysis evidence for every extracted email URL.

    This function uses local URL analysis functions only.
    It does not visit URLs or discover redirects.
    """

    url_results = []

    # Analyze each URL extracted from the email.
    for url in urls:

        # Extract structural and lexical URL features.
        features = extract_url_features(url)

        # Detect suspicious URL patterns.
        patterns = detect_suspicious_url_patterns(url)

        # Detect domains that resemble trusted brands.
        lookalike = detect_lookalike_domain(url)

        # Preserve the results together with the original URL.
        url_results.append({
            "url": url,
            "features": features,
            "patterns": patterns,
            "lookalike": lookalike,
        })

    return url_results


def evaluate_url_rules(url_results: list) -> list:
    """
    Evaluate URL analysis evidence and generate explainable findings.

    Stronger indicators receive more points. Common URL characteristics
    such as keywords or the absence of HTTPS do not independently
    establish that a URL is malicious.
    """

    findings = []

    # Evaluate each URL independently.
    for result in url_results:

        url = result.get("url")
        features = result.get("features") or {}
        patterns = result.get("patterns") or {}
        lookalike = result.get("lookalike") or {}

        # A literal IP address used as the URL hostname is suspicious.
        if features.get("has_ip_address") is True:
            findings.append(
                create_finding(
                    rule_id="URL-001",
                    category="url",
                    title="URL uses an IP address",
                    description=(
                        "The URL uses an IP address instead of "
                        "a domain name as its hostname."
                    ),
                    points=15,
                    evidence={
                        "url": url,
                        "has_ip_address": True,
                    },
                )
            )

        # Detect URL shorteners.
        if patterns.get("is_shortened_url") is True:
            findings.append(
                create_finding(
                    rule_id="URL-002",
                    category="url",
                    title="URL uses a shortening service",
                    description=(
                        "The URL uses a known URL-shortening service, "
                        "which can conceal its final destination."
                    ),
                    points=10,
                    evidence={
                        "url": url,
                        "patterns": patterns,
                    },
                )
            )

        # Detect excessive subdomains using the dedicated feature.
        if features.get("num_subdomains", 0) >= 3:
            findings.append(
                create_finding(
                    rule_id="URL-003",
                    category="url",
                    title="URL contains excessive subdomains",
                    description=(
                        "The URL contains three or more subdomains, "
                        "which may be used to disguise its hostname."
                    ),
                    points=10,
                    evidence={
                        "url": url,
                        "num_subdomains": features.get("num_subdomains"),
                    },
                )
            )

        # Detect suspicious URL encoding.
        if patterns.get("has_encoded_characters") is True:
            findings.append(
                create_finding(
                    rule_id="URL-004",
                    category="url",
                    title="URL contains encoded characters",
                    description=(
                        "The URL contains encoded characters that "
                        "may obscure parts of its destination."
                    ),
                    points=5,
                    evidence={
                        "url": url,
                        "patterns": patterns,
                    },
                )
            )

        # Only flag a lookalike when the analyzer confirms a match.
        if lookalike.get("is_lookalike") is True:
            findings.append(
                create_finding(
                    rule_id="URL-005",
                    category="url",
                    title="Potential lookalike domain detected",
                    description=(
                        "The URL domain resembles a trusted brand domain."
                    ),
                    points=25,
                    evidence={
                        "url": url,
                        "lookalike": lookalike,
                    },
                )
            )

    return findings

# 3. Threat Intelligence coordination
def enrich_url_threat_intel(url_results: list) -> list:
    """
    Enrich analyzed URLs using the local threat-intelligence database.

    The function does not visit URLs or make external API requests.
    It preserves malicious matches and allowlist matches separately.
    """

    enrichment_results = []

    # Check each analyzed URL against local threat intelligence.
    for result in url_results:

        url = result.get("url")

        # Query the local database for malicious and allowlisted indicators.
        enrichment = enrich_indicator(url)

        # Preserve the URL and its complete enrichment evidence.
        enrichment_results.append({
            "url": url,
            "threat_intelligence": enrichment,
        })

    return enrichment_results



def evaluate_threat_intel_rules(enrichment_results: list) -> list:
    """
    Generate findings from local threat-intelligence results.

    Each unique malicious indicator contributes risk points only once,
    even when it is associated with multiple URLs. All relevant URLs
    and threat-intelligence source records are preserved as evidence.

    No-match and allowlist results do not independently create
    malicious findings.
    """

    # Group evidence by the actual matched indicator.
    indicator_evidence = {}

    # Evaluate the enrichment result for each URL.
    for result in enrichment_results:

        url = result.get("url")
        enrichment = result.get("threat_intelligence", {})

        # Only process confirmed malicious-match responses.
        if enrichment.get("status") != "matched":
            continue

        matches = enrichment.get("matches", [])
        checked_indicators = enrichment.get("checked_indicators", [])

        # Process each confirmed malicious indicator.
        for match in matches:

            indicator = match.get("indicator")

            # Ignore malformed match records without an indicator.
            if not indicator:
                continue

            # Use the match type, or recover it from checked indicators
            # when the match record does not contain its own type.
            indicator_type = match.get("indicator_type")

            if not indicator_type:
                for checked in checked_indicators:
                    if checked.get("indicator") == indicator:
                        indicator_type = checked.get("indicator_type")
                        break

            # Keep indicators with unknown types separate from known types.
            key = (indicator_type or "unknown", indicator)

            # Create an evidence group for a new indicator.
            if key not in indicator_evidence:
                indicator_evidence[key] = {
                    "urls": [],
                    "matches": [],
                    "checked_indicators": [],
                }

            evidence = indicator_evidence[key]

            # Preserve every URL associated with this indicator.
            if url and url not in evidence["urls"]:
                evidence["urls"].append(url)

            # Preserve distinct source records without duplicating them.
            if match not in evidence["matches"]:
                evidence["matches"].append(match)

            # Preserve the checked indicator information.
            for checked in checked_indicators:
                if checked not in evidence["checked_indicators"]:
                    evidence["checked_indicators"].append(checked)

    findings = []

    # Generate one risk finding per unique malicious indicator.
    for evidence in indicator_evidence.values():

        finding_evidence = {
            "matches": evidence["matches"],
            "checked_indicators": evidence["checked_indicators"],
            "urls": evidence["urls"],
        }

        # Preserve the original singular URL field for compatibility.
        if evidence["urls"]:
            finding_evidence["url"] = evidence["urls"][0]

        findings.append(
            create_finding(
                rule_id="TI-001",
                category="threat_intelligence",
                title="Known malicious indicator detected",
                description=(
                    "The URL or its domain matched one or more "
                    "indicators in the local threat-intelligence database."
                ),
                points=50,
                evidence=finding_evidence,
            )
        )

    return findings



# 4. integrate email content analysis
def analyze_content_signals(parsed_email: dict) -> dict:
    """
    Analyze the plain-text and HTML content of a parsed email.

    Reuses the existing content analyzer to identify suspicious
    language and HTML structures without executing email content.
    """

    # Retrieve the email body extracted by the email parser.
    body = parsed_email.get("body", {})

    # Extract plain-text and HTML content.
    plain_text = body.get("plain_text") or ""
    html_content = body.get("html") or ""

    # Analyze text for suspicious phrases and indicators.
    text_analysis = analyze_text_content(plain_text)

    # Analyze HTML structure for suspicious elements and links.
    html_analysis = analyze_html_content(html_content)

    # Return both analyses while preserving their original evidence.
    return {
        "text": text_analysis,
        "html": html_analysis,
    }


def evaluate_content_rules(content_signals: dict) -> list:
    """
    Evaluate email text and HTML evidence to generate findings.

    Only detected indicators trigger findings. The original evidence
    is preserved to help analysts understand each detection.
    """

    findings = []

    # Retrieve the separate text and HTML analysis results.
    text_signals = content_signals.get("text", {})
    html_signals = content_signals.get("html", {})

    # Define preliminary rules for suspicious text categories.
    text_rules = {
        "urgency": {
            "rule_id": "CNT-001",
            "title": "Urgency language detected",
            "description": "The email contains language intended to pressure the recipient into acting quickly.",
            "points": 5,
        },
        "credential_requests": {
            "rule_id": "CNT-002",
            "title": "Credential request detected",
            "description": "The email contains language requesting password or credential verification.",
            "points": 10,
        },
        "impersonation": {
            "rule_id": "CNT-003",
            "title": "Impersonation language detected",
            "description": "The email contains language associated with impersonating another person or organization.",
            "points": 10,
        },
    }

    # Generate findings for detected text categories.
    for category, rule in text_rules.items():

        category_evidence = text_signals.get(category, {})

        if category_evidence.get("detected") is True:
            findings.append(
                create_finding(
                    rule_id=rule["rule_id"],
                    category="content",
                    title=rule["title"],
                    description=rule["description"],
                    points=rule["points"],
                    evidence=category_evidence,
                )
            )

    # Define rules for suspicious HTML structures.
    html_rules = {
        "password_fields": {
            "rule_id": "CNT-004",
            "title": "HTML password field detected",
            "description": "The email HTML contains a password input field.",
            "points": 20,
        },
        "hidden_elements": {
            "rule_id": "CNT-005",
            "title": "Hidden HTML elements detected",
            "description": "The email HTML contains hidden elements that may conceal content.",
            "points": 5,
        },
        "iframes": {
            "rule_id": "CNT-006",
            "title": "HTML iframe detected",
            "description": "The email HTML contains an iframe element.",
            "points": 5,
        },
    }

    # Generate findings for detected HTML structures.
    for element, rule in html_rules.items():

        element_evidence = html_signals.get(element, {})

        if element_evidence.get("detected") is True:
            findings.append(
                create_finding(
                    rule_id=rule["rule_id"],
                    category="content",
                    title=rule["title"],
                    description=rule["description"],
                    points=rule["points"],
                    evidence=element_evidence,
                )
            )

    # Detect links whose visible text does not match their destination.
    links_evidence = html_signals.get("links", {})

    if links_evidence.get("mismatches_detected") is True:
        findings.append(
            create_finding(
                rule_id="CNT-007",
                category="content",
                title="HTML link mismatch detected",
                description=(
                    "One or more HTML links have visible text "
                    "that does not match their destination."
                ),
                points=20,
                evidence=links_evidence,
            )
        )

    return findings


# 5. Unified Risk Scoring

def calculate_risk_score(findings: list) -> dict:
    """
    Calculate a unified risk score from all detection findings.

    Every confirmed finding contributes its assigned points.
    The final score is capped at 100.

    All findings and their original evidence remain available
    for analyst review.
    """

    # Calculate the total points contributed by all findings.
    raw_score = sum(
        finding.get("points", 0)
        for finding in findings
    )

    # All confirmed findings contribute to the adjusted score.
    adjusted_score = raw_score

    # Restrict the final risk score to the range 0-100.
    final_score = max(0, min(100, adjusted_score))

    # Determine severity using the final risk score.
    severity = get_severity(final_score)

    # Count findings by detection category.
    category_counts = {}

    for finding in findings:
        category = finding.get("category", "other")
        category_counts[category] = (
            category_counts.get(category, 0) + 1
        )

    # Return the complete risk assessment.
    return {
        "risk_score": final_score,
        "raw_score": raw_score,
        "adjusted_score": adjusted_score,
        "severity": severity,
        "total_findings": len(findings),
        "category_counts": category_counts,
        "findings": findings,
    }


# 6. Connect all detection layers
'''
1. Analyze email headers and authentication.
2. Extract and analyze URLs.
3. Enrich URLs using local threat intelligence.
4. Analyze email text and HTML.
5. Collect all findings.
6. Calculate the final risk score.
'''
def analyze_parsed_email(
    parsed_email: dict,
    trusted_authserv_id: str | None = None,
) -> dict:
    """
    Run the complete rule-based detection pipeline on a parsed email.

    Coordinates header, URL, threat-intelligence, and content
    analysis, then combines all findings into one risk assessment.

    This function uses local analysis only and does not visit URLs
    or make external network requests.
    """

    # Collect email header and authentication evidence.
    header_signals = analyze_header_signals(
        parsed_email,
        trusted_authserv_id=trusted_authserv_id,
    )

    # Generate findings from email header evidence.
    header_findings = evaluate_header_rules(header_signals)

    # Retrieve URLs extracted by the email parser.
    extracted_urls = parsed_email.get("urls", [])

    # Analyze URL features and suspicious patterns.
    url_signals = analyze_url_signals(extracted_urls)

    # Generate findings from URL analysis.
    url_findings = evaluate_url_rules(url_signals)

    # Enrich URLs using the local threat-intelligence database.
    threat_intel_results = enrich_url_threat_intel(url_signals)

    # Generate findings from confirmed malicious matches.
    threat_intel_findings = evaluate_threat_intel_rules(
        threat_intel_results
    )

    # Analyze plain-text and HTML email content.
    content_signals = analyze_content_signals(parsed_email)

    # Generate findings from content analysis.
    content_findings = evaluate_content_rules(content_signals)

    # Combine findings from all detection layers.
    all_findings = (
        header_findings
        + url_findings
        + threat_intel_findings
        + content_findings
    )

    # Calculate the unified risk score and severity.
    risk_assessment = calculate_risk_score(all_findings)

    # Return the complete analysis with its supporting evidence.
    return {
        "header_analysis": header_signals,
        "url_analysis": url_signals,
        "threat_intelligence": threat_intel_results,
        "content_analysis": content_signals,
        "risk_assessment": risk_assessment,
    }
