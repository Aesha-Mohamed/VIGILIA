
"""
Detection Engine Tests

These tests verify that SPF, DKIM, and DMARC failures
are only scored when they come from a trusted mail server.
"""

import pytest

from src.detection_engine import (
    analyze_header_signals,
    analyze_url_signals,
    analyze_content_signals,
    calculate_risk_score,
    evaluate_header_rules,
    evaluate_url_rules,
    evaluate_threat_intel_rules,
    evaluate_content_rules,
    analyze_parsed_email,
)


@pytest.mark.parametrize(
    "trusted_authserv_id, expected_rule_ids",
    [
        # Without a trusted server, authentication failures are not scored.
        (None, []),

        # A matching trusted server allows authentication failures to be scored.
        ("mail.example.com", ["HDR-001", "HDR-002", "HDR-003"]),

        # A different trusted server must not allow the failures to be scored.
        ("trusted.example.com", []),
    ],
)
def test_authentication_findings_contribute_additively(
    trusted_authserv_id,
    expected_rule_ids,
):
    """
    Verify that authentication failures only generate findings
    when their Authentication-Results source is trusted.
    """

    # Create a controlled email with explicit authentication failures.
    parsed_email = {
        "headers": {
            "from": "employee@company.com",
            "reply_to": "employee@company.com",
        },
        "authentication": {
            "authentication_results": [
                (
                    "mail.example.com; "
                    "spf=fail; dkim=fail; dmarc=fail"
                )
            ]
        },
    }

    # Analyze the email headers using the selected trust configuration.
    header_signals = analyze_header_signals(
        parsed_email,
        trusted_authserv_id=trusted_authserv_id,
    )

    # Generate findings from the resulting header evidence.
    findings = evaluate_header_rules(header_signals)

    # Extract the rule IDs for easier comparison.
    actual_rule_ids = [
        finding["rule_id"]
        for finding in findings
    ]

    # Confirm that only expected authentication findings are generated.
    assert actual_rule_ids == expected_rule_ids



def test_authentication_finding_contribute_additively():
    """
    Verify that SPF, DKIM, and DMARC findings are all preserved
    and contribute their points to the total risk score.
    """

    # Create three authentication findings.
    findings = [
        {"rule_id": "HDR-001", "category": "header", "points": 15},
        {"rule_id": "HDR-002", "category": "header", "points": 15},
        {"rule_id": "HDR-003", "category": "header", "points": 20},
    ]

    # Calculate the risk score.
    result = calculate_risk_score(findings)

    # All findings contribute additively.
    assert result["raw_score"] == 50
    assert result["adjusted_score"] == 50
    assert result["risk_score"] == 50

    # All three findings remain available as evidence.
    assert result["total_findings"] == 3
    assert len(result["findings"]) == 3



def test_independent_findings_remain_additive():
    """
    Verify that independent findings retain their full point values.
    """

    # Create independent header and content findings.
    findings = [
        {
            "rule_id": "HDR-004",
            "category": "header",
            "points": 20,
        },
        {
            "rule_id": "CNT-001",
            "category": "content",
            "points": 5,
        },
    ]

    # Calculate the risk score.
    result = calculate_risk_score(findings)

    # Both independent findings contribute fully.
    assert result["raw_score"] == 25
    assert result["adjusted_score"] == 25
    assert result["risk_score"] == 25


def test_authentication_and_independent_findings_are_combined_additively():
    """
    Verify that authentication and independent findings
    all contribute their full points to the risk score.
    """

    # Create authentication and independent findings.
    findings = [
        {"rule_id": "HDR-001", "category": "header", "points": 15},
        {"rule_id": "HDR-002", "category": "header", "points": 15},
        {"rule_id": "HDR-003", "category": "header", "points": 20},
        {"rule_id": "HDR-004", "category": "header", "points": 20},
    ]

    # Calculate the risk score.
    result = calculate_risk_score(findings)

    # Original total includes every finding.
    assert result["raw_score"] == 70

    # Adjusted total includes all authentication and independent findings.
    assert result["adjusted_score"] == 70
    assert result["risk_score"] == 70

    # No findings are discarded.
    assert result["total_findings"] == 4
    assert len(result["findings"]) == 4


def test_empty_findings_return_zero_risk():
    """Verify that an email with no findings receives zero risk."""

    result = calculate_risk_score([])

    assert result["raw_score"] == 0
    assert result["adjusted_score"] == 0
    assert result["risk_score"] == 0
    assert result["severity"] == "low"
    assert result["total_findings"] == 0
    assert result["category_counts"] == {}


def test_single_authentication_failure_keeps_full_points():
    """Verify that a single authentication failure is not reduced."""

    findings = [
        {"rule_id": "HDR-001", "category": "header", "points": 15},
    ]

    result = calculate_risk_score(findings)

    assert result["raw_score"] == 15
    assert result["adjusted_score"] == 15
    assert result["risk_score"] == 15


def test_risk_score_is_capped_at_100():
    """Verify that the final risk score never exceeds 100."""

    findings = [
        {"rule_id": "CNT-001", "category": "content", "points": 60},
        {"rule_id": "CNT-002", "category": "content", "points": 50},
    ]

    result = calculate_risk_score(findings)

    assert result["raw_score"] == 110
    assert result["adjusted_score"] == 110
    assert result["risk_score"] == 100
    assert result["severity"] == "critical"


@pytest.mark.parametrize(
    "points, expected_severity",
    [
        (0, "low"),
        (29, "low"),
        (30, "medium"),
        (59, "medium"),
        (60, "high"),
        (84, "high"),
        (85, "critical"),
        (100, "critical"),
    ],
)
def test_severity_thresholds(points, expected_severity):
    """Verify severity classification at important score boundaries."""

    findings = [
        {"rule_id": "CNT-001", "category": "content", "points": points},
    ]

    result = calculate_risk_score(findings)

    assert result["risk_score"] == points
    assert result["severity"] == expected_severity


def test_category_counts_include_all_authentication_findings():
    """Verify that category counts include every finding."""

    findings = [
        {"rule_id": "HDR-001", "category": "header", "points": 15},
        {"rule_id": "HDR-002", "category": "header", "points": 15},
        {"rule_id": "HDR-003", "category": "header", "points": 20},
        {"rule_id": "CNT-001", "category": "content", "points": 5},
    ]

    result = calculate_risk_score(findings)

    assert result["category_counts"] == {
        "header": 3,
        "content": 1,
    }
    assert result["total_findings"] == 4
    assert result["adjusted_score"] == 55



@pytest.mark.parametrize(
    "url_result, expected_rule_id",
    [
        (
            {
                "url": "http://192.0.2.10/login",
                "features": {"has_ip_address": True},
            },
            "URL-001",
        ),
        (
            {
                "url": "https://bit.ly/example",
                "patterns": {"is_shortened_url": True},
            },
            "URL-002",
        ),
        (
            {
                "url": "https://a.b.c.example.com/login",
                "features": {"num_subdomains": 3},
            },
            "URL-003",
        ),
        (
            {
                "url": "https://example.com/%2Flogin",
                "patterns": {"has_encoded_characters": True},
            },
            "URL-004",
        ),
        (
            {
                "url": "https://paypa1.example",
                "lookalike": {"is_lookalike": True},
            },
            "URL-005",
        ),
    ],
)
def test_url_rules_detect_expected_indicators(url_result, expected_rule_id):
    """Verify that each supported URL indicator generates its expected finding."""

    findings = evaluate_url_rules([url_result])

    assert [finding["rule_id"] for finding in findings] == [expected_rule_id]


def test_url_rules_ignore_empty_or_unconfirmed_evidence():
    """Verify that missing or unconfirmed URL evidence does not generate findings."""

    url_results = [
        {"url": "https://example.com", "features": {}, "patterns": {}, "lookalike": {}},
        {
            "url": "https://example.org",
            "features": {"has_ip_address": False, "num_subdomains": 1},
            "patterns": {"is_shortened_url": False, "has_encoded_characters": False},
            "lookalike": {"is_lookalike": False},
        },
    ]

    assert evaluate_url_rules(url_results) == []


@pytest.mark.parametrize(
    "content_signals, expected_rule_id",
    [
        ({"text": {"urgency": {"detected": True}}}, "CNT-001"),
        ({"text": {"credential_requests": {"detected": True}}}, "CNT-002"),
        ({"text": {"impersonation": {"detected": True}}}, "CNT-003"),
        ({"html": {"password_fields": {"detected": True}}}, "CNT-004"),
        ({"html": {"hidden_elements": {"detected": True}}}, "CNT-005"),
        ({"html": {"iframes": {"detected": True}}}, "CNT-006"),
        ({"html": {"links": {"mismatches_detected": True}}}, "CNT-007"),
    ],
)
def test_content_rules_detect_expected_indicators(
    content_signals,
    expected_rule_id,
):
    """Verify that each supported content indicator generates its expected finding."""

    findings = evaluate_content_rules(content_signals)

    assert [finding["rule_id"] for finding in findings] == [expected_rule_id]


def test_content_rules_ignore_undetected_indicators():
    """Verify that undetected or absent content indicators generate no findings."""

    assert evaluate_content_rules({}) == []



def test_threat_intel_rule_creates_finding_for_malicious_match():
    """Verify that a confirmed malicious match generates a finding with its URL."""

    enrichment_results = [
        {
            "url": "https://malicious.example/login",
            "threat_intelligence": {
                "status": "matched",
                "matches": [{"indicator": "malicious.example"}],
                "checked_indicators": [
                    {"indicator_type": "domain", "indicator": "malicious.example"}
                ],
            },
        }
    ]

    findings = evaluate_threat_intel_rules(enrichment_results)

    assert len(findings) == 1
    assert findings[0]["rule_id"] == "TI-001"
    assert findings[0]["points"] == 50
    assert findings[0]["evidence"]["url"] == "https://malicious.example/login"


@pytest.mark.parametrize(
    "enrichment",
    [
        {"status": "no_match", "matches": []},
        {"status": "invalid_input", "matches": []},
        {"status": "error", "matches": []},
        {
            "status": "matched",
            "matches": [],
            "allowlist_matches": [{"indicator": "example.com"}],
        },
    ],
)
def test_threat_intel_rule_ignores_unconfirmed_or_empty_matches(enrichment):
    """Verify that no-match, error, and allowlist-only results do not create findings."""

    results = [
        {
            "url": "https://example.com",
            "threat_intelligence": enrichment,
        }
    ]

    assert evaluate_threat_intel_rules(results) == []


def test_complete_detection_pipeline_combines_all_layers(monkeypatch):
    """
    Verify that the complete pipeline combines header, URL,
    threat-intelligence, and content findings into one assessment.

    External database access and underlying analyzers are replaced
    with controlled results to keep this test deterministic.
    """

    import src.detection_engine as engine

    # Prepare a controlled parsed email.
    parsed_email = {
        "headers": {},
        "authentication": {},
        "body": {
            "plain_text": "",
            "html": "",
        },
        "urls": ["https://suspicious.example/login"],
    }

    # Supply controlled evidence for each detection layer.
    monkeypatch.setattr(
        engine,
        "analyze_header_signals",
        lambda email, trusted_authserv_id=None: {
            "authentication": {},
            "reply_to": {"status": "mismatch"},
            "alignment": {},
        },
    )

    monkeypatch.setattr(
        engine,
        "analyze_url_signals",
        lambda urls: [
            {
                "url": urls[0],
                "features": {"has_ip_address": True},
                "patterns": {},
                "lookalike": {},
            }
        ],
    )

    monkeypatch.setattr(
        engine,
        "enrich_url_threat_intel",
        lambda results: [
            {
                "url": results[0]["url"],
                "threat_intelligence": {
                    "status": "matched",
                    "matches": [{"indicator": "suspicious.example"}],
                    "checked_indicators": [],
                },
            }
        ],
    )

    monkeypatch.setattr(
        engine,
        "analyze_content_signals",
        lambda email: {
            "text": {"urgency": {"detected": True}},
            "html": {},
        },
    )

    # Run the complete detection pipeline.
    result = analyze_parsed_email(
        parsed_email,
        trusted_authserv_id="mail.example.com",
    )

    # Verify that every detection layer returned results.
    assert "header_analysis" in result
    assert "url_analysis" in result
    assert "threat_intelligence" in result
    assert "content_analysis" in result

    # Verify that all four expected findings were combined.
    findings = result["risk_assessment"]["findings"]

    assert [finding["rule_id"] for finding in findings] == [
        "HDR-004",
        "URL-001",
        "TI-001",
        "CNT-001",
    ]

    # 20 + 15 + 50 + 5 = 90.
    assessment = result["risk_assessment"]

    assert assessment["raw_score"] == 90
    assert assessment["adjusted_score"] == 90
    assert assessment["risk_score"] == 90
    assert assessment["severity"] == "critical"
    assert assessment["total_findings"] == 4



def test_empty_url_list_returns_no_url_signals_or_findings():
    """Verify that an email without URLs produces no URL findings."""

    url_signals = analyze_url_signals([])

    assert url_signals == []
    assert evaluate_url_rules(url_signals) == []


def test_missing_email_body_is_handled_safely(monkeypatch):
    """Verify that missing body fields are treated as empty content."""

    import src.detection_engine as engine

    # Replace the underlying analyzers with deterministic empty results.
    monkeypatch.setattr(
        engine,
        "analyze_text_content",
        lambda text: {},
    )
    monkeypatch.setattr(
        engine,
        "analyze_html_content",
        lambda html: {"html_present": False},
    )

    # The parsed email intentionally has no body field.
    content_signals = analyze_content_signals({
        "headers": {},
        "authentication": {},
    })

    assert content_signals == {
        "text": {},
        "html": {"html_present": False},
    }
    assert evaluate_content_rules(content_signals) == []


def test_threat_intel_preserves_malicious_and_allowlist_matches(
    monkeypatch,
):
    """Verify that malicious and allowlist evidence can coexist."""

    import src.detection_engine as engine

    original_url = "https://example.com/login"

    # Simulate a URL that matches both databases.
    enrichment = {
        "status": "matched",
        "input": original_url,
        "matches": [
            {
                "indicator_type": "domain",
                "indicator": "example.com",
                "source_name": "Test malicious feed",
            }
        ],
        "allowlist_matches": [
            {
                "indicator_type": "domain",
                "indicator": "example.com",
                "reason": "Test allowlist entry",
                "enabled": True,
            }
        ],
        "checked_indicators": [
            {
                "indicator_type": "domain",
                "indicator": "example.com",
            }
        ],
        "error": None,
    }

    monkeypatch.setattr(
        engine,
        "enrich_indicator",
        lambda indicator: enrichment,
    )

    # Run the real enrichment orchestration function.
    results = engine.enrich_url_threat_intel([
        {"url": original_url}
    ])

    assert len(results) == 1

    preserved = results[0]["threat_intelligence"]

    # Neither type of evidence should erase the other.
    assert preserved["matches"] == enrichment["matches"]
    assert preserved["allowlist_matches"] == enrichment["allowlist_matches"]

    # A confirmed malicious match must still generate TI-001.
    findings = evaluate_threat_intel_rules(results)

    assert len(findings) == 1
    assert findings[0]["rule_id"] == "TI-001"
    assert findings[0]["evidence"]["matches"] == enrichment["matches"]
    assert findings[0]["evidence"]["url"] == original_url


def test_pipeline_preserves_both_threat_intel_match_types(monkeypatch):
    """Verify that the final report retains malicious and allowlist evidence."""

    import src.detection_engine as engine

    original_url = "https://example.com/login"

    malicious_matches = [
        {
            "indicator_type": "domain",
            "indicator": "example.com",
            "source_name": "Test malicious feed",
        }
    ]

    allowlist_matches = [
        {
            "indicator_type": "domain",
            "indicator": "example.com",
            "reason": "Test allowlist entry",
            "enabled": True,
        }
    ]

    # Keep unrelated detection layers empty for this focused test.
    monkeypatch.setattr(
        engine,
        "analyze_header_signals",
        lambda email, trusted_authserv_id=None: {
            "authentication": {},
            "reply_to": {"status": "not_evaluated"},
            "alignment": {},
        },
    )

    monkeypatch.setattr(
        engine,
        "analyze_url_signals",
        lambda urls: [
            {
                "url": url,
                "features": {},
                "patterns": {},
                "lookalike": {},
            }
            for url in urls
        ],
    )

    monkeypatch.setattr(
        engine,
        "enrich_url_threat_intel",
        lambda results: [
            {
                "url": result["url"],
                "threat_intelligence": {
                    "status": "matched",
                    "matches": malicious_matches,
                    "allowlist_matches": allowlist_matches,
                    "checked_indicators": [
                        {
                            "indicator_type": "domain",
                            "indicator": "example.com",
                        }
                    ],
                    "error": None,
                },
            }
            for result in results
        ],
    )

    monkeypatch.setattr(
        engine,
        "analyze_content_signals",
        lambda email: {"text": {}, "html": {}},
    )

    parsed_email = {
        "headers": {},
        "authentication": {},
        "urls": [original_url],
    }

    result = analyze_parsed_email(parsed_email)

    # Both evidence types must remain in the final report.
    threat_results = result["threat_intelligence"]

    assert len(threat_results) == 1

    evidence = threat_results[0]["threat_intelligence"]

    assert evidence["matches"] == malicious_matches
    assert evidence["allowlist_matches"] == allowlist_matches

    # The malicious match must still produce a finding.
    findings = result["risk_assessment"]["findings"]

    assert [finding["rule_id"] for finding in findings] == ["TI-001"]
    assert findings[0]["evidence"]["matches"] == malicious_matches



def test_threat_intel_deduplicates_repeated_malicious_indicators():
    """
    Verify that repeated matches generate one finding while
    preserving all associated URLs and threat-intelligence sources.
    """

    enrichment_results = [
        {
            "url": "https://malicious.example/login",
            "threat_intelligence": {
                "status": "matched",
                "matches": [
                    {
                        "indicator_type": "domain",
                        "indicator": "malicious.example",
                        "source_name": "Feed A",
                    }
                ],
                "checked_indicators": [
                    {
                        "indicator_type": "domain",
                        "indicator": "malicious.example",
                    }
                ],
            },
        },
        {
            "url": "https://malicious.example/account",
            "threat_intelligence": {
                "status": "matched",
                "matches": [
                    {
                        "indicator_type": "domain",
                        "indicator": "malicious.example",
                        "source_name": "Feed B",
                    }
                ],
                "checked_indicators": [
                    {
                        "indicator_type": "domain",
                        "indicator": "malicious.example",
                    }
                ],
            },
        },
    ]

    findings = evaluate_threat_intel_rules(enrichment_results)

    # The same indicator must generate only one finding.
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "TI-001"
    assert findings[0]["points"] == 50

    # Both affected URLs must remain available.
    evidence = findings[0]["evidence"]

    assert evidence["urls"] == [
        "https://malicious.example/login",
        "https://malicious.example/account",
    ]

    # The original singular URL field must remain compatible.
    assert evidence["url"] == "https://malicious.example/login"

    # Both distinct threat-intelligence source records must survive.
    assert len(evidence["matches"]) == 2
    assert {
        match["source_name"] for match in evidence["matches"]
    } == {"Feed A", "Feed B"}

    # Checked indicator evidence must also be retained.
    assert len(evidence["checked_indicators"]) == 1



def test_threat_intel_keeps_distinct_malicious_indicators():
    """
    Verify that different malicious indicators still generate
    separate findings.
    """

    enrichment_results = [
        {
            "url": "https://first.example/login",
            "threat_intelligence": {
                "status": "matched",
                "matches": [
                    {"indicator_type": "domain", "indicator": "first.example"}
                ],
                "checked_indicators": [],
            },
        },
        {
            "url": "https://second.example/login",
            "threat_intelligence": {
                "status": "matched",
                "matches": [
                    {"indicator_type": "domain", "indicator": "second.example"}
                ],
                "checked_indicators": [],
            },
        },
    ]

    findings = evaluate_threat_intel_rules(enrichment_results)

    assert len(findings) == 2
    assert all(finding["rule_id"] == "TI-001" for finding in findings)
    assert sum(finding["points"] for finding in findings) == 100







def _configure_ml_isolation_pipeline(monkeypatch):
    """Set up deterministic rule-based evidence for ML isolation tests."""

    import src.detection_engine as engine

    parsed_email = {
        "headers": {},
        "authentication": {},
        "body": {
            "plain_text": "",
            "html": "",
        },
        "urls": ["https://suspicious.example/login"],
    }

    monkeypatch.setattr(
        engine,
        "analyze_header_signals",
        lambda email, trusted_authserv_id=None: {
            "authentication": {},
            "reply_to": {"status": "mismatch"},
            "alignment": {},
        },
    )

    monkeypatch.setattr(
        engine,
        "analyze_url_signals",
        lambda urls: [
            {
                "url": urls[0],
                "features": {"has_ip_address": True},
                "patterns": {},
                "lookalike": {},
            }
        ],
    )

    monkeypatch.setattr(
        engine,
        "enrich_url_threat_intel",
        lambda results: [
            {
                "url": results[0]["url"],
                "threat_intelligence": {
                    "status": "matched",
                    "matches": [{"indicator": "suspicious.example"}],
                    "checked_indicators": [],
                },
            }
        ],
    )

    monkeypatch.setattr(
        engine,
        "analyze_content_signals",
        lambda email: {
            "text": {"urgency": {"detected": True}},
            "html": {},
        },
    )

    return engine, parsed_email


def test_ml_is_disabled_by_default(monkeypatch):
    """Verify that ML is not executed unless explicitly requested."""

    engine, parsed_email = _configure_ml_isolation_pipeline(monkeypatch)

    def unexpected_ml_call(url_signals):
        pytest.fail("ML must not run when include_ml is False.")

    monkeypatch.setattr(
        engine,
        "_assess_urls_with_ml",
        unexpected_ml_call,
    )

    result = engine.analyze_parsed_email(parsed_email)

    assert result["ml_assessment"]["status"] == "disabled"
    assert result["ml_assessment"]["score_impact"] == 0
    assert result["risk_assessment"]["risk_score"] == 90


def test_ml_results_are_separate_from_rule_findings(monkeypatch):
    """Verify that ML predictions are informational and separate."""

    import models.inference as inference

    engine, parsed_email = _configure_ml_isolation_pipeline(monkeypatch)

    monkeypatch.setattr(
        inference,
        "predict_url",
        lambda url: {
            "prediction": 1,
            "label": "phishing",
            "phishing_probability": 0.75,
            "legitimate_probability": 0.25,
            "model": "random_forest",
        },
    )

    result = engine.analyze_parsed_email(
        parsed_email,
        include_ml=True,
    )

    ml_assessment = result["ml_assessment"]

    assert ml_assessment["status"] == "completed"
    assert ml_assessment["purpose"] == "informational_only"
    assert ml_assessment["score_impact"] == 0
    assert len(ml_assessment["results"]) == 1
    assert ml_assessment["results"][0]["phishing_probability"] == 0.75

    # ML must not add findings to the rule-based assessment.
    assert [
        finding["rule_id"]
        for finding in result["risk_assessment"]["findings"]
    ] == ["HDR-004", "URL-001", "TI-001", "CNT-001"]


def test_ml_enabled_and_disabled_produce_identical_risk_assessments(
    monkeypatch,
):
    """Verify that enabling ML cannot change rule-based risk scoring."""

    import models.inference as inference

    engine, parsed_email = _configure_ml_isolation_pipeline(monkeypatch)

    monkeypatch.setattr(
        inference,
        "predict_url",
        lambda url: {
            "prediction": 1,
            "label": "phishing",
            "phishing_probability": 0.99,
            "legitimate_probability": 0.01,
            "model": "random_forest",
        },
    )

    result_without_ml = engine.analyze_parsed_email(parsed_email)

    result_with_ml = engine.analyze_parsed_email(
        parsed_email,
        include_ml=True,
    )

    assert (
        result_without_ml["risk_assessment"]
        == result_with_ml["risk_assessment"]
    )

    assert result_without_ml["risk_assessment"]["risk_score"] == 90
    assert result_with_ml["ml_assessment"]["score_impact"] == 0


def test_ml_prediction_failure_does_not_interrupt_rule_detection(
    monkeypatch,
):
    """Verify that ML errors do not interrupt rule-based analysis."""

    import models.inference as inference

    engine, parsed_email = _configure_ml_isolation_pipeline(monkeypatch)

    def failing_prediction(url):
        raise RuntimeError("Simulated model inference failure")

    monkeypatch.setattr(
        inference,
        "predict_url",
        failing_prediction,
    )

    result = engine.analyze_parsed_email(
        parsed_email,
        include_ml=True,
    )

    assert result["ml_assessment"]["status"] == "unavailable"
    assert len(result["ml_assessment"]["errors"]) == 1

    # Rule-based detection must still complete normally.
    assert result["risk_assessment"]["risk_score"] == 90
    assert result["risk_assessment"]["severity"] == "critical"
    assert len(result["risk_assessment"]["findings"]) == 4





def test_normal_pdf_attachment_does_not_generate_findings():
    from src.detection_engine import (
        analyze_attachment_signals,
        evaluate_attachment_rules,
    )

    parsed_email = {
        "attachments": [{
            "filename": "invoice.pdf",
            "extension": ".pdf",
            "content_type": "application/pdf",
            "size": 1024,
            "sha256": "a" * 64,
            "detected_type": "pdf",
            "signature_mismatch": False,
        }]
    }

    signals = analyze_attachment_signals(parsed_email)

    assert signals["total"] == 1
    assert evaluate_attachment_rules(signals) == []


def test_executable_attachment_generates_att001():
    from src.detection_engine import (
        analyze_attachment_signals,
        evaluate_attachment_rules,
    )

    parsed_email = {
        "attachments": [{
            "filename": "program.exe",
            "extension": ".exe",
            "content_type": "application/octet-stream",
            "size": 2048,
            "sha256": "b" * 64,
            "detected_type": "pe",
            "signature_mismatch": False,
        }]
    }

    findings = evaluate_attachment_rules(
        analyze_attachment_signals(parsed_email)
    )

    assert [finding["rule_id"] for finding in findings] == ["ATT-001"]
    assert findings[0]["category"] == "attachment"
    assert findings[0]["points"] == 20


def test_double_extension_generates_att002_without_att001():
    from src.detection_engine import (
        analyze_attachment_signals,
        evaluate_attachment_rules,
    )

    parsed_email = {
        "attachments": [{
            "filename": "invoice.pdf.exe",
            "extension": ".exe",
            "content_type": "application/octet-stream",
            "size": 2048,
            "sha256": "c" * 64,
            "detected_type": "pe",
            "signature_mismatch": False,
        }]
    }

    findings = evaluate_attachment_rules(
        analyze_attachment_signals(parsed_email)
    )

    assert [finding["rule_id"] for finding in findings] == ["ATT-002"]


def test_attachment_signature_mismatch_generates_att003():
    from src.detection_engine import (
        analyze_attachment_signals,
        evaluate_attachment_rules,
    )

    parsed_email = {
        "attachments": [{
            "filename": "invoice.pdf",
            "extension": ".pdf",
            "content_type": "application/pdf",
            "size": 2048,
            "sha256": "d" * 64,
            "detected_type": "pe",
            "signature_mismatch": True,
        }]
    }

    findings = evaluate_attachment_rules(
        analyze_attachment_signals(parsed_email)
    )

    assert [finding["rule_id"] for finding in findings] == ["ATT-003"]
    assert findings[0]["points"] == 15


def test_attachment_findings_contribute_to_email_risk_score():
    from src.detection_engine import analyze_parsed_email

    parsed_email = {
        "headers": {},
        "urls": [],
        "body": {"plain_text": "", "html": ""},
        "attachments": [{
            "filename": "program.exe",
            "extension": ".exe",
            "content_type": "application/octet-stream",
            "size": 2048,
            "sha256": "e" * 64,
            "detected_type": "pe",
            "signature_mismatch": False,
        }],
    }

    result = analyze_parsed_email(parsed_email)

    assert result["attachment_analysis"]["total"] == 1
    assert any(
        finding["rule_id"] == "ATT-001"
        for finding in result["risk_assessment"]["findings"]
    )
    assert result["risk_assessment"]["risk_score"] >= 20