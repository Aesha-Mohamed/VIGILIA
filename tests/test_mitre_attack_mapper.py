"""
Unit tests for MITRE ATT&CK phishing technique mapping.
"""

import pytest

from src.mitre_attack_mapper import (
    MITRE_PHISHING,
    PHISHING_SUBTECHNIQUES,
    map_mitre_attack,
)


def create_analysis_result(findings):
    """
    Create a minimal detection-engine result for mapper testing.
    """

    return {
        "risk_assessment": {
            "risk_score": 50,
            "severity": "medium",
            "findings": findings,
        }
    }


def create_threat_intel_finding(url):
    """
    Create a TI-001 finding with confirmed malicious URL evidence.
    """

    return {
        "rule_id": "TI-001",
        "category": "threat_intelligence",
        "title": "Malicious URL detected",
        "description": "The URL matched a local threat-intelligence indicator.",
        "points": 50,
        "evidence": {
            "url": url,
            "urls": [url],
            "matches": [
                {
                    "indicator_type": "domain",
                    "indicator": "malicious.example",
                }
            ],
        },
    }


def test_malicious_url_maps_to_spearphishing_link():
    """A confirmed malicious URL should map to T1566.002."""

    finding = create_threat_intel_finding(
        "https://malicious.example/login"
    )

    result = map_mitre_attack(create_analysis_result([finding]))

    assert len(result) == 1
    assert result[0]["technique_id"] == "T1566.002"
    assert result[0]["technique_name"] == "Spearphishing Link"
    assert result[0]["parent_technique_id"] == "T1566"
    assert result[0]["parent_technique_name"] == "Phishing"
    assert result[0]["tactic"] == "Initial Access"


def test_mapping_preserves_original_detection_evidence():
    """The mapping should retain the original finding and URL evidence."""

    finding = create_threat_intel_finding(
        "https://malicious.example/login"
    )

    result = map_mitre_attack(create_analysis_result([finding]))

    mapping = result[0]

    assert mapping["related_rule_ids"] == ["TI-001"]
    assert mapping["evidence"]["malicious_urls"] == [
        "https://malicious.example/login"
    ]
    assert mapping["evidence"]["supporting_findings"][0]["evidence"] == (
        finding["evidence"]
    )


def test_multiple_malicious_urls_are_combined_in_one_mapping():
    """Multiple malicious URL findings should produce one technique mapping."""

    findings = [
        create_threat_intel_finding(
            "https://first-malicious.example/login"
        ),
        create_threat_intel_finding(
            "https://second-malicious.example/account"
        ),
    ]

    result = map_mitre_attack(create_analysis_result(findings))

    assert len(result) == 1
    assert result[0]["technique_id"] == "T1566.002"
    assert result[0]["related_rule_ids"] == ["TI-001"]
    assert result[0]["evidence"]["malicious_urls"] == [
        "https://first-malicious.example/login",
        "https://second-malicious.example/account",
    ]
    assert len(result[0]["evidence"]["supporting_findings"]) == 2


def test_duplicate_urls_are_removed_from_mapping():
    """Repeated URLs should not be duplicated in the mapping evidence."""

    finding = create_threat_intel_finding(
        "https://malicious.example/login"
    )
    finding["evidence"]["urls"] = [
        "https://malicious.example/login",
        "https://malicious.example/login",
    ]

    result = map_mitre_attack(create_analysis_result([finding]))

    assert result[0]["evidence"]["malicious_urls"] == [
        "https://malicious.example/login"
    ]


@pytest.mark.parametrize(
    "finding",
    [
        {
            "rule_id": "URL-001",
            "evidence": {
                "url": "https://suspicious.example/login",
            },
        },
        {
            "rule_id": "CNT-002",
            "evidence": {
                "matched_keywords": ["password", "verify account"],
            },
        },
        {
            "rule_id": "HDR-004",
            "evidence": {
                "from_domain": "company.example",
                "reply_to_domain": "external.example",
            },
        },
    ],
)
def test_suspicious_signals_alone_do_not_establish_spearphishing_link(
    finding,
):
    """URL characteristics and other suspicious signals are insufficient."""

    result = map_mitre_attack(create_analysis_result([finding]))

    assert result == []


def test_threat_intel_finding_without_url_evidence_is_not_mapped():
    """A TI-001 finding without URL evidence should not be mapped."""

    finding = {
        "rule_id": "TI-001",
        "evidence": {
            "indicator": "malicious.example",
        },
    }

    result = map_mitre_attack(create_analysis_result([finding]))

    assert result == []


def test_empty_findings_return_no_mapping():
    """An email without findings should produce no MITRE mapping."""

    result = map_mitre_attack(create_analysis_result([]))

    assert result == []


@pytest.mark.parametrize(
    "invalid_input",
    [
        None,
        [],
        "invalid",
        123,
        {},
        {"risk_assessment": None},
        {"risk_assessment": {"findings": None}},
        {"risk_assessment": {"findings": "invalid"}},
    ],
)
def test_invalid_analysis_results_are_handled_safely(invalid_input):
    """Invalid or incomplete analysis results should not raise exceptions."""

    assert map_mitre_attack(invalid_input) == []


def test_non_dictionary_findings_are_ignored():
    """Malformed entries should not prevent valid findings from being mapped."""

    findings = [
        None,
        "invalid",
        create_threat_intel_finding(
            "https://malicious.example/login"
        ),
    ]

    result = map_mitre_attack(create_analysis_result(findings))

    assert len(result) == 1
    assert result[0]["technique_id"] == "T1566.002"


def test_unsupported_subtechniques_are_not_automatically_mapped():
    """Attachment, service, and voice mappings remain unsupported."""

    assert PHISHING_SUBTECHNIQUES["T1566.001"][
        "automatic_mapping_supported"
    ] is False

    assert PHISHING_SUBTECHNIQUES["T1566.003"][
        "automatic_mapping_supported"
    ] is False

    assert PHISHING_SUBTECHNIQUES["T1566.004"][
        "automatic_mapping_supported"
    ] is False


def test_mapping_does_not_modify_detection_results_or_risk_score():
    """MITRE mapping must not change the original findings or risk score."""

    finding = create_threat_intel_finding(
        "https://malicious.example/login"
    )
    analysis_result = create_analysis_result([finding])

    original_score = analysis_result["risk_assessment"]["risk_score"]
    original_findings = [
        finding.copy()
        for finding in analysis_result["risk_assessment"]["findings"]
    ]

    map_mitre_attack(analysis_result)

    assert analysis_result["risk_assessment"]["risk_score"] == original_score
    assert analysis_result["risk_assessment"]["findings"] == original_findings


def test_parent_technique_and_subtechniques_are_documented():
    """The mapper should document the requested phishing technique family."""

    assert MITRE_PHISHING["technique_id"] == "T1566"
    assert MITRE_PHISHING["technique_name"] == "Phishing"

    assert set(PHISHING_SUBTECHNIQUES) == {
        "T1566.001",
        "T1566.002",
        "T1566.003",
        "T1566.004",
    }



def test_credential_request_and_email_url_map_to_spearphishing_link():
    finding = {
        "rule_id": "CNT-002",
        "category": "content",
        "title": "Credential request detected",
        "evidence": {
            "detected": True,
            "matched_keywords": ["password", "verify account"],
        },
    }

    parsed_email = {
        "urls": ["https://login-example.test/verify"],
        "attachments": [],
    }

    result = map_mitre_attack(
        create_analysis_result([finding]),
        parsed_email=parsed_email,
    )

    assert len(result) == 1
    assert result[0]["technique_id"] == "T1566.002"
    assert result[0]["mapping_confidence"] == "medium"
    assert result[0]["related_rule_ids"] == ["CNT-002"]


def test_password_field_and_email_url_map_to_spearphishing_link():
    finding = {
        "rule_id": "CNT-004",
        "category": "content",
        "title": "HTML password field detected",
        "evidence": {
            "detected": True,
        },
    }

    parsed_email = {
        "urls": ["https://login-example.test"],
    }

    result = map_mitre_attack(
        create_analysis_result([finding]),
        parsed_email=parsed_email,
    )

    assert len(result) == 1
    assert result[0]["technique_id"] == "T1566.002"


def test_html_link_mismatch_and_email_url_map_to_spearphishing_link():
    finding = {
        "rule_id": "CNT-007",
        "category": "content",
        "title": "HTML link mismatch detected",
        "evidence": {
            "mismatches_detected": True,
        },
    }

    parsed_email = {
        "urls": ["https://external-example.test/login"],
    }

    result = map_mitre_attack(
        create_analysis_result([finding]),
        parsed_email=parsed_email,
    )

    assert len(result) == 1
    assert result[0]["technique_id"] == "T1566.002"


def test_two_correlated_phishing_indicators_map_with_medium_confidence():
    findings = [
        {
            "rule_id": "CNT-001",
            "category": "content",
            "title": "Urgency language detected",
            "evidence": {"detected": True},
        },
        {
            "rule_id": "CNT-003",
            "category": "content",
            "title": "Impersonation language detected",
            "evidence": {"detected": True},
        },
    ]

    parsed_email = {
        "urls": ["https://example.test/verify"],
    }

    result = map_mitre_attack(
        create_analysis_result(findings),
        parsed_email=parsed_email,
    )

    assert len(result) == 1
    assert result[0]["technique_id"] == "T1566.002"
    assert result[0]["mapping_confidence"] == "medium"


def test_urgency_alone_does_not_map_even_with_email_url():
    finding = {
        "rule_id": "CNT-001",
        "category": "content",
        "title": "Urgency language detected",
        "evidence": {"detected": True},
    }

    parsed_email = {
        "urls": ["https://example.test/verify"],
    }

    result = map_mitre_attack(
        create_analysis_result([finding]),
        parsed_email=parsed_email,
    )

    assert result == []


def test_critical_severity_alone_does_not_create_mitre_mapping():
    analysis_result = create_analysis_result([])
    analysis_result["risk_assessment"]["severity"] = "critical"
    analysis_result["risk_assessment"]["risk_score"] = 100

    parsed_email = {
        "urls": [],
        "attachments": [],
    }

    assert map_mitre_attack(
        analysis_result,
        parsed_email=parsed_email,
    ) == []


def test_attachment_presence_alone_does_not_map_to_spearphishing_attachment():
    parsed_email = {
        "urls": [],
        "attachments": [
            {
                "filename": "invoice.pdf",
                "content_type": "application/pdf",
                "size": 50000,
            }
        ],
    }

    result = map_mitre_attack(
        create_analysis_result([]),
        parsed_email=parsed_email,
    )

    assert result == []


def test_ti_mapping_has_high_confidence_without_content_findings():
    finding = create_threat_intel_finding(
        "https://malicious.example/login"
    )

    result = map_mitre_attack(
        create_analysis_result([finding]),
        parsed_email={"urls": ["https://malicious.example/login"]},
    )

    assert len(result) == 1
    assert result[0]["technique_id"] == "T1566.002"
    assert result[0]["mapping_confidence"] == "high"


def test_mapping_preserves_original_analysis_result():
    finding = {
        "rule_id": "CNT-002",
        "category": "content",
        "title": "Credential request detected",
        "evidence": {"detected": True},
    }

    analysis_result = create_analysis_result([finding])
    original = {
        "risk_score": analysis_result["risk_assessment"]["risk_score"],
        "findings": [
            dict(item)
            for item in analysis_result["risk_assessment"]["findings"]
        ],
    }

    map_mitre_attack(
        analysis_result,
        parsed_email={"urls": ["https://example.test/login"]},
    )

    assert analysis_result["risk_assessment"]["risk_score"] == (
        original["risk_score"]
    )
    assert analysis_result["risk_assessment"]["findings"] == (
        original["findings"]
    )
