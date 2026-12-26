"""
Tests for the Case and Report Generator.

These tests verify report creation, evidence preservation,
IOC extraction, recommendations, and JSON/Markdown exports.
"""

import json

import pytest

from src.report_generator import (
    create_case_report,
    generate_markdown_report,
    save_case_report,
)

# A representative parsed email returned by the Email Parser.
@pytest.fixture
def sample_parsed_email():
    return {
        "headers": {
            "from": "Security Team <security@example.test>",
            "to": "user@example.test",
            "cc": None,
            "subject": "Urgent account verification",
            "date": "Fri, 25 Dec 2026 10:00:00 +0000",
            "reply_to": "attacker@different.test",
            "return_path": "<security@example.test>",
            "message_id": "<test-message-001@example.test>",
        },
        "body": {
            "plain_text": "Please verify your account immediately.",
            "html": "<p>Verify your account</p>",
        },
        "urls": [
            "https://login-example.test/verify",
            "https://example.test/account",
            "https://login-example.test/verify",
        ],
        "attachments": [
            {
                "filename": "invoice.pdf",
                "content_type": "application/pdf",
                "size": 2048,
            }
        ],
    }

# A representative result returned by the Detection Engine.
@pytest.fixture
def sample_analysis_result():
    finding = {
        "rule_id": "TI-001",
        "category": "threat_intelligence",
        "title": "Known malicious indicator detected",
        "description": "The URL matched a local malicious indicator.",
        "points": 50,
        "evidence": {
            "url": "https://login-example.test/verify",
            "urls": ["https://login-example.test/verify"],
            "matches": [
                {
                    "indicator": "login-example.test",
                    "indicator_type": "domain",
                    "source": "test_feed",
                }
            ],
        },
    }

    return {
        "header_analysis": {},
        "url_analysis": [
            {
                "url": "https://login-example.test/verify",
                "features": {},
                "patterns": {},
                "lookalike": {},
            }
        ],
        "threat_intelligence": [
            {
                "url": "https://login-example.test/verify",
                "threat_intelligence": {
                    "status": "matched",
                    "matches": [
                        {
                            "indicator": "login-example.test",
                            "indicator_type": "domain",
                            "source": "test_feed",
                        }
                    ],
                },
            }
        ],
        "content_analysis": {},
        "risk_assessment": {
            "risk_score": 90,
            "raw_score": 90,
            "adjusted_score": 90,
            "severity": "critical",
            "total_findings": 1,
            "category_counts": {
                "threat_intelligence": 1,
            },
            "findings": [finding],
        },
    }

# Verify that a complete report is generated with the expected sections.
def test_create_case_report_contains_required_sections(
    sample_parsed_email,
    sample_analysis_result,
):
    report = create_case_report(
        sample_parsed_email,
        sample_analysis_result,
    )

    assert report["schema_version"] == "1.0"
    assert report["case"]["case_id"]
    assert report["case"]["created_at"]
    assert report["case"]["status"] == "open"

    assert "email" in report
    assert "assessment" in report
    assert "findings" in report
    assert "iocs" in report
    assert "threat_intelligence" in report
    assert "mitre_attack" in report
    assert "response_recommendations" in report
    assert "limitations" in report

# Verify that the Detection Engine verdict is preserved.
def test_risk_assessment_is_preserved(
    sample_parsed_email,
    sample_analysis_result,
):
    report = create_case_report(
        sample_parsed_email,
        sample_analysis_result,
    )

    assert report["assessment"]["risk_score"] == 90
    assert report["assessment"]["raw_score"] == 90
    assert report["assessment"]["severity"] == "critical"
    assert report["assessment"]["total_findings"] == 1

# Verify that detection evidence is preserved in the report.
def test_detection_findings_are_preserved(
    sample_parsed_email,
    sample_analysis_result,
):
    report = create_case_report(
        sample_parsed_email,
        sample_analysis_result,
    )

    assert len(report["findings"]) == 1
    assert report["findings"][0]["rule_id"] == "TI-001"
    assert report["findings"][0]["points"] == 50
    assert (
        report["findings"][0]["evidence"]["url"]
        == "https://login-example.test/verify"
    )

# Verify that only approved email metadata is included.
def test_email_metadata_is_extracted(
    sample_parsed_email,
    sample_analysis_result,
):
    report = create_case_report(
        sample_parsed_email,
        sample_analysis_result,
    )

    assert report["email"]["from"] == (
        "Security Team <security@example.test>"
    )
    assert report["email"]["to"] == "user@example.test"
    assert report["email"]["subject"] == "Urgent account verification"
    assert report["email"]["message_id"] == (
        "<test-message-001@example.test>"
    )

# Verify that attachment metadata is included without attachment contents.
def test_attachment_metadata_is_included(
    sample_parsed_email,
    sample_analysis_result,
):
    report = create_case_report(
        sample_parsed_email,
        sample_analysis_result,
    )

    assert len(report["email"]["attachments"]) == 1
    assert report["email"]["attachments"][0]["filename"] == "invoice.pdf"
    assert report["email"]["attachments"][0]["size"] == 2048

# Verify that raw email body content is not copied into the report.
def test_raw_email_body_is_excluded(
    sample_parsed_email,
    sample_analysis_result,
):
    report = create_case_report(
        sample_parsed_email,
        sample_analysis_result,
    )

    serialized_report = json.dumps(report)

    assert "Please verify your account immediately." not in serialized_report
    assert "<p>Verify your account</p>" not in serialized_report
    assert "body" not in report["email"]

# Verify that URLs are deduplicated and domains are extracted locally.
def test_iocs_are_extracted_and_deduplicated(
    sample_parsed_email,
    sample_analysis_result,
):
    report = create_case_report(
        sample_parsed_email,
        sample_analysis_result,
    )

    assert report["iocs"]["urls"] == [
        "https://login-example.test/verify",
        "https://example.test/account",
    ]

    assert report["iocs"]["domains"] == [
        "login-example.test",
        "example.test",
    ]

    assert report["iocs"]["sender_addresses"] == [
        "security@example.test"
    ]

# Verify that MITRE mappings are generated by the existing mapper.
def test_mitre_mapping_is_generated(
    sample_parsed_email,
    sample_analysis_result,
):
    report = create_case_report(
        sample_parsed_email,
        sample_analysis_result,
    )

    assert len(report["mitre_attack"]) == 1
    assert report["mitre_attack"][0]["technique_id"] == "T1566.002"

# Verify that caller-supplied MITRE mappings are preserved.
def test_custom_mitre_mappings_are_used(
    sample_parsed_email,
    sample_analysis_result,
):
    custom_mapping = [
        {
            "technique_id": "T1566.002",
            "technique_name": "Spearphishing Link",
        }
    ]

    report = create_case_report(
        sample_parsed_email,
        sample_analysis_result,
        mitre_mappings=custom_mapping,
    )

    assert report["mitre_attack"] == custom_mapping

# Verify that high-risk cases receive appropriate recommendations.
def test_critical_case_gets_high_priority_recommendations(
    sample_parsed_email,
    sample_analysis_result,
):
    report = create_case_report(
        sample_parsed_email,
        sample_analysis_result,
    )

    recommendations = report["response_recommendations"]

    assert any(
        "Prioritize this case" in recommendation
        for recommendation in recommendations
    )

    assert any(
        "block the relevant URLs" in recommendation
        for recommendation in recommendations
    )

# Verify that response recommendations do not claim actions were executed.
def test_recommendations_do_not_claim_actions_were_performed(
    sample_parsed_email,
    sample_analysis_result,
):
    report = create_case_report(
        sample_parsed_email,
        sample_analysis_result,
    )

    assert report["case"]["status"] == "open"

    recommendations = " ".join(
        report["response_recommendations"]
    ).lower()

    assert "blocked successfully" not in recommendations
    assert "email quarantined" not in recommendations
    assert "account disabled" not in recommendations

# Verify that a report can be generated when no findings exist.
def test_report_with_no_findings(
    sample_parsed_email,
    sample_analysis_result,
):
    sample_analysis_result["risk_assessment"]["findings"] = []
    sample_analysis_result["risk_assessment"]["risk_score"] = 0
    sample_analysis_result["risk_assessment"]["severity"] = "low"
    sample_analysis_result["risk_assessment"]["total_findings"] = 0

    report = create_case_report(
        sample_parsed_email,
        sample_analysis_result,
    )

    assert report["findings"] == []
    assert any(
        "No detection findings" in recommendation
        for recommendation in report["response_recommendations"]
    )

# Verify that each remaining severity level receives suitable recommendations.
@pytest.mark.parametrize(
    ("severity", "expected_text"),
    [
        ("medium", "Review the findings and supporting evidence"),
        ("low", "legitimate explanation"),
        ("unexpected", "Manually review the analysis results"),
    ],
)
def test_recommendations_for_other_severity_levels(
    sample_parsed_email,
    sample_analysis_result,
    severity,
    expected_text,
):
    sample_analysis_result["risk_assessment"]["severity"] = severity

    report = create_case_report(
        sample_parsed_email,
        sample_analysis_result,
    )

    recommendations = " ".join(report["response_recommendations"])

    assert expected_text in recommendations

# Verify that invalid main inputs are rejected.
def test_invalid_parsed_email_raises_error(sample_analysis_result):
    with pytest.raises(ValueError, match="parsed_email"):
        create_case_report(
            None,
            sample_analysis_result,
        )

def test_invalid_analysis_result_raises_error(sample_parsed_email):
    with pytest.raises(ValueError, match="analysis_result"):
        create_case_report(
            sample_parsed_email,
            None,
        )

def test_missing_risk_assessment_raises_error(sample_parsed_email):
    with pytest.raises(ValueError, match="risk_assessment"):
        create_case_report(
            sample_parsed_email,
            {},
        )

# Verify that invalid MITRE mapping input is rejected.
def test_invalid_mitre_mappings_raise_error(
    sample_parsed_email,
    sample_analysis_result,
):
    with pytest.raises(ValueError, match="mitre_mappings"):
        create_case_report(
            sample_parsed_email,
            sample_analysis_result,
            mitre_mappings={},
        )

# Verify that the Markdown report contains its important sections.
def test_generate_markdown_report(
    sample_parsed_email,
    sample_analysis_result,
):
    report = create_case_report(
        sample_parsed_email,
        sample_analysis_result,
    )

    markdown = generate_markdown_report(report)

    assert "# Phishing Incident Report" in markdown
    assert "## Case Information" in markdown
    assert "## Email Summary" in markdown
    assert "## Risk Assessment" in markdown
    assert "## Detection Findings" in markdown
    assert "## Indicators of Compromise (IOCs)" in markdown
    assert "## Threat Intelligence" in markdown
    assert "## MITRE ATT&CK Mapping" in markdown
    assert "## Recommended Response Actions" in markdown

# Verify that both export formats are written to the output directory.
def test_save_case_report_creates_json_and_markdown_files(
    sample_parsed_email,
    sample_analysis_result,
    tmp_path,
):
    report = create_case_report(
        sample_parsed_email,
        sample_analysis_result,
    )

    saved_paths = save_case_report(
        report,
        output_dir=tmp_path,
    )

    json_path = tmp_path / (
        f"case_{report['case']['case_id']}.json"
    )
    markdown_path = tmp_path / (
        f"case_{report['case']['case_id']}.md"
    )

    assert json_path.exists()
    assert markdown_path.exists()

    assert saved_paths["json_path"] == str(json_path)
    assert saved_paths["markdown_path"] == str(markdown_path)

    # Confirm that the JSON file contains the original case information.
    with json_path.open("r", encoding="utf-8") as json_file:
        saved_report = json.load(json_file)

    assert saved_report["case"]["case_id"] == report["case"]["case_id"]
    assert saved_report["assessment"]["risk_score"] == 90

    # Confirm that the Markdown file contains the report title.
    markdown_content = markdown_path.read_text(encoding="utf-8")

    assert "# Phishing Incident Report" in markdown_content

# Verify that saving creates the destination directory when necessary.
def test_save_report_creates_missing_output_directory(
    sample_parsed_email,
    sample_analysis_result,
    tmp_path,
):
    report = create_case_report(
        sample_parsed_email,
        sample_analysis_result,
    )

    destination = tmp_path / "new_reports"

    save_case_report(
        report,
        output_dir=destination,
    )

    assert destination.exists()
    assert destination.is_dir()

# Verify that invalid reports cannot be exported.
def test_save_invalid_report_raises_error(tmp_path):
    with pytest.raises(ValueError, match="report"):
        save_case_report(
            None,
            output_dir=tmp_path,
        )

def test_save_report_requires_case_id(tmp_path):
    with pytest.raises(ValueError, match="case_id"):
        save_case_report(
            {"case": {}},
            output_dir=tmp_path,
        )