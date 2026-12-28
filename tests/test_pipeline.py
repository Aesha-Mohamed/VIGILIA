
"""
Integration tests for the main phishing detection pipeline.

All external SIEM delivery is mocked so these tests do not require
a running Splunk instance or a real HEC token.
"""

from pathlib import Path

import pytest

import main

# Provide a minimal parsed email structure for pipeline tests.
@pytest.fixture
def parsed_email():
    return {
        "headers": {
            "from": "sender@example.test",
            "to": "analyst@example.test",
            "subject": "Synthetic phishing test",
            "message_id": "<pipeline-test@example.test>",
        },
        "authentication": {
            "authentication_results": [],
            "received_spf": [],
            "dkim_signatures": [],
        },
        "body": {
            "plain_text": "Synthetic test message.",
            "html": "",
        },
        "urls": ["https://example.test/login"],
        "attachments": [],
    }

# Provide a minimal Detection Engine result.
@pytest.fixture
def analysis_result():
    return {
        "header_analysis": {},
        "url_analysis": [
            {
                "url": "https://example.test/login",
                "features": {},
                "patterns": [],
                "lookalike": {},
            }
        ],
        "threat_intelligence": [],
        "content_analysis": {},
        "risk_assessment": {
            "risk_score": 75,
            "raw_score": 75,
            "adjusted_score": 75,
            "severity": "high",
            "findings": [
                {
                    "rule_id": "URL-001",
                    "description": "Synthetic suspicious URL finding.",
                    "points": 25,
                }
            ],
            "total_findings": 1,
            "category_counts": {"url": 1},
        },
    }

# Provide a minimal MITRE mapping for propagation tests.
@pytest.fixture
def mitre_mappings():
    return [
        {
            "technique_id": "T1566.002",
            "technique_name": "Spearphishing Link",
            "tactic": "Initial Access",
            "related_rule_ids": ["URL-001"],
            "evidence": {
                "malicious_urls": ["https://example.test/login"],
            },
            "mapping_reason": "Synthetic test mapping.",
        }
    ]

# Provide a minimal report with the structure expected by the pipeline.
@pytest.fixture
def case_report(mitre_mappings):
    return {
        "case": {
            "case_id": "pipeline-test-case",
            "title": "Synthetic phishing analysis case",
        },
        "email": {
            "sender": "sender@example.test",
            "subject": "Synthetic phishing test",
            "message_id": "<pipeline-test@example.test>",
        },
        "assessment": {
            "risk_score": 75,
            "severity": "high",
        },
        "findings": [],
        "iocs": [],
        "threat_intelligence": [],
        "mitre_attack": mitre_mappings,
        "response_recommendations": [],
        "limitations": [],
    }

# Test the complete successful flow using raw email bytes.
def test_pipeline_processes_raw_email_bytes(
    monkeypatch,
    tmp_path,
    parsed_email,
    analysis_result,
    mitre_mappings,
    case_report,
):
    calls = []

    # Replace the parser with a controlled test result.
    def fake_parse_email_bytes(raw_email):
        calls.append("parse")
        assert raw_email == b"From: sender@example.test\r\n\r\nTest"
        return parsed_email

    # Replace detection with a controlled analysis result.
    def fake_analyze(email, trusted_authserv_id=None):
        calls.append("analyze")
        assert email is parsed_email
        assert trusted_authserv_id == "trusted.example.test"
        return analysis_result

    # Replace the MITRE mapper with a predictable mapping.
    def fake_map_mitre(result, parsed_email=None):
        calls.append("mitre")
        assert result is analysis_result
        return mitre_mappings

    # Replace report creation with a controlled report.
    def fake_create_report(
        parsed_email,
        analysis_result,
        mitre_mappings=None,
    ):
        calls.append("create_report")
        assert parsed_email is not None
        assert analysis_result is not None
        assert mitre_mappings is mitre_mappings_fixture
        return case_report

    # Replace report saving and verify that the expected report is saved.
    def fake_save_report(report, output_dir="output"):
        calls.append("save_report")
        assert report is case_report
        assert Path(output_dir) == tmp_path
        return {
            "json_path": str(tmp_path / "case_pipeline-test-case.json"),
            "markdown_path": str(tmp_path / "case_pipeline-test-case.md"),
        }

    # Replace Splunk forwarding to avoid external network requests.
    def fake_forward(
        analysis_result,
        email_metadata=None,
        mitre_mappings=None,
    ):
        calls.append("splunk")
        assert analysis_result is analysis_result_fixture
        assert mitre_mappings is mitre_mappings_fixture
        assert email_metadata["sender"] == "sender@example.test"
        return {"status": "success", "status_code": 200}

    # Preserve the exact fixture objects for identity assertions.
    mitre_mappings_fixture = mitre_mappings
    analysis_result_fixture = analysis_result

    # Patch the functions used by main.py.
    monkeypatch.setattr(main, "parse_email_bytes", fake_parse_email_bytes)
    monkeypatch.setattr(main, "analyze_parsed_email", fake_analyze)
    monkeypatch.setattr(main, "map_mitre_attack", fake_map_mitre)
    monkeypatch.setattr(main, "create_case_report", fake_create_report)
    monkeypatch.setattr(main, "save_case_report", fake_save_report)
    monkeypatch.setattr(main, "forward_analysis_to_splunk", fake_forward)

    # Execute the complete pipeline.
    result = main.run_pipeline(
        email_source=b"From: sender@example.test\r\n\r\nTest",
        output_dir=tmp_path,
        trusted_authserv_id="trusted.example.test",
    )

    # Confirm that all stages ran in the intended order.
    assert calls == [
        "parse",
        "analyze",
        "mitre",
        "create_report",
        "save_report",
        "splunk",
    ]

    # Verify the returned pipeline components.
    assert result["status"] == "completed"
    assert result["analysis_result"] is analysis_result
    assert result["mitre_mappings"] is mitre_mappings
    assert result["case_report"] is case_report
    assert result["splunk"]["status"] == "success"

# Test that file-based input uses the EML parser.
def test_pipeline_processes_eml_file(
    monkeypatch,
    tmp_path,
    parsed_email,
    analysis_result,
    mitre_mappings,
    case_report,
):
    # Create a temporary EML file.
    eml_path = tmp_path / "sample.eml"
    eml_path.write_bytes(b"From: sender@example.test\r\n\r\nTest")

    # Mock parsing to confirm the expected file path is passed.
    def fake_parse_eml(file_path):
        assert Path(file_path) == eml_path
        return parsed_email

    # Mock the remaining pipeline stages.
    monkeypatch.setattr(main, "parse_eml", fake_parse_eml)
    monkeypatch.setattr(
        main,
        "analyze_parsed_email",
        lambda email, trusted_authserv_id=None: analysis_result,
    )
    monkeypatch.setattr(
        main,
        "map_mitre_attack",
        lambda result, parsed_email=None: mitre_mappings
    )
    monkeypatch.setattr(
        main,
        "create_case_report",
        lambda **kwargs: case_report,
    )
    monkeypatch.setattr(
        main,
        "save_case_report",
        lambda report, output_dir: {
            "json_path": "case.json",
            "markdown_path": "case.md",
        },
    )

    # Disable forwarding because this test focuses on file parsing.
    result = main.run_pipeline(
        email_source=eml_path,
        output_dir=tmp_path,
        forward_to_splunk=False,
    )

    assert result["status"] == "completed"
    assert result["splunk"]["status"] == "skipped"

# Verify that the same MITRE mappings reach the report and SIEM.
def test_pipeline_uses_same_mitre_mappings_for_report_and_splunk(
    monkeypatch,
    tmp_path,
    parsed_email,
    analysis_result,
    mitre_mappings,
    case_report,
):
    captured = {}

    # Mock the parser and Detection Engine.
    monkeypatch.setattr(
        main,
        "parse_email_bytes",
        lambda raw: parsed_email,
    )
    monkeypatch.setattr(
        main,
        "analyze_parsed_email",
        lambda email, trusted_authserv_id=None: analysis_result,
    )

    # Return one shared MITRE mapping object.
    monkeypatch.setattr(
        main,
        "map_mitre_attack",
        lambda result, parsed_email=None: mitre_mappings,
    )

    # Capture the mappings passed into the report generator.
    def fake_create_report(
        parsed_email,
        analysis_result,
        mitre_mappings=None,
    ):
        captured["report_mitre"] = mitre_mappings
        return case_report

    # Capture the mappings passed into Splunk forwarding.
    def fake_forward(
        analysis_result,
        email_metadata=None,
        mitre_mappings=None,
    ):
        captured["splunk_mitre"] = mitre_mappings
        return {"status": "success"}

    monkeypatch.setattr(main, "create_case_report", fake_create_report)
    monkeypatch.setattr(
        main,
        "save_case_report",
        lambda report, output_dir: {},
    )
    monkeypatch.setattr(
        main,
        "forward_analysis_to_splunk",
        fake_forward,
    )

    # Execute the pipeline.
    main.run_pipeline(
        email_source=b"synthetic email",
        output_dir=tmp_path,
    )

    # Both modules must receive the exact same mapping object.
    assert captured["report_mitre"] is mitre_mappings
    assert captured["splunk_mitre"] is mitre_mappings

# Verify that a Splunk failure does not discard a saved report.
def test_pipeline_preserves_report_when_splunk_fails(
    monkeypatch,
    tmp_path,
    parsed_email,
    analysis_result,
    mitre_mappings,
    case_report,
):
    saved_paths = {
        "json_path": str(tmp_path / "case.json"),
        "markdown_path": str(tmp_path / "case.md"),
    }

    # Mock parsing and analysis.
    monkeypatch.setattr(
        main,
        "parse_email_bytes",
        lambda raw: parsed_email,
    )
    monkeypatch.setattr(
        main,
        "analyze_parsed_email",
        lambda email, trusted_authserv_id=None: analysis_result,
    )
    monkeypatch.setattr(
        main,
        "map_mitre_attack",
        lambda result, parsed_email=None: mitre_mappings,
    )
    monkeypatch.setattr(
        main,
        "create_case_report",
        lambda **kwargs: case_report,
    )

    # Record that the report was saved before Splunk was attempted.
    def fake_save(report, output_dir):
        return saved_paths

    def fake_forward(**kwargs):
        assert saved_paths["json_path"].endswith("case.json")
        raise ConnectionError("Synthetic Splunk connection failure")

    monkeypatch.setattr(main, "save_case_report", fake_save)
    monkeypatch.setattr(
        main,
        "forward_analysis_to_splunk",
        fake_forward,
    )

    # Run the pipeline and inspect the result.
    result = main.run_pipeline(
        email_source=b"synthetic email",
        output_dir=tmp_path,
    )

    assert result["status"] == "completed"
    assert result["report_files"] == saved_paths
    assert result["case_report"] is case_report
    assert result["splunk"]["status"] == "failed"
    assert "ConnectionError" in result["splunk"]["message"]

# Verify that Splunk can be disabled without calling its integration.
def test_pipeline_can_skip_splunk(
    monkeypatch,
    tmp_path,
    parsed_email,
    analysis_result,
    mitre_mappings,
    case_report,
):
    # Mock all local processing stages.
    monkeypatch.setattr(
        main,
        "parse_email_bytes",
        lambda raw: parsed_email,
    )
    monkeypatch.setattr(
        main,
        "analyze_parsed_email",
        lambda email, trusted_authserv_id=None: analysis_result,
    )
    monkeypatch.setattr(
        main,
        "map_mitre_attack",
        lambda result, parsed_email=None: mitre_mappings,
    )
    monkeypatch.setattr(
        main,
        "create_case_report",
        lambda **kwargs: case_report,
    )
    monkeypatch.setattr(
        main,
        "save_case_report",
        lambda report, output_dir: {},
    )

    # Make any accidental Splunk call fail the test.
    def unexpected_splunk_call(**kwargs):
        pytest.fail("Splunk must not be called when forwarding is disabled.")

    monkeypatch.setattr(
        main,
        "forward_analysis_to_splunk",
        unexpected_splunk_call,
    )

    # Execute the pipeline with forwarding disabled.
    result = main.run_pipeline(
        email_source=b"synthetic email",
        output_dir=tmp_path,
        forward_to_splunk=False,
    )

    assert result["splunk"]["status"] == "skipped"

# Verify that nonexistent EML paths are rejected.
def test_pipeline_rejects_nonexistent_file(tmp_path):
    missing_file = tmp_path / "missing.eml"

    with pytest.raises(FileNotFoundError):
        main.run_pipeline(
            email_source=missing_file,
            forward_to_splunk=False,
        )

# Verify that unsupported input types are rejected.
def test_pipeline_rejects_unsupported_input_type():
    with pytest.raises(TypeError):
        main.run_pipeline(
            email_source=12345,
            forward_to_splunk=False,
        )