
"""
Main orchestration module for the Phishing Detection System.

This module connects email parsing, rule-based detection, MITRE ATT&CK
mapping, case report generation, and optional Splunk SIEM forwarding.
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Union

# Import the existing modules without duplicating their functionality.
from src.email_parser import parse_email_bytes, parse_eml
from src.detection_engine import analyze_parsed_email
from src.mitre_attack_mapper import map_additional, map_mitre_attack
from src.report_generator import create_case_report, save_case_report
from src.splunk_integration import forward_analysis_to_splunk

# Define the accepted email input types.
EmailSource = Union[bytes, str, Path]

def _extract_email_metadata(parsed_email: dict) -> dict:
    """
    Extract only the approved metadata fields for SIEM forwarding.

    Raw email bodies and attachment contents are deliberately excluded.
    """

    # Retrieve the parsed header dictionary safely.
    headers = parsed_email.get("headers", {})

    # Return only the metadata fields accepted by the SIEM module.
    return {
        "sender": headers.get("from"),
        "subject": headers.get("subject"),
        "message_id": headers.get("message_id"),
    }

def run_pipeline(
    email_source: EmailSource,
    output_dir: Union[str, Path] = "output",
    trusted_authserv_id: str | None = None,
    forward_to_splunk: bool = True,
    include_ml: bool = False,
    include_vt: bool = False,
) -> dict:
    """
    Execute the complete phishing analysis pipeline.

    Accepted inputs:
        - Raw email content as bytes.
        - A path to an EML file as str or Path.

    Returns:
        A dictionary containing the analysis, MITRE mappings,
        generated case report, saved report paths, and SIEM status.

    Important:
        Report generation and saving happen before SIEM forwarding.
        A Splunk delivery failure does not discard the generated report.
    """

    # Parse raw email bytes directly when bytes are supplied.
    if isinstance(email_source, bytes):
        parsed_email = parse_email_bytes(email_source)

    # Otherwise, treat a string or Path as an EML file location.
    elif isinstance(email_source, (str, Path)):
        eml_path = Path(email_source)

        # Reject missing paths before attempting to parse the email.
        if not eml_path.is_file():
            raise FileNotFoundError(
                f"Email file does not exist: {eml_path}"
            )

        # Use the existing EML parser for file-based input.
        parsed_email = parse_eml(eml_path)

    # Reject unsupported input types explicitly.
    else:
        raise TypeError(
            "email_source must be bytes, str, or pathlib.Path."
        )

    # Run the existing rule-based detection engine.
    # Run rule-based detection by default.
    # Pass the ML option only when explicitly enabled.
    if include_ml:
        analysis_result = analyze_parsed_email(
            parsed_email,
            trusted_authserv_id=trusted_authserv_id,
            include_ml=True,
            **({"include_vt": True} if include_vt else {}),
        )
    else:
        analysis_result = analyze_parsed_email(
            parsed_email,
            trusted_authserv_id=trusted_authserv_id,
            **({"include_vt": True} if include_vt else {}),
        )

    # Map the detection evidence to the supported MITRE ATT&CK techniques.
    mitre_mappings = map_mitre_attack(
        analysis_result,
        parsed_email=parsed_email,
    )

    mitre_mappings += map_additional(analysis_result, parsed_email)


    # Weak evidence alone should not be reported as an ATT&CK technique.
    if analysis_result.get("risk_assessment", {}).get("risk_score", 100) < 30:
        mitre_mappings = []


    # Build the consolidated incident report using the same MITRE mappings.
    case_report = create_case_report(
        parsed_email=parsed_email,
        analysis_result=analysis_result,
        mitre_mappings=mitre_mappings,
    )

    # Save the JSON and Markdown reports before attempting SIEM delivery.
    report_files = save_case_report(
        report=case_report,
        output_dir=output_dir,
    )

    # Extract approved metadata for the SIEM event.
    email_metadata = _extract_email_metadata(parsed_email)

    # Forward the analysis only when SIEM forwarding is enabled.
    if forward_to_splunk:
        try:
            splunk_result = forward_analysis_to_splunk(
                analysis_result=analysis_result,
                email_metadata=email_metadata,
                mitre_mappings=mitre_mappings,
            )

            # Ensure the forwarding function returned a structured result.
            if not isinstance(splunk_result, dict):
                splunk_result = {
                    "status": "failed",
                    "message": "Splunk integration returned an invalid result.",
                }

        # Keep successful analysis and reports if forwarding raises an error.
        except Exception as exc:
            splunk_result = {
                "status": "failed",
                "message": (
                    f"Splunk forwarding error: {type(exc).__name__}"
                ),
            }

    # Mark forwarding as skipped when explicitly disabled.
    else:
        splunk_result = {
            "status": "skipped",
            "message": "Splunk forwarding was disabled.",
        }

    # Return all pipeline outputs in one structured result.
    return {
        "status": "completed",
        "analysis_result": analysis_result,
        "mitre_mappings": mitre_mappings,
        "case_report": case_report,
        "report_files": report_files,
        "splunk": splunk_result,
    }

def main(argv=None) -> int:
    """
    Provide a command-line interface for analyzing an EML file.
    """

    # Configure the command-line arguments.
    parser = argparse.ArgumentParser(
        description="Analyze an email using the Phishing Detection System."
    )

    # Require the path to the email file.
    parser.add_argument(
        "email_file",
        help="Path to the suspicious .eml file.",
    )

    # Allow the user to select a different report output directory.
    parser.add_argument(
        "--output-dir",
        default="output",
        help="Directory for generated JSON and Markdown reports.",
    )

    # Allow an administrator to specify a trusted authentication server.
    parser.add_argument(
        "--trusted-authserv-id",
        default=None,
        help="Trusted Authentication-Results authserv-id.",
    )

    # Allow analysis without forwarding the result to Splunk.
    parser.add_argument(
        "--no-splunk",
        action="store_true",
        help="Disable Splunk SIEM forwarding.",
    )

    # Parse the supplied command-line arguments.
    args = parser.parse_args(argv)

    try:
        # Run the pipeline using the selected options.
        result = run_pipeline(
            email_source=args.email_file,
            output_dir=args.output_dir,
            trusted_authserv_id=args.trusted_authserv_id,
            forward_to_splunk=not args.no_splunk,
        )

        # Display a concise summary without printing raw email content.
        summary = {
            "status": result["status"],
            "case_id": result["case_report"]["case"]["case_id"],
            "severity": result["analysis_result"]["risk_assessment"].get(
                "severity"
            ),
            "risk_score": result["analysis_result"]["risk_assessment"].get(
                "risk_score"
            ),
            "mitre_techniques": [
                mapping.get("technique_id")
                for mapping in result["mitre_mappings"]
                if isinstance(mapping, dict)
            ],
            "report_files": result["report_files"],
            "splunk": result["splunk"],
        }

        # Print the summary in a readable JSON format.
        print(json.dumps(summary, indent=4, ensure_ascii=False))

        # A Splunk failure does not mean that local analysis failed.
        return 0

    # Display input, parsing, analysis, or report-generation errors.
    except Exception as exc:
        print(
            f"Pipeline failed: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 1

# Run the CLI only when this file is executed directly.
if __name__ == "__main__":
    raise SystemExit(main())