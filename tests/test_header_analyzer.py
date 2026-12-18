# Import all header-analysis functions that we need to test.
from src.header_analyzer import (
    analyze_authentication,
    analyze_reply_to,
    analyze_authentication_alignment,
)
from src.header_analyzer import analyze_reply_to_evidence


def test_all_authentication_results_pass():
    # Prepare authentication results where all mechanisms pass.
    authentication = {
        "authentication_results": [
            "mail.example.com; spf=pass; dkim=pass; dmarc=pass"
        ]
    }

    # Analyze the authentication results.
    result = analyze_authentication(authentication)

    # Verify that all mechanisms are marked as passed.
    assert result == {
        "spf": "pass",
        "dkim": "pass",
        "dmarc": "pass"
    }


def test_authentication_failures():
    # Prepare authentication results containing failures.
    authentication = {
        "authentication_results": [
            "mail.example.com; spf=fail; dkim=fail; dmarc=fail"
        ]
    }

    # Analyze the authentication results.
    result = analyze_authentication(authentication)

    # Verify that all mechanisms are marked as failed.
    assert result == {
        "spf": "fail",
        "dkim": "fail",
        "dmarc": "fail"
    }


def test_mixed_authentication_results():
    # Prepare authentication results with different statuses.
    authentication = {
        "authentication_results": [
            "mail.example.com; spf=fail; dkim=pass; dmarc=fail"
        ]
    }

    # Analyze the authentication results.
    result = analyze_authentication(authentication)

    # Verify that each mechanism has the correct status.
    assert result == {
        "spf": "fail",
        "dkim": "pass",
        "dmarc": "fail"
    }


def test_missing_authentication_results():
    # Prepare an email with no authentication information.
    authentication = {
        "authentication_results": []
    }

    # Analyze the authentication results.
    result = analyze_authentication(authentication)

    # Missing information should be classified as unknown.
    assert result == {
        "spf": "unknown",
        "dkim": "unknown",
        "dmarc": "unknown"
    }


def test_missing_authentication_key():
    # Prepare an empty authentication dictionary.
    authentication = {}

    # Analyze the authentication results.
    result = analyze_authentication(authentication)

    # Missing authentication data should not cause an error.
    assert result == {
        "spf": "unknown",
        "dkim": "unknown",
        "dmarc": "unknown"
    }


def test_softfail_authentication_result():
    # Prepare an SPF softfail result.
    authentication = {
        "authentication_results": [
            "mail.example.com; spf=softfail"
        ]
    }

    # Analyze the authentication results.
    result = analyze_authentication(authentication)

    # Verify that SPF is softfail and other mechanisms are unknown.
    assert result == {
        "spf": "softfail",
        "dkim": "unknown",
        "dmarc": "unknown"
    }
#=======================================


# Import the Reply-To analysis function.
from src.header_analyzer import analyze_reply_to


def test_reply_to_matching_domains():
    # Prepare headers with matching sender and Reply-To domains.
    headers = {
        "from": "IT Support <support@example.com>",
        "reply_to": "help@example.com"
    }

    # Analyze the Reply-To information.
    result = analyze_reply_to(headers)

    # Verify that both domains match.
    assert result["status"] == "match"
    assert result["is_mismatch"] is False
    assert result["from_domain"] == "example.com"
    assert result["reply_to_domain"] == "example.com"


def test_reply_to_different_domains():
    # Prepare headers with different sender and Reply-To domains.
    headers = {
        "from": "IT Support <support@example.com>",
        "reply_to": "security@external.net"
    }

    # Analyze the Reply-To information.
    result = analyze_reply_to(headers)

    # Verify that the different domains are detected.
    assert result["status"] == "mismatch"
    assert result["is_mismatch"] is True
    assert result["from_domain"] == "example.com"
    assert result["reply_to_domain"] == "external.net"


def test_reply_to_missing():
    # Prepare headers without a Reply-To address.
    headers = {
        "from": "support@example.com",
        "reply_to": None
    }

    # Analyze the Reply-To information.
    result = analyze_reply_to(headers)

    # Verify that the comparison is not performed.
    assert result["status"] == "not_evaluated"
    assert result["is_mismatch"] is None


def test_sender_missing():
    # Prepare headers with Reply-To but without From.
    headers = {
        "from": None,
        "reply_to": "security@external.net"
    }

    # Analyze the Reply-To information.
    result = analyze_reply_to(headers)

    # Verify that the comparison cannot be completed.
    assert result["status"] == "unknown"
    assert result["is_mismatch"] is None


def test_invalid_reply_to_address():
    # Prepare headers with an invalid Reply-To value.
    headers = {
        "from": "support@example.com",
        "reply_to": "not-an-email-address"
    }

    # Analyze the Reply-To information.
    result = analyze_reply_to(headers)

    # Verify that invalid addresses are not treated as mismatches.
    assert result["status"] == "unknown"
    assert result["is_mismatch"] is None


def test_reply_to_domain_comparison_is_case_insensitive():
    # Prepare addresses with different domain letter casing.
    headers = {
        "from": "support@Example.COM",
        "reply_to": "help@example.com"
    }

    # Analyze the Reply-To information.
    result = analyze_reply_to(headers)

    # Verify that domain capitalization does not cause a mismatch.
    assert result["status"] == "match"
    assert result["is_mismatch"] is False
#=======================================

def test_missing_spf_result():
    # SPF is missing, but DKIM and DMARC are available.
    authentication = {
        "authentication_results": [
            "mail.example.com; dkim=pass; dmarc=pass"
        ]
    }

    results = analyze_authentication(authentication)

    # Missing SPF should be reported as unknown.
    assert results["spf"] == "unknown"
    assert results["dkim"] == "pass"
    assert results["dmarc"] == "pass"


def test_missing_dkim_result():
    # DKIM is missing, but SPF and DMARC are available.
    authentication = {
        "authentication_results": [
            "mail.example.com; spf=pass; dmarc=pass"
        ]
    }

    results = analyze_authentication(authentication)

    assert results["spf"] == "pass"
    assert results["dkim"] == "unknown"
    assert results["dmarc"] == "pass"


def test_missing_dmarc_result():
    # DMARC is missing, but SPF and DKIM are available.
    authentication = {
        "authentication_results": [
            "mail.example.com; spf=pass; dkim=pass"
        ]
    }

    results = analyze_authentication(authentication)

    assert results["spf"] == "pass"
    assert results["dkim"] == "pass"
    assert results["dmarc"] == "unknown"


def test_none_authentication_status():
    # The authentication mechanism reports no applicable result.
    authentication = {
        "authentication_results": [
            "mail.example.com; spf=none; dkim=none; dmarc=none"
        ]
    }

    results = analyze_authentication(authentication)

    assert results["spf"] == "none"
    assert results["dkim"] == "none"
    assert results["dmarc"] == "none"


def test_neutral_authentication_status():
    # Neutral means the mechanism did not produce a positive or negative result.
    authentication = {
        "authentication_results": [
            "mail.example.com; spf=neutral"
        ]
    }

    results = analyze_authentication(authentication)

    assert results["spf"] == "neutral"


def test_temporary_error_authentication_status():
    # temperror indicates a temporary authentication-checking error.
    authentication = {
        "authentication_results": [
            "mail.example.com; dkim=temperror"
        ]
    }

    results = analyze_authentication(authentication)

    assert results["dkim"] == "temperror"


def test_permanent_error_authentication_status():
    # permerror indicates a permanent problem evaluating the mechanism.
    authentication = {
        "authentication_results": [
            "mail.example.com; dmarc=permerror"
        ]
    }

    results = analyze_authentication(authentication)

    assert results["dmarc"] == "permerror"


def test_uppercase_authentication_results():
    # Authentication results should be recognized regardless of letter case.
    authentication = {
        "authentication_results": [
            "mail.example.com; SPF=PASS; DKIM=FAIL; DMARC=PASS"
        ]
    }

    results = analyze_authentication(authentication)

    assert results["spf"] == "pass"
    assert results["dkim"] == "fail"
    assert results["dmarc"] == "pass"


def test_multiple_authentication_headers():
    # The parser may provide more than one Authentication-Results header.
    authentication = {
        "authentication_results": [
            "mail.example.com; spf=pass; dkim=pass",
            "mail.example.com; dmarc=fail"
        ]
    }

    results = analyze_authentication(authentication)

    # The analyzer should find results across both headers.
    assert results["spf"] == "pass"
    assert results["dkim"] == "pass"
    assert results["dmarc"] == "fail"
#=======================================


def test_both_spf_and_dkim_aligned():
    # Both authenticated domains match the visible sender domain.
    headers = {
        "from": "IT Support <support@company.com>"
    }

    authentication = {
        "authentication_results": [
            "mail.example.com; "
            "spf=pass smtp.mailfrom=support@company.com; "
            "dkim=pass header.d=company.com; "
            "dmarc=pass header.from=company.com"
        ]
    }

    results = analyze_authentication_alignment(headers, authentication)

    assert results["spf"]["aligned"] is True
    assert results["dkim"]["aligned"] is True
    assert results["dmarc_aligned"] is True


def test_only_spf_aligned():
    # SPF matches the sender, but DKIM uses a different domain.
    headers = {
        "from": "support@company.com"
    }

    authentication = {
        "authentication_results": [
            "mail.example.com; "
            "spf=pass smtp.mailfrom=company.com; "
            "dkim=pass header.d=attacker.com; "
            "dmarc=pass header.from=company.com"
        ]
    }

    results = analyze_authentication_alignment(headers, authentication)

    assert results["spf"]["aligned"] is True
    assert results["dkim"]["aligned"] is False
    assert results["dmarc_aligned"] is True


def test_only_dkim_aligned():
    # DKIM matches the sender, but SPF uses a different domain.
    headers = {
        "from": "support@company.com"
    }

    authentication = {
        "authentication_results": [
            "mail.example.com; "
            "spf=pass smtp.mailfrom=attacker.com; "
            "dkim=pass header.d=company.com; "
            "dmarc=pass header.from=company.com"
        ]
    }

    results = analyze_authentication_alignment(headers, authentication)

    assert results["spf"]["aligned"] is False
    assert results["dkim"]["aligned"] is True
    assert results["dmarc_aligned"] is True


def test_neither_spf_nor_dkim_aligned():
    # Neither authenticated domain matches the visible sender domain.
    headers = {
        "from": "support@company.com"
    }

    authentication = {
        "authentication_results": [
            "mail.example.com; "
            "spf=pass smtp.mailfrom=attacker.com; "
            "dkim=pass header.d=malicious.com"
        ]
    }

    results = analyze_authentication_alignment(headers, authentication)

    assert results["spf"]["aligned"] is False
    assert results["dkim"]["aligned"] is False
    assert results["dmarc_aligned"] is False


def test_missing_authenticated_domains():
    # Authentication passes, but the authenticated domains are not provided.
    headers = {
        "from": "support@company.com"
    }

    authentication = {
        "authentication_results": [
            "mail.example.com; spf=pass; dkim=pass"
        ]
    }

    results = analyze_authentication_alignment(headers, authentication)

    assert results["spf"]["authenticated_domain"] is None
    assert results["dkim"]["authenticated_domain"] is None
    assert results["spf"]["aligned"] is False
    assert results["dkim"]["aligned"] is False
    assert results["dmarc_aligned"] is False


def test_missing_from_domain():
    # Without a visible sender domain, alignment cannot be evaluated.
    headers = {}

    authentication = {
        "authentication_results": [
            "mail.example.com; "
            "spf=pass smtp.mailfrom=company.com; "
            "dkim=pass header.d=company.com"
        ]
    }

    results = analyze_authentication_alignment(headers, authentication)

    assert results["from_domain"] is None
    assert results["spf"]["domain_match"] is None
    assert results["dkim"]["domain_match"] is None
    assert results["dmarc_aligned"] is False
#=======================================
'''
Ignore untrusted authentication headers->	Spoofed headers influencing the result
Accept trusted authentication headers->	Correctly processing the configured server
Case-insensitive trusted server matching->	Server-name capitalization differences
No matching trusted server->	Missing trusted results being treated as unknown
Ignore untrusted SPF/DKIM identities->	Incorrect domain alignment from untrusted headers
Missing authentication-results list->	Safe handling of incomplete input
'''


def test_dmarc_failure_despite_aligned_spf_and_dkim():
    # Both SPF and DKIM pass and align with the sender domain.
    # However, the reported DMARC result is fail.
    headers = {
        "from": "support@company.com"
    }

    authentication = {
        "authentication_results": [
            "mail.example.com; "
            "spf=pass smtp.mailfrom=company.com; "
            "dkim=pass header.d=company.com; "
            "dmarc=fail header.from=company.com"
        ]
    }

    results = analyze_authentication_alignment(headers, authentication)

    # SPF and DKIM are individually aligned.
    assert results["spf"]["aligned"] is True
    assert results["dkim"]["aligned"] is True

    # The reported DMARC failure must not be treated as a pass.
    assert results["dmarc_aligned"] is False
#=======================================

def test_untrusted_authentication_header_is_ignored():
    authentication = {
        "authentication_results": [
            "untrusted.example; spf=pass; dkim=pass; dmarc=pass",
            "trusted.example; spf=fail; dkim=fail; dmarc=fail",
        ]
    }

    result = analyze_authentication(
        authentication,
        trusted_authserv_id="trusted.example"
    )

    assert result == {
        "spf": "fail",
        "dkim": "fail",
        "dmarc": "fail",
    }


def test_trusted_authentication_header_is_accepted():
    authentication = {
        "authentication_results": [
            "trusted.example; spf=pass; dkim=pass; dmarc=pass"
        ]
    }

    result = analyze_authentication(
        authentication,
        trusted_authserv_id="trusted.example"
    )

    assert result == {
        "spf": "pass",
        "dkim": "pass",
        "dmarc": "pass",
    }


def test_trusted_server_matching_is_case_insensitive():
    authentication = {
        "authentication_results": [
            "Trusted.Example; spf=pass; dkim=pass; dmarc=pass"
        ]
    }

    result = analyze_authentication(
        authentication,
        trusted_authserv_id="trusted.example"
    )

    assert result["spf"] == "pass"
    assert result["dkim"] == "pass"
    assert result["dmarc"] == "pass"


def test_no_matching_trusted_server_returns_unknown():
    authentication = {
        "authentication_results": [
            "untrusted.example; spf=pass; dkim=pass; dmarc=pass"
        ]
    }

    result = analyze_authentication(
        authentication,
        trusted_authserv_id="trusted.example"
    )

    assert result == {
        "spf": "unknown",
        "dkim": "unknown",
        "dmarc": "unknown",
    }


def test_untrusted_domains_do_not_affect_alignment():
    headers = {
        "from": "employee@company.com"
    }

    authentication = {
        "authentication_results": [
            (
                "untrusted.example; spf=pass "
                "smtp.mailfrom=company.com; "
                "dkim=pass header.d=company.com; dmarc=pass"
            ),
            (
                "trusted.example; spf=fail "
                "smtp.mailfrom=attacker.com; "
                "dkim=fail header.d=attacker.com; dmarc=fail"
            ),
        ]
    }

    result = analyze_authentication_alignment(
        headers,
        authentication,
        trusted_authserv_id="trusted.example"
    )

    assert result["spf"]["authenticated_domain"] == "attacker.com"
    assert result["dkim"]["authenticated_domain"] == "attacker.com"
    assert result["spf"]["aligned"] is False
    assert result["dkim"]["aligned"] is False
    assert result["dmarc_aligned"] is False


def test_missing_authentication_results_with_trusted_server():
    authentication = {}

    result = analyze_authentication(
        authentication,
        trusted_authserv_id="trusted.example"
    )

    assert result == {
        "spf": "unknown",
        "dkim": "unknown",
        "dmarc": "unknown",
    }
#=======================================


def test_conflicting_trusted_authentication_results_return_unknown():
    """
    Conflicting results from the same trusted server must not be
    silently treated as either a pass or a fail.
    """

    # Simulate two trusted headers reporting different SPF results.
    authentication = {
        "authentication_results": [
            (
                "gateway.company.com; "
                "spf=pass; dkim=pass; dmarc=pass; "
                "smtp.mailfrom=employee@company.com; "
                "header.d=company.com"
            ),
            (
                "gateway.company.com; "
                "spf=fail; dkim=pass; dmarc=pass; "
                "smtp.mailfrom=employee@company.com; "
                "header.d=company.com"
            ),
        ]
    }

    # Analyze only results from our trusted gateway.
    results = analyze_authentication(
        authentication,
        trusted_authserv_id="gateway.company.com"
    )

    # SPF is ambiguous, so its status should be unknown.
    assert results["spf"] == "unknown"

    # The other mechanisms have consistent results.
    assert results["dkim"] == "pass"
    assert results["dmarc"] == "pass"


def test_malformed_authentication_header_returns_unknown():
    """
    Invalid authentication status values should not be accepted.
    """

    # Simulate an incomplete and malformed authentication header.
    authentication = {
        "authentication_results": [
            (
                "gateway.company.com; "
                "spf=maybe; dkim=; dmarc=pass"
            )
        ]
    }

    # Analyze the malformed header.
    results = analyze_authentication(
        authentication,
        trusted_authserv_id="gateway.company.com"
    )

    # Invalid or missing values should be unknown.
    assert results["spf"] == "unknown"
    assert results["dkim"] == "unknown"

    # A valid DMARC result should still be recognized.
    assert results["dmarc"] == "pass"


def test_invalid_sender_domain_is_not_aligned():
    """
    A malformed From address must not produce successful alignment.
    """

    # Simulate a message with an invalid visible sender address.
    headers = {
        "from": "Not A Valid Email Address"
    }

    # Provide otherwise successful authentication results.
    authentication = {
        "authentication_results": [
            (
                "gateway.company.com; "
                "spf=pass; dkim=pass; dmarc=pass; "
                "smtp.mailfrom=company.com; "
                "header.d=company.com"
            )
        ]
    }

    # Analyze the authentication alignment.
    results = analyze_authentication_alignment(
        headers,
        authentication,
        trusted_authserv_id="gateway.company.com"
    )

    # There should be no valid From domain to compare against.
    assert results["from_domain"] is None

    # Neither SPF nor DKIM can be aligned without a valid From domain.
    assert results["spf"]["aligned"] is False
    assert results["dkim"]["aligned"] is False

    # DMARC alignment must not succeed.
    assert results["dmarc_aligned"] is False


def test_multiple_reply_to_addresses_return_unknown():
    """
    Multiple Reply-To addresses should be treated as ambiguous
    instead of silently selecting one address.
    """

    # Simulate an email containing multiple Reply-To addresses.
    headers = {
        "from": "Support <support@company.com>",
        "reply_to": (
            "Support <support@company.com>, "
            "Attacker <attacker@malicious.com>"
        )
    }

    # Analyze the Reply-To header.
    results = analyze_reply_to(headers)

    # Multiple addresses make the Reply-To identity ambiguous.
    assert results["status"] == "unknown"
#=======================================


from src.header_analyzer import analyze_authentication_evidence


def test_authentication_evidence_preserves_pass_result():
    authentication = {
        "authentication_results": [
            "mail.example.com; spf=pass"
        ]
    }

    result = analyze_authentication_evidence(authentication)

    assert result["spf"]["status"] == "pass"
    assert result["spf"]["reason"] == "result_found"
    assert result["spf"]["has_conflict"] is False


def test_missing_authentication_evidence():
    authentication = {
        "authentication_results": []
    }

    result = analyze_authentication_evidence(authentication)

    assert result["spf"]["status"] == "unknown"
    assert result["spf"]["reason"] == "missing"


def test_untrusted_authentication_evidence():
    authentication = {
        "authentication_results": [
            "untrusted.example.com; spf=pass"
        ]
    }

    result = analyze_authentication_evidence(
        authentication,
        trusted_authserv_id="trusted.example.com"
    )

    assert result["spf"]["status"] == "unknown"
    assert result["spf"]["reason"] == "untrusted_source"


def test_conflicting_authentication_evidence():
    authentication = {
        "authentication_results": [
            "mail.example.com; spf=pass",
            "mail.example.com; spf=fail"
        ]
    }

    result = analyze_authentication_evidence(authentication)

    assert result["spf"]["status"] == "unknown"
    assert result["spf"]["reason"] == "conflict"
    assert result["spf"]["has_conflict"] is True


def test_malformed_authentication_evidence():
    authentication = {
        "authentication_results": [
            "mail.example.com; spf=invalid"
        ]
    }

    result = analyze_authentication_evidence(authentication)

    assert result["spf"]["status"] == "unknown"
    assert result["spf"]["reason"] == "malformed"
    assert len(result["spf"]["evidence"]) == 1
#=======================================

def test_reply_to_evidence_detects_matching_domains():
    """Verify evidence when sender and Reply-To domains match."""

    headers = {
        "from": "IT Support <support@example.com>",
        "reply_to": "help@example.com",
    }

    result = analyze_reply_to_evidence(headers)

    assert result["status"] == "match"
    assert result["reason"] == "result_found"
    assert result["is_mismatch"] is False
    assert result["evidence"]["from_domain"] == "example.com"
    assert result["evidence"]["reply_to_domain"] == "example.com"


def test_reply_to_evidence_detects_mismatching_domains():
    """Verify evidence when sender and Reply-To domains differ."""

    headers = {
        "from": "support@example.com",
        "reply_to": "attacker@malicious.com",
    }

    result = analyze_reply_to_evidence(headers)

    assert result["status"] == "mismatch"
    assert result["reason"] == "result_found"
    assert result["is_mismatch"] is True
    assert result["evidence"]["from_domain"] == "example.com"
    assert result["evidence"]["reply_to_domain"] == "malicious.com"


def test_reply_to_evidence_handles_missing_header():
    """Verify that a missing Reply-To is not treated as suspicious."""

    headers = {
        "from": "support@example.com",
        "reply_to": None,
    }

    result = analyze_reply_to_evidence(headers)

    assert result["status"] == "not_evaluated"
    assert result["reason"] == "not_evaluated"
    assert result["is_mismatch"] is None


def test_reply_to_evidence_handles_malformed_addresses():
    """Verify that invalid addresses produce an unknown result."""

    headers = {
        "from": "invalid-address",
        "reply_to": "help@example.com",
    }

    result = analyze_reply_to_evidence(headers)

    assert result["status"] == "unknown"
    assert result["reason"] == "malformed"
    assert result["is_mismatch"] is None
#=======================================
def test_reply_to_rejects_multiple_addresses():
    """Reject a Reply-To header containing multiple email addresses."""

    headers = {
        "from": "support@example.com",
        "reply_to": "first@example.com, second@example.com",
    }

    result = analyze_reply_to(headers)

    assert result["status"] == "unknown"
    assert result["reply_to_address"] is None


def test_reply_to_rejects_multiple_at_symbols():
    """Reject an email address containing multiple @ symbols."""

    headers = {
        "from": "support@example.com",
        "reply_to": "user@@example.com",
    }

    result = analyze_reply_to(headers)

    assert result["status"] == "unknown"


def test_reply_to_rejects_missing_domain():
    """Reject an email address without a domain."""

    headers = {
        "from": "support@example.com",
        "reply_to": "user@",
    }

    result = analyze_reply_to(headers)

    assert result["status"] == "unknown"


def test_reply_to_rejects_invalid_domain_labels():
    """Reject domains containing invalid labels."""

    headers = {
        "from": "support@example.com",
        "reply_to": "user@-malicious.com",
    }

    result = analyze_reply_to(headers)

    assert result["status"] == "unknown"


def test_reply_to_accepts_display_names():
    """Accept valid addresses containing display names."""

    headers = {
        "from": "IT Support <support@example.com>",
        "reply_to": "Help Desk <help@example.com>",
    }

    result = analyze_reply_to(headers)

    assert result["status"] == "match"
    assert result["from_address"] == "support@example.com"
    assert result["reply_to_address"] == "help@example.com"
    
#=======================================

def test_authentication_evidence_preserves_valid_and_malformed_results():
    """Preserve valid and malformed results from the same header."""

    authentication = {
        "authentication_results": [
            "mail.example.com; spf=pass; spf=invalid"
        ]
    }

    result = analyze_authentication_evidence(authentication)

    spf_result = result["spf"]

    # The final result must remain unknown.
    assert spf_result["status"] == "unknown"

    # The reason must explain why it is unknown.
    assert spf_result["reason"] == "malformed"

    # Both valid and malformed evidence must be preserved.
    evidence = spf_result["evidence"]

    assert any(item.get("status") == "pass" for item in evidence)
    assert any(item.get("value") == "invalid" for item in evidence)

    # There is no conflict because only one valid status was found.
    assert spf_result["has_conflict"] is False
#=======================================

