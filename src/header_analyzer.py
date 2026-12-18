# Import the regular expression module.
# We use it to identify SPF, DKIM, and DMARC results.
import re
# Import parseaddr to extract email addresses from email header values.
from email.utils import parseaddr

def extract_valid_email_address(header_value: str | None) -> str | None:
    """
    Extract and validate exactly one email address from a header value.

    Supports ordinary addresses and display-name formats such as:
        support@example.com
        IT Support <support@example.com>

    Returns:
        The normalized email address, or None if the value is invalid.
    """

    # Reject missing or non-string header values.
    if not isinstance(header_value, str) or not header_value.strip():
        return None

    # Parse the header using strict parsing.
    display_name, email_address = parseaddr(
        header_value,
        strict=True
    )

    # Reject values from which no single address could be extracted.
    if not email_address:
        return None

    # An email address must contain exactly one @ symbol.
    if email_address.count("@") != 1:
        return None

    # Separate the local part and domain.
    local_part, domain = email_address.rsplit("@", 1)

    # Both parts must be present.
    if not local_part or not domain:
        return None

    # Validate the local part using commonly supported unquoted characters.
    local_pattern = r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+"

    if not re.fullmatch(local_pattern, local_part):
        return None

    # Reject local parts with invalid dot placement.
    if local_part.startswith(".") or local_part.endswith("."):
        return None

    if ".." in local_part:
        return None

    # Validate each domain label.
    domain_labels = domain.split(".")

    for label in domain_labels:

        # Domain labels cannot be empty or longer than 63 characters.
        if not label or len(label) > 63:
            return None

        # Domain labels may contain letters, numbers, and internal hyphens.
        if not re.fullmatch(r"[A-Za-z0-9-]+", label):
            return None

        # A domain label cannot begin or end with a hyphen.
        if label.startswith("-") or label.endswith("-"):
            return None

    # Return the normalized address.
    return email_address.lower()

#======================================
def analyze_authentication(
    authentication: dict,
    trusted_authserv_id: str | None = None
) -> dict:
    """
    Analyze SPF, DKIM, and DMARC authentication results.

    Only results from the configured trusted server are considered
    when trusted_authserv_id is provided.

    If the same mechanism has conflicting results, its status
    becomes unknown rather than selecting one arbitrarily.

    Args:
        authentication: Authentication information from the email parser.
        trusted_authserv_id: Optional trusted authentication server identifier.

    Returns:
        A dictionary containing SPF, DKIM, and DMARC statuses.
    """

    # Retrieve all Authentication-Results headers.
    authentication_results = authentication.get(
        "authentication_results", []
    )

    # Store only authentication headers from the trusted server.
    selected_results = []

    # Inspect each authentication header separately.
    for result in authentication_results:

        # Extract the authentication server identifier.
        authserv_id = result.split(";", 1)[0].strip().lower()

        # Ignore headers from servers that are not trusted.
        if trusted_authserv_id:
            if authserv_id != trusted_authserv_id.lower():
                continue

        # Keep the accepted authentication header.
        selected_results.append(result)

    # Define the authentication mechanisms to analyze.
    mechanisms = ["spf", "dkim", "dmarc"]

    # Store the final authentication statuses.
    results = {}

    # Analyze each mechanism independently.
    for mechanism in mechanisms:

        # Store every valid result found for this mechanism.
        detected_statuses = []

        # Inspect every accepted authentication header.
        for result in selected_results:

            # Find all occurrences, not just the first one.
            pattern = (
                rf"\b{mechanism}\s*=\s*"
                r"(pass|fail|softfail|neutral|none|temperror|permerror)"
            )

            # Collect every matching status in this header.
            matches = re.findall(pattern, result.lower())

            # Add the discovered statuses to our collection.
            detected_statuses.extend(matches)

        # Remove duplicates while preserving the distinct statuses.
        unique_statuses = set(detected_statuses)

        # No valid result was found.
        if not unique_statuses:
            status = "unknown"

        # More than one different result indicates a conflict.
        elif len(unique_statuses) > 1:
            status = "unknown"

        # All reported results agree.
        else:
            status = unique_statuses.pop()

        # Save the final status.
        results[mechanism] = status

    # Return the authentication results.
    return results

#=======================================


def analyze_authentication_evidence(
    authentication: dict,
    trusted_authserv_id: str | None = None
) -> dict:
    """
    Analyze SPF, DKIM, and DMARC while preserving the evidence
    and the reason behind every authentication status.
    """

    # Retrieve all Authentication-Results headers.
    authentication_results = authentication.get(
        "authentication_results", []
    )

    # Store the headers accepted for analysis.
    selected_results = []

    # Track whether any authentication headers were provided.
    headers_were_provided = bool(authentication_results)

    # Filter headers using the configured trusted server.
    for result in authentication_results:

        # Extract the authentication server identifier.
        authserv_id = result.split(";", 1)[0].strip().lower()

        # Ignore headers that do not match the trusted server.
        if trusted_authserv_id:
            if authserv_id != trusted_authserv_id.lower():
                continue

        # Keep the accepted header and its server identifier.
        selected_results.append({
            "header": result,
            "authserv_id": authserv_id
        })

    # Define the supported authentication mechanisms.
    mechanisms = ["spf", "dkim", "dmarc"]

    # Define all valid authentication statuses.
    valid_statuses = {
        "pass",
        "fail",
        "softfail",
        "neutral",
        "none",
        "temperror",
        "permerror"
    }

    # Store the structured results.
    evidence_results = {}

    # Analyze each authentication mechanism separately.
    for mechanism in mechanisms:

        # Store valid statuses and their source headers.
        detected_results = []

        # Store malformed values, if any.
        malformed_values = []

        # Inspect every selected authentication header.
        for item in selected_results:

            # Retrieve the original header.
            header = item["header"]

            # Find every occurrence of this mechanism.
            pattern = rf"\b{mechanism}\s*=\s*([^;\s]+)"

            # Search without considering letter case.
            matches = re.findall(pattern, header, re.IGNORECASE)

            # Inspect each discovered status.
            for match in matches:

                # Normalize the status.
                status = match.lower()

                # Save valid statuses with their evidence.
                if status in valid_statuses:
                    detected_results.append({
                        "status": status,
                        "header": header,
                        "authserv_id": item["authserv_id"]
                    })

                # Preserve invalid values for investigation.
                else:
                    malformed_values.append({
                        "value": match,
                        "header": header,
                        "authserv_id": item["authserv_id"]
                    })

        # Prepare the common evidence information.
        mechanism_evidence = {
            "status": "unknown",
            "reason": "missing",
            "evidence": [],
            "trusted_server": trusted_authserv_id,
            "has_conflict": False
        }

        # Collect all distinct valid authentication statuses.
        unique_statuses = {
            item["status"] for item in detected_results
        }

        # Check whether the valid results contradict each other.
        has_conflict = len(unique_statuses) > 1

        # Preserve both valid and malformed evidence.
        mechanism_evidence["evidence"] = (
            detected_results + malformed_values
        )

        # Record whether conflicting valid results were found.
        mechanism_evidence["has_conflict"] = has_conflict

        # Check whether all provided headers were untrusted.
        if (
            trusted_authserv_id
            and headers_were_provided
            and not selected_results
        ):
            mechanism_evidence["reason"] = "untrusted_source"

        # Malformed values make the final result unreliable.
        elif malformed_values:
            mechanism_evidence["reason"] = "malformed"

        # No valid or malformed result was found.
        elif not detected_results:
            mechanism_evidence["reason"] = "missing"

        # Different valid results indicate a conflict.
        elif has_conflict:
            mechanism_evidence["reason"] = "conflict"

        # All valid results agree.
        else:
            mechanism_evidence["status"] = detected_results[0]["status"]
            mechanism_evidence["reason"] = "result_found"

        # Save the result for this mechanism.
        # This must be inside the mechanism loop.
        evidence_results[mechanism] = mechanism_evidence

    # Return all structured authentication evidence.
    return evidence_results


#======================================


def analyze_reply_to(headers: dict) -> dict:
    """
    Compare the sender's email domain with the Reply-To domain.

    Args:
        headers: Email header information extracted by the email parser.

    Returns:
        A dictionary containing the comparison result and extracted domains.
    """

    # Retrieve the sender and Reply-To header values.
    from_header = headers.get("from")
    reply_to_header = headers.get("reply_to")

    # If Reply-To is missing, there is no alternative reply address to compare.
    if not reply_to_header:
        return {
            "status": "not_evaluated",
            "from_address": None,
            "reply_to_address": None,
            "from_domain": None,
            "reply_to_domain": None,
            "is_mismatch": None,
        }

    # Validate and extract both email addresses.
    from_address = extract_valid_email_address(from_header)
    reply_to_address = extract_valid_email_address(reply_to_header)

    # If either address is invalid, the comparison cannot be trusted.
    if not from_address or not reply_to_address:
        return {
            "status": "unknown",
            "from_address": from_address,
            "reply_to_address": reply_to_address,
            "from_domain": None,
            "reply_to_domain": None,
            "is_mismatch": None,
        }

    # Extract the domain portion of each email address.
    from_domain = from_address.rsplit("@", 1)[1]
    reply_to_domain = reply_to_address.rsplit("@", 1)[1]

    # Compare the two domains.
    is_mismatch = from_domain != reply_to_domain

    # Return the comparison and supporting information.
    return {
        "status": "mismatch" if is_mismatch else "match",
        "from_address": from_address,
        "reply_to_address": reply_to_address,
        "from_domain": from_domain,
        "reply_to_domain": reply_to_domain,
        "is_mismatch": is_mismatch,
    }
#=======================================

def analyze_reply_to_evidence(headers: dict) -> dict:
    """
    Analyze the Reply-To header while preserving the evidence
    and the reason behind the comparison result.

    Possible reasons:
        - not_evaluated: Reply-To was not provided.
        - malformed: One or both email addresses could not be extracted.
        - result_found: Both addresses were successfully compared.

    Args:
        headers: Email header information extracted by the email parser.

    Returns:
        A dictionary containing the comparison result and supporting evidence.
    """

    # Reuse the existing function instead of duplicating its logic.
    analysis = analyze_reply_to(headers)

    # Retrieve the original header values for investigation.
    from_header = headers.get("from")
    reply_to_header = headers.get("reply_to")

    # Prepare the structured evidence result.
    evidence_result = {
        "status": analysis["status"],
        "reason": "unknown",
        "evidence": {
            "from_header": from_header,
            "reply_to_header": reply_to_header,
            "from_address": analysis["from_address"],
            "reply_to_address": analysis["reply_to_address"],
            "from_domain": analysis["from_domain"],
            "reply_to_domain": analysis["reply_to_domain"],
        },
        "is_mismatch": analysis["is_mismatch"],
    }

    # A missing Reply-To header means there is nothing to compare.
    if analysis["status"] == "not_evaluated":
        evidence_result["reason"] = "not_evaluated"

    # Invalid or incomplete addresses cannot be compared reliably.
    elif analysis["status"] == "unknown":
        evidence_result["reason"] = "malformed"

    # Both addresses were successfully compared.
    else:
        evidence_result["reason"] = "result_found"

    # Return the structured result.
    return evidence_result

#======================================



def analyze_authentication_alignment(
    headers: dict,
    authentication: dict,
    trusted_authserv_id: str | None = None
) -> dict:
    """
    Compare authenticated SPF and DKIM domains with the visible From domain.

    Only Authentication-Results headers from the configured trusted
    authentication server are considered when trusted_authserv_id is provided.

    This first version uses strict domain alignment (exact matches).

    Args:
        headers: Email headers extracted by the email parser.
        authentication: Authentication results extracted by the email parser.
        trusted_authserv_id: Optional trusted authentication server identifier.

    Returns:
        A dictionary containing SPF, DKIM, and combined alignment results.
    """

    # Retrieve the visible sender address from the From header.
    from_header = headers.get("from")

    # Extract the sender's email address, excluding any display name.
    from_address = parseaddr(from_header or "")[1]

    # Extract the domain from the visible sender address.
    if "@" in from_address:
        from_domain = from_address.rsplit("@", 1)[1].lower()
    else:
        from_domain = None

    # Retrieve all Authentication-Results headers.
    authentication_results = authentication.get(
        "authentication_results", []
    )

    # Keep only headers from the configured trusted server, if provided.
    selected_results = []

    for result in authentication_results:

        # The authentication server identifier appears before the first semicolon.
        authserv_id = result.split(";", 1)[0].strip().lower()

        # Ignore headers that do not match the trusted server.
        if trusted_authserv_id:
            if authserv_id != trusted_authserv_id.lower():
                continue

        # Keep the accepted authentication header.
        selected_results.append(result)

    # Combine only the selected headers for domain extraction.
    combined_results = " ".join(selected_results).lower()

    # Analyze authentication statuses using the same trust setting.
    auth_statuses = analyze_authentication(
        authentication,
        trusted_authserv_id
    )

    # Search for the authenticated SPF identity.
    spf_match = re.search(
        r"\bsmtp\.mailfrom\s*=\s*([^;\s]+)",
        combined_results
    )

    # Search for the DKIM signing domain.
    dkim_match = re.search(
        r"\bheader\.d\s*=\s*([^;\s]+)",
        combined_results
    )

    # Extract the SPF identity if it was found.
    spf_identity = (
        spf_match.group(1).strip("<>")
        if spf_match else None
    )

    # Extract the DKIM signing domain if it was found.
    dkim_identity = (
        dkim_match.group(1).strip("<>")
        if dkim_match else None
    )

    # Convert an SPF identity into its domain.
    if spf_identity and "@" in spf_identity:
        spf_domain = spf_identity.rsplit("@", 1)[1].lower()
    elif spf_identity:
        spf_domain = spf_identity.lower()
    else:
        spf_domain = None

    # Normalize the DKIM signing domain.
    dkim_domain = dkim_identity.lower() if dkim_identity else None

    # Compare the SPF domain with the visible From domain.
    spf_domain_match = (
        spf_domain == from_domain
        if spf_domain and from_domain
        else None
    )

    # Compare the DKIM signing domain with the visible From domain.
    dkim_domain_match = (
        dkim_domain == from_domain
        if dkim_domain and from_domain
        else None
    )

    # SPF is aligned only when SPF passes and its domain matches.
    spf_aligned = (
        auth_statuses["spf"] == "pass"
        and spf_domain_match is True
    )

    # DKIM is aligned only when DKIM passes and its signing domain matches.
    dkim_aligned = (
        auth_statuses["dkim"] == "pass"
        and dkim_domain_match is True
    )

    # DMARC alignment requires a reported DMARC pass
    # and at least one aligned SPF or DKIM mechanism.
    dmarc_aligned = (
        auth_statuses["dmarc"] == "pass"
        and (spf_aligned or dkim_aligned)
    )

    # Return the alignment results and supporting evidence.
    return {
        "from_domain": from_domain,
        "spf": {
            "authentication_status": auth_statuses["spf"],
            "authenticated_domain": spf_domain,
            "domain_match": spf_domain_match,
            "aligned": spf_aligned,
        },
        "dkim": {
            "authentication_status": auth_statuses["dkim"],
            "authenticated_domain": dkim_domain,
            "domain_match": dkim_domain_match,
            "aligned": dkim_aligned,
        },
        "dmarc_aligned": dmarc_aligned,
    }

