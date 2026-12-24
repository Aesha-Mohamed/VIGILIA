
"""
Threat Intelligence Enrichment

Enriches URLs, domains, and IP addresses using the local
SQLite threat intelligence database.

This module performs local lookups only. It does not:
- Visit submitted URLs.
- Perform DNS resolution.
- Follow redirects.
- Download threat feeds.
- Calculate a phishing verdict or risk score.
"""

import ipaddress

from urllib.parse import urlsplit

from src.threat_feed_parser import (
    normalize_feed_url,
    normalize_feed_domain,
)

from src.threat_intel_database import (
    DATABASE_PATH,
    lookup_indicator,
    lookup_allowlist_entry,
)

from src.url_analyzer import extract_registered_domain


def enrich_indicator(indicator, db_path=DATABASE_PATH):
    """
    Enrich a URL, domain, or IP address using local threat intelligence.

    Args:
        indicator: A URL, domain name, or IP address.
        db_path: Optional SQLite database path.

        Returns:
        A dictionary containing:
        - status: matched, no_match, invalid_input, or error.
          The status is based only on malicious threat intelligence matches.
        - input: Original submitted indicator.
        - checked_indicators: All indicators checked in the database.
        - matches: Malicious indicators found, including their sources.
        - allowlist_matches: Active internal allowlist entries found.
          These are recorded separately and do not override malicious matches.
        - error: Error description when applicable.
    """

    # Prepare the consistent result structure.
    result = {
        "status": None,
        "input": indicator,
        "checked_indicators": [],
        "matches": [],
        "allowlist_matches": [],
        "error": None,
    }

    # Reject empty or unsupported input types.
    if not isinstance(indicator, str) or not indicator.strip():
        result["status"] = "invalid_input"
        result["error"] = "Indicator must be a non-empty string."
        return result

    value = indicator.strip()

    # Store lookup targets without duplicates.
    lookup_targets = []
    seen_targets = set()

    def add_lookup_target(indicator_type, indicator_value):
        """Add one unique lookup target."""

        key = (indicator_type, indicator_value)

        if key not in seen_targets:
            seen_targets.add(key)
            lookup_targets.append({
                "indicator_type": indicator_type,
                "indicator": indicator_value,
            })

    try:
        # ---------------------------------------------------------
        # Step 1: Determine whether the input is an IP address.
        # ---------------------------------------------------------

        try:
            normalized_ip = str(ipaddress.ip_address(value))

            add_lookup_target("ip", normalized_ip)

        except ValueError:

            # -----------------------------------------------------
            # Step 2: Determine whether the input is a URL.
            # -----------------------------------------------------

            if "://" in value:

                # Use the same URL normalization as the feed parser.
                normalized_url = normalize_feed_url(value)

                if normalized_url is None:
                    result["status"] = "invalid_input"
                    result["error"] = "Invalid or unsupported URL."
                    return result

                # Add an exact URL lookup.
                add_lookup_target("url", normalized_url)

                # Extract the normalized URL hostname.
                hostname = urlsplit(normalized_url).hostname

                if not hostname:
                    result["status"] = "invalid_input"
                    result["error"] = "URL does not contain a valid hostname."
                    return result

                # Check whether the hostname is an IP address.
                try:
                    normalized_ip = str(ipaddress.ip_address(hostname))

                    add_lookup_target("ip", normalized_ip)

                except ValueError:

                    # Add the complete hostname as a domain lookup.
                    normalized_hostname = normalize_feed_domain(hostname)

                    if normalized_hostname is None:
                        result["status"] = "invalid_input"
                        result["error"] = "Invalid URL hostname."
                        return result

                    add_lookup_target("domain", normalized_hostname)

                    # Extract and check the registered domain.
                    registered_domain = extract_registered_domain(
                        normalized_url
                    )

                    if registered_domain:
                        normalized_registered_domain = (
                            normalize_feed_domain(registered_domain)
                        )

                        if normalized_registered_domain:
                            add_lookup_target(
                                "domain",
                                normalized_registered_domain,
                            )

            else:

                # -------------------------------------------------
                # Step 3: Handle a domain supplied without a URL.
                # -------------------------------------------------

                normalized_domain = normalize_feed_domain(value)

                if normalized_domain is None:
                    result["status"] = "invalid_input"
                    result["error"] = (
                        "Input is not a valid URL, domain, or IP address."
                    )
                    return result

                add_lookup_target("domain", normalized_domain)

                # Also check the registered domain when applicable.
                domain_url = f"https://{normalized_domain}/"

                registered_domain = extract_registered_domain(domain_url)

                if registered_domain:
                    normalized_registered_domain = (
                        normalize_feed_domain(registered_domain)
                    )

                    if normalized_registered_domain:
                        add_lookup_target(
                            "domain",
                            normalized_registered_domain,
                        )

        # ---------------------------------------------------------
        # Step 4: Query the local threat intelligence database
        #         and the separate allowlist.
        # ---------------------------------------------------------

        for target in lookup_targets:

            # Record every indicator checked, including non-matches.
            result["checked_indicators"].append(target.copy())

            # -----------------------------------------------------
            # 4A: Check malicious threat intelligence.
            # -----------------------------------------------------

            # Perform an exact, type-specific local database lookup.
            match = lookup_indicator(
                indicator=target["indicator"],
                indicator_type=target["indicator_type"],
                db_path=db_path,
            )

            # Preserve every matching indicator and its source data.
            if match is not None:
                result["matches"].append(match)

            # -----------------------------------------------------
            # 4B: Check the active allowlist independently.
            # -----------------------------------------------------

            # An allowlist match is recorded separately.
            # It does not remove or override a malicious match.
            allowlist_match = lookup_allowlist_entry(
                indicator=target["indicator"],
                indicator_type=target["indicator_type"],
                db_path=db_path,
            )

            if allowlist_match is not None:
                result["allowlist_matches"].append(allowlist_match)

        # ---------------------------------------------------------
        # Step 5: Determine the enrichment result status.
        # ---------------------------------------------------------

        if result["matches"]:
            result["status"] = "matched"
        else:
            result["status"] = "no_match"

        return result

    except Exception as exc:
        # Report database or unexpected processing errors separately.
        # An error must never be treated as a clean/no-match result.
        result["status"] = "error"
        result["error"] = str(exc)

        return result
