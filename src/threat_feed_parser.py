
"""
Threat Feed Parser

Parses and validates indicators downloaded from threat intelligence feeds.

This module does not visit, resolve, or execute any indicator URLs.
"""

import ipaddress

from urllib.parse import urlsplit, urlunsplit

# Validate IP addresses using Python's standard library.
import ipaddress

# Validate and normalize domain names.
import re


def normalize_feed_url(value: str) -> str | None:
    """
    Validate and normalize a URL from a threat intelligence feed.

    Preserves the URL path, query string, and fragment.

    Returns:
        Normalized URL, or None if invalid.
    """

    if not isinstance(value, str):
        return None

    value = value.strip()

    if not value:
        return None

    try:
        parsed = urlsplit(value)

        # Only HTTP and HTTPS indicators are supported.
        scheme = parsed.scheme.lower()

        if scheme not in {"http", "https"}:
            return None

        # Reject embedded credentials.
        if parsed.username is not None or parsed.password is not None:
            return None

        hostname = parsed.hostname

        if not hostname:
            return None

        # Reject whitespace and invalid hostname characters.
        if any(char.isspace() for char in hostname):
            return None

        # Normalize IP addresses or internationalized domain names.
        try:
            normalized_host = str(ipaddress.ip_address(hostname))
        except ValueError:
            normalized_host = hostname.rstrip(".").encode(
                "idna"
            ).decode("ascii").lower()

            # Validate domain labels.
            if not normalized_host or len(normalized_host) > 253:
                return None

            labels = normalized_host.split(".")

            if any(
                not label
                or len(label) > 63
                or label.startswith("-")
                or label.endswith("-")
                or not all(
                    char.isalnum() or char == "-"
                    for char in label
                )
                for label in labels
            ):
                return None

        # Accessing the port also validates its numeric range.
        port = parsed.port

        # Remove default ports.
        if port == 80 and scheme == "http":
            port = None
        elif port == 443 and scheme == "https":
            port = None

        # IPv6 addresses need square brackets in the URL authority.
        if ":" in normalized_host:
            authority = f"[{normalized_host}]"
        else:
            authority = normalized_host

        if port is not None:
            authority = f"{authority}:{port}"

        # Reconstruct the URL without losing its path or query.
        normalized_url = urlunsplit((
            scheme,
            authority,
            parsed.path or "/",
            parsed.query,
            parsed.fragment
        ))

        return normalized_url

    except (ValueError, UnicodeError):
        return None


def parse_openphish_feed(content: str) -> list[dict]:
    """
    Parse OpenPhish plain-text feed content.

    Each valid URL becomes a structured IOC record.

    Duplicate normalized URLs are removed.

    Returns:
        A list of structured IOC dictionaries.
    """

    if not isinstance(content, str):
        raise ValueError("Feed content must be a string.")

    indicators = []
    seen_urls = set()

    for line_number, line in enumerate(content.splitlines(), start=1):

        # Ignore blank lines.
        line = line.strip()

        if not line:
            continue

        # Ignore comment lines.
        if line.startswith("#"):
            continue

        # Validate and normalize the URL.
        normalized_url = normalize_feed_url(line)

        if normalized_url is None:
            continue

        # Remove duplicate URLs.
        if normalized_url in seen_urls:
            continue

        seen_urls.add(normalized_url)

        # Extract the normalized hostname.
        hostname = urlsplit(normalized_url).hostname

        indicators.append({
            "indicator_type": "url",
            "indicator": normalized_url,
            "domain": hostname,
            "source": "OpenPhish",
            "source_id": "openphish",
            "feed_type": "community",
            "line_number": line_number
        })

    return indicators
#=================================



def normalize_feed_domain(value: str) -> str | None:
    """Validate and normalize a domain from a threat-intelligence feed."""

    # Reject values that are not strings.
    if not isinstance(value, str):
        return None

    # Remove surrounding whitespace and normalize capitalization.
    domain = value.strip().rstrip(".").lower()

    # Reject empty values and values containing URL or path syntax.
    if not domain or any(char in domain for char in "/:@?#"):
        return None

    try:
        # Convert internationalized domain names to ASCII.
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        return None

    # Reject IP addresses in the domain feed.
    try:
        ipaddress.ip_address(domain)
        return None
    except ValueError:
        pass

    # Enforce the maximum DNS domain length.
    if len(domain) > 253:
        return None

    # Split the domain into individual labels.
    labels = domain.split(".")

    # Require at least two labels for a fully qualified domain.
    if len(labels) < 2:
        return None

    # Validate every DNS label.
    for label in labels:
        if not label or len(label) > 63:
            return None

        # Labels may contain letters, digits, and internal hyphens.
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label):
            return None

    return domain


def parse_phishing_database_domains(content: str) -> list[dict]:
    """Parse active domain indicators from Phishing.Database."""

    # Reject invalid input types.
    if not isinstance(content, str):
        raise TypeError("Feed content must be a string.")

    indicators = []
    seen = set()

    # Process the feed one line at a time.
    for line_number, line in enumerate(content.splitlines(), start=1):

        # Remove whitespace around the current entry.
        value = line.strip()

        # Ignore empty lines and comment lines.
        if not value or value.startswith("#"):
            continue

        # Normalize and validate the domain.
        domain = normalize_feed_domain(value)

        # Skip invalid entries.
        if domain is None:
            continue

        # Avoid storing duplicate domains.
        if domain in seen:
            continue

        seen.add(domain)

        # Store the domain with its source attribution.
        indicators.append({
            "indicator_type": "domain",
            "indicator": domain,
            "domain": domain,
            "source": "Phishing.Database",
            "source_id": "phishing_db_domains",
            "feed_type": "community",
            "line_number": line_number,
        })

    return indicators


def parse_phishing_database_ips(content: str) -> list[dict]:
    """Parse active IP indicators from Phishing.Database."""

    # Reject invalid input types.
    if not isinstance(content, str):
        raise TypeError("Feed content must be a string.")

    indicators = []
    seen = set()

    # Process the feed one line at a time.
    for line_number, line in enumerate(content.splitlines(), start=1):

        # Remove whitespace around the current entry.
        value = line.strip()

        # Ignore empty lines and comment lines.
        if not value or value.startswith("#"):
            continue

        try:
            # Validate and normalize IPv4 or IPv6 addresses.
            ip_address = ipaddress.ip_address(value)
            normalized_ip = str(ip_address)
        except ValueError:
            # Ignore entries that are not valid IP addresses.
            continue

        # Avoid storing duplicate IP addresses.
        if normalized_ip in seen:
            continue

        seen.add(normalized_ip)

        # Store the IP with its source attribution.
        indicators.append({
            "indicator_type": "ip",
            "indicator": normalized_ip,
            "domain": None,
            "source": "Phishing.Database",
            "source_id": "phishing_db_ips",
            "feed_type": "community",
            "line_number": line_number,
        })

    return indicators
#===========================


def parse_phishing_database_urls(content: str) -> list[dict]:
    """Parse active phishing URLs from Phishing.Database."""

    # Reject invalid input types.
    if not isinstance(content, str):
        raise TypeError("Feed content must be a string.")

    indicators = []
    seen = set()

    # Process the feed one line at a time.
    for line_number, line in enumerate(content.splitlines(), start=1):

        # Remove surrounding whitespace.
        value = line.strip()

        # Ignore empty lines and comments.
        if not value or value.startswith("#"):
            continue

        # Validate and normalize the URL using the shared URL normalizer.
        normalized_url = normalize_feed_url(value)

        # Skip invalid URLs.
        if normalized_url is None:
            continue

        # Avoid storing duplicate URLs.
        if normalized_url in seen:
            continue

        seen.add(normalized_url)

        # Extract the hostname for domain-based lookup.
        from urllib.parse import urlsplit

        domain = urlsplit(normalized_url).hostname

        # Store the URL with its source attribution.
        indicators.append({
            "indicator_type": "url",
            "indicator": normalized_url,
            "domain": domain,
            "source": "Phishing.Database",
            "source_id": "phishing_db_urls",
            "feed_type": "community",
            "line_number": line_number,
        })

    return indicators
#===============================

def parse_feodo_tracker_feed(content: str) -> list[dict]:
    """
    Parse Feodo Tracker IP blocklist content.

    Comment lines, headers, and empty lines are ignored.
    Only valid, unique IPv4 or IPv6 addresses are stored.
    """

    # Reject invalid input types.
    if not isinstance(content, str):
        raise TypeError("Feed content must be a string.")

    indicators = []
    seen = set()

    # Process the feed one line at a time.
    for line_number, line in enumerate(content.splitlines(), start=1):

        # Remove surrounding whitespace.
        value = line.strip()

        # Ignore blank lines and Feodo Tracker comment/header lines.
        if not value or value.startswith("#"):
            continue

        try:
            # Validate and normalize the IP address.
            normalized_ip = str(ipaddress.ip_address(value))

        except ValueError:
            # Ignore headers or invalid IP entries.
            continue

        # Avoid storing duplicate IP addresses.
        if normalized_ip in seen:
            continue

        seen.add(normalized_ip)

        # Store the IP with Feodo Tracker source attribution.
        indicators.append({
            "indicator_type": "ip",
            "indicator": normalized_ip,
            "domain": None,
            "source": "Feodo Tracker",
            "source_id": "feodo_tracker",
            "feed_type": "community",
            "line_number": line_number,
        })

    return indicators
#==========================

def parse_dphish_stix_objects(objects: list[dict]) -> list[dict]:
    """
    Parse supported indicators from dPhish TAXII 2.1 STIX objects.

    Supported STIX patterns:
        - [ipv4-addr:value = '...']
        - [url:value = '...']
        - [domain-name:value = '...']

    Lifecycle handling:
        - Ignore revoked indicators.
        - Ignore expired indicators.
        - Ignore indicators whose valid_from date is in the future.
        - Accept indicators without valid_until.

    Unsupported patterns, including YARA and phone numbers,
    are ignored.

    This function only extracts and validates indicator values.
    It never visits, resolves, or executes indicators.
    """

    # Import date utilities used to check STIX indicator validity.
    from datetime import datetime, timezone

    # Ensure the input is a list of STIX objects.
    if not isinstance(objects, list):
        raise TypeError("STIX objects must be provided as a list.")

    # Store the extracted indicators.
    indicators = []

    # Track indicators already processed to prevent duplicates.
    seen = set()

    # Get the current UTC time for lifecycle validation.
    now = datetime.now(timezone.utc)

    # Process each object independently.
    for obj in objects:

        # Ignore malformed objects.
        if not isinstance(obj, dict):
            continue

        # Only process STIX Indicator objects.
        if obj.get("type") != "indicator":
            continue

        # Ignore unsupported pattern languages such as YARA.
        if obj.get("pattern_type") != "stix":
            continue

        # Ignore revoked indicators.
        if obj.get("revoked") is True:
            continue

        # Check the indicator's start and expiry dates.
        lifecycle_valid = True

        for date_field, comparison in (
            ("valid_from", "future"),
            ("valid_until", "expired")
        ):

            # Missing valid_until is allowed.
            # Missing valid_from is also allowed.
            date_value = obj.get(date_field)

            if not date_value:
                continue

            try:
                # Convert the STIX timestamp into a datetime.
                indicator_date = datetime.fromisoformat(
                    date_value.replace("Z", "+00:00")
                )

                # Reject timestamps without timezone information.
                if indicator_date.tzinfo is None:
                    lifecycle_valid = False
                    break

                # Reject indicators that have not become valid yet.
                if comparison == "future" and indicator_date > now:
                    lifecycle_valid = False
                    break

                # Reject indicators whose validity has expired.
                if comparison == "expired" and indicator_date <= now:
                    lifecycle_valid = False
                    break

            except (ValueError, TypeError, AttributeError):
                # Reject indicators with malformed lifecycle dates.
                lifecycle_valid = False
                break

        # Do not extract indicators that failed lifecycle validation.
        if not lifecycle_valid:
            continue

        # Read the STIX object identifier and pattern.
        stix_id = obj.get("id")
        pattern = obj.get("pattern")

        # Ignore objects missing their required fields.
        if not isinstance(stix_id, str) or not isinstance(pattern, str):
            continue

        # ---------------------------------------------------------
        # Extract IPv4 indicators.
        # ---------------------------------------------------------

        ipv4_matches = re.findall(
            r"\[\s*ipv4-addr:value\s*=\s*'([^']+)'\s*\]",
            pattern,
            flags=re.IGNORECASE
        )

        for value in ipv4_matches:

            # Validate and normalize the IPv4 address.
            try:
                normalized_ip = str(
                    ipaddress.IPv4Address(value.strip())
                )
            except ValueError:
                continue

            # Prevent duplicate IP indicators.
            key = ("ip", normalized_ip)

            if key in seen:
                continue

            seen.add(key)

            # Add the validated IP to the result.
            indicators.append({
                "indicator_type": "ip",
                "indicator": normalized_ip,
                "domain": None,
                "source": "dPhish TAXII",
                "source_id": "dphish_taxii",
                "feed_type": "stix"
            })

        # ---------------------------------------------------------
        # Extract URL indicators.
        # ---------------------------------------------------------

        url_matches = re.findall(
            r"\[\s*url:value\s*=\s*'([^']+)'\s*\]",
            pattern,
            flags=re.IGNORECASE
        )

        for value in url_matches:

            # Validate and normalize the URL.
            normalized_url = normalize_feed_url(value)

            if normalized_url is None:
                continue

            # Extract the hostname from the normalized URL.
            hostname = urlsplit(normalized_url).hostname

            # Prevent duplicate URL indicators.
            key = ("url", normalized_url)

            if key in seen:
                continue

            seen.add(key)

            # Add the validated URL to the result.
            indicators.append({
                "indicator_type": "url",
                "indicator": normalized_url,
                "domain": hostname,
                "source": "dPhish TAXII",
                "source_id": "dphish_taxii",
                "feed_type": "stix"
            })

        # ---------------------------------------------------------
        # Extract domain indicators.
        # ---------------------------------------------------------

        domain_matches = re.findall(
            r"\[\s*domain-name:value\s*=\s*'([^']+)'\s*\]",
            pattern,
            flags=re.IGNORECASE
        )

        for value in domain_matches:

            # Validate and normalize the domain.
            normalized_domain = normalize_feed_domain(value)

            if normalized_domain is None:
                continue

            # Prevent duplicate domain indicators.
            key = ("domain", normalized_domain)

            if key in seen:
                continue

            seen.add(key)

            # Add the validated domain to the result.
            indicators.append({
                "indicator_type": "domain",
                "indicator": normalized_domain,
                "domain": normalized_domain,
                "source": "dPhish TAXII",
                "source_id": "dphish_taxii",
                "feed_type": "stix"
            })

    # Return all unique, supported, currently valid indicators.
    return indicators
