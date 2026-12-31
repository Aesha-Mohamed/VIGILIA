"""Additional hostname features for isolated ML experiments."""

import ipaddress
import math
from collections import Counter
from urllib.parse import urlsplit

import tldextract


HOSTNAME_FEATURE_COLUMNS = [
    "registrable_domain_length",
    "subdomain_count",
    "max_subdomain_length",
    "registrable_domain_digit_ratio",
    "registrable_domain_hyphen_count",
    "hostname_digit_ratio",
    "hostname_entropy",
    "suspicious_keyword_in_hostname",
]

HOSTNAME_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    include_psl_private_domains=True,
)

SUSPICIOUS_KEYWORDS = (
    "login",
    "signin",
    "verify",
    "verification",
    "account",
    "secure",
    "security",
    "update",
    "password",
    "wallet",
    "banking",
    "confirm",
    "support",
    "authentication",
)


def calculate_entropy(value: str) -> float:
    """Calculate Shannon character entropy."""

    if not value:
        return 0.0

    counts = Counter(value)
    length = len(value)

    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def extract_hostname_features(url: str) -> dict:
    """Extract hostname-only features without network requests."""

    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string.")

    hostname = urlsplit(url).hostname

    if not hostname:
        raise ValueError(f"Could not extract hostname from URL: {url}")

    hostname = hostname.lower().rstrip(".")

    try:
        ipaddress.ip_address(hostname)
        is_ip = True
    except ValueError:
        is_ip = False

    if is_ip:
        domain_label = hostname
        subdomain_labels = []
    else:
        extracted = HOSTNAME_EXTRACTOR(hostname)

        domain_label = extracted.domain or hostname

        subdomain_labels = (
            extracted.subdomain.split(".")
            if extracted.subdomain
            else []
        )

    domain_length = len(domain_label)
    hostname_length = len(hostname)

    digit_count = sum(char.isdigit() for char in domain_label)
    hostname_digit_count = sum(char.isdigit() for char in hostname)

    suspicious = any(
        keyword in hostname
        for keyword in SUSPICIOUS_KEYWORDS
    )

    return {
        "registrable_domain_length": domain_length,
        "subdomain_count": len(subdomain_labels),
        "max_subdomain_length": max(
            (len(label) for label in subdomain_labels),
            default=0,
        ),
        "registrable_domain_digit_ratio": (
            digit_count / domain_length if domain_length else 0.0
        ),
        "registrable_domain_hyphen_count": domain_label.count("-"),
        "hostname_digit_ratio": (
            hostname_digit_count / hostname_length
            if hostname_length else 0.0
        ),
        "hostname_entropy": calculate_entropy(hostname),
        "suspicious_keyword_in_hostname": int(suspicious),
    }