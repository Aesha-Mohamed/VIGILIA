
"""
Tests for the OpenPhish threat feed parser.
"""

import pytest

from src.threat_feed_parser import (
    normalize_feed_url,
    parse_openphish_feed
)


def test_normalize_feed_url_lowercase():
    """URL scheme and hostname should be lowercase."""

    result = normalize_feed_url(
        "HTTPS://EXAMPLE.COM/Login"
    )

    assert result == "https://example.com/Login"


def test_normalize_feed_url_preserves_path_and_query():
    """The path and query must be preserved."""

    result = normalize_feed_url(
        "https://Example.com/login?user=test&id=123"
    )

    assert result == (
        "https://example.com/login?user=test&id=123"
    )


def test_normalize_feed_url_removes_default_https_port():
    """The default HTTPS port should be removed."""

    result = normalize_feed_url(
        "https://example.com:443/login"
    )

    assert result == "https://example.com/login"


def test_normalize_feed_url_removes_default_http_port():
    """The default HTTP port should be removed."""

    result = normalize_feed_url(
        "http://example.com:80/login"
    )

    assert result == "http://example.com/login"


def test_normalize_feed_url_preserves_non_default_port():
    """Non-default ports should be preserved."""

    result = normalize_feed_url(
        "https://example.com:8443/login"
    )

    assert result == "https://example.com:8443/login"


@pytest.mark.parametrize("value", [
    "",
    "   ",
    "example.com",
    "ftp://example.com",
    "javascript:alert(1)",
    "https:///missing-host",
    "https://",
    "https://user:password@example.com/",
    "https://example.com:99999/",
    "https://bad host.com/"
])
def test_normalize_feed_url_rejects_invalid_urls(value):
    """Invalid or unsupported URLs should be rejected."""

    assert normalize_feed_url(value) is None


def test_normalize_feed_url_handles_ipv4():
    """IPv4 indicators should be accepted."""

    result = normalize_feed_url(
        "https://192.0.2.10/login"
    )

    assert result == "https://192.0.2.10/login"


def test_normalize_feed_url_handles_ipv6():
    """IPv6 indicators should retain valid URL brackets."""

    result = normalize_feed_url(
        "https://[2001:db8::1]/login"
    )

    assert result == "https://[2001:db8::1]/login"


def test_parse_openphish_feed():
    """Valid feed entries should become structured IOC records."""

    content = """
# OpenPhish feed

https://example.com/login
https://another-example.com/
"""

    results = parse_openphish_feed(content)

    assert len(results) == 2

    assert results[0]["indicator_type"] == "url"
    assert results[0]["indicator"] == (
        "https://example.com/login"
    )
    assert results[0]["domain"] == "example.com"
    assert results[0]["source_id"] == "openphish"


def test_parser_removes_duplicate_urls():
    """Duplicate normalized URLs should appear only once."""

    content = """
https://EXAMPLE.com/login
https://example.com/login
https://example.com/other
"""

    results = parse_openphish_feed(content)

    assert len(results) == 2


def test_parser_ignores_invalid_entries():
    """Invalid entries should not enter the IOC collection."""

    content = """
https://example.com/login
not-a-url
ftp://example.com/file
javascript:alert(1)
"""

    results = parse_openphish_feed(content)

    assert len(results) == 1


def test_parser_preserves_query_parameters():
    """Query parameters must remain part of the IOC."""

    content = (
        "https://example.com/login?token=abc123\n"
    )

    results = parse_openphish_feed(content)

    assert results[0]["indicator"] == (
        "https://example.com/login?token=abc123"
    )


def test_parser_preserves_source_attribution():
    """Every indicator should retain its feed source."""

    content = "https://example.com/login"

    results = parse_openphish_feed(content)

    assert results[0]["source"] == "OpenPhish"
    assert results[0]["source_id"] == "openphish"
    assert results[0]["feed_type"] == "community"


def test_parser_rejects_non_string_content():
    """The parser should reject non-string feed content."""

    with pytest.raises(ValueError):
        parse_openphish_feed(None)


def test_parser_records_original_line_number():
    """The original feed line number should be preserved."""

    content = """
# Comment

https://example.com/login
"""

    results = parse_openphish_feed(content)

    assert results[0]["line_number"] == 4
#==============================
def test_parse_phishing_database_domains():
    from src.threat_feed_parser import parse_phishing_database_domains

    content = """
    # Phishing domains
    EXAMPLE.COM
    example.com
    sub.example.org
    invalid_domain
    https://example.net
    """

    result = parse_phishing_database_domains(content)

    assert len(result) == 2
    assert result[0]["indicator"] == "example.com"
    assert result[0]["indicator_type"] == "domain"
    assert result[0]["source_id"] == "phishing_db_domains"
    assert result[1]["indicator"] == "sub.example.org"


def test_parse_phishing_database_ips():
    from src.threat_feed_parser import parse_phishing_database_ips

    content = """
    # Phishing IPs
    192.0.2.10
    192.0.2.10
    2001:db8::1
    invalid-ip
    example.com
    """

    result = parse_phishing_database_ips(content)

    assert len(result) == 2
    assert result[0]["indicator"] == "192.0.2.10"
    assert result[0]["indicator_type"] == "ip"
    assert result[0]["source_id"] == "phishing_db_ips"
    assert result[1]["indicator"] == "2001:db8::1"
#=====================
def test_parse_phishing_database_urls():
    from src.threat_feed_parser import parse_phishing_database_urls

    content = """
    # Active phishing URLs
    HTTP://Example.COM/login
    http://example.com/login
    https://another-example.org/account?id=10
    invalid-url
    ftp://example.com/file
    """

    result = parse_phishing_database_urls(content)

    assert len(result) == 2

    assert result[0]["indicator"] == "http://example.com/login"
    assert result[0]["indicator_type"] == "url"
    assert result[0]["domain"] == "example.com"
    assert result[0]["source"] == "Phishing.Database"
    assert result[0]["source_id"] == "phishing_db_urls"

    assert result[1]["indicator"] == (
        "https://another-example.org/account?id=10"
    )


def test_parse_phishing_database_urls_preserves_line_numbers():
    from src.threat_feed_parser import parse_phishing_database_urls

    content = """
    # Comment
    https://example.com
    invalid-url
    https://another-example.org
    """

    result = parse_phishing_database_urls(content)

    assert result[0]["line_number"] == 3
    assert result[1]["line_number"] == 5


def test_parse_phishing_database_urls_rejects_non_string():
    import pytest
    from src.threat_feed_parser import parse_phishing_database_urls

    with pytest.raises(TypeError):
        parse_phishing_database_urls(None)
        

# ==========================================
# Feodo Tracker parser tests
# ==========================================

def test_parse_feodo_tracker_feed():
    """Valid Feodo Tracker IPs should become structured IOC records."""

    from src.threat_feed_parser import parse_feodo_tracker_feed

    content = """
################################################################
# abuse.ch Feodo Tracker Botnet C2 IP Blocklist
# Last updated: 2026-03-04 14:28:39 UTC
#
# DstIP
################################################################
162.243.103.246
178.62.3.223
27.133.154.218
34.204.119.63
50.16.16.211
# END 5 entries
"""

    result = parse_feodo_tracker_feed(content)

    assert len(result) == 5

    assert result[0]["indicator"] == "162.243.103.246"
    assert result[0]["indicator_type"] == "ip"
    assert result[0]["source"] == "Feodo Tracker"
    assert result[0]["source_id"] == "feodo_tracker"
    assert result[0]["feed_type"] == "community"


def test_parse_feodo_tracker_ignores_comments_and_headers():
    """Comment lines and headers should not become indicators."""

    from src.threat_feed_parser import parse_feodo_tracker_feed

    content = """
# Feodo Tracker
DstIP
# END 1 entries
192.0.2.10
"""

    result = parse_feodo_tracker_feed(content)

    assert len(result) == 1
    assert result[0]["indicator"] == "192.0.2.10"


def test_parse_feodo_tracker_removes_duplicates():
    """Duplicate IP addresses should appear only once."""

    from src.threat_feed_parser import parse_feodo_tracker_feed

    content = """
192.0.2.10
192.0.2.10
2001:db8::1
2001:db8::1
"""

    result = parse_feodo_tracker_feed(content)

    assert len(result) == 2


def test_parse_feodo_tracker_supports_ipv4_and_ipv6():
    """Both IPv4 and IPv6 addresses should be accepted."""

    from src.threat_feed_parser import parse_feodo_tracker_feed

    content = """
192.0.2.10
2001:db8::1
"""

    result = parse_feodo_tracker_feed(content)

    assert result[0]["indicator"] == "192.0.2.10"
    assert result[1]["indicator"] == "2001:db8::1"


def test_parse_feodo_tracker_ignores_invalid_entries():
    """Invalid IP addresses and non-IP entries should be ignored."""

    from src.threat_feed_parser import parse_feodo_tracker_feed

    content = """
192.0.2.10
999.999.999.999
example.com
DstIP
https://example.com
"""

    result = parse_feodo_tracker_feed(content)

    assert len(result) == 1
    assert result[0]["indicator"] == "192.0.2.10"


def test_parse_feodo_tracker_rejects_non_string_content():
    """Non-string feed content should raise TypeError."""

    from src.threat_feed_parser import parse_feodo_tracker_feed

    with pytest.raises(TypeError):
        parse_feodo_tracker_feed(None)


def test_parse_feodo_tracker_preserves_line_numbers():
    """Original feed line numbers should be preserved."""

    from src.threat_feed_parser import parse_feodo_tracker_feed

    content = """
# Feodo Tracker

192.0.2.10
invalid-ip
2001:db8::1
"""

    result = parse_feodo_tracker_feed(content)

    assert result[0]["line_number"] == 4
    assert result[1]["line_number"] == 6
