
"""
Tests for the local threat intelligence enrichment module.

All tests use isolated temporary SQLite databases.
No production threat intelligence data is modified.
"""

import pytest

from src.threat_intel import enrich_indicator
from src.threat_intel_database import (
    initialize_database,
    replace_feed_indicators,
    add_allowlist_entry,
)


@pytest.fixture
def test_db(tmp_path):
    """Create an isolated SQLite database for each test."""

    db_path = tmp_path / "test_threat_intel.db"
    initialize_database(db_path)

    return db_path


def create_indicator(
    indicator,
    indicator_type,
    feed_id="openphish",
    source="OpenPhish",
    domain=None,
):
    """Create a valid indicator record for database storage."""

    return {
        "indicator_type": indicator_type,
        "indicator": indicator,
        "domain": domain,
        "source": source,
        "source_id": feed_id,
        "feed_type": "community",
        "line_number": 1,
    }


def test_exact_url_match(test_db):
    """A URL stored in the database should be detected."""

    url = "https://example.com/login"

    replace_feed_indicators(
        "openphish",
        [create_indicator(url, "url", domain="example.com")],
        test_db,
    )

    result = enrich_indicator(url, test_db)

    assert result["status"] == "matched"
    assert any(
        match["indicator_type"] == "url"
        and match["indicator"] == url
        for match in result["matches"]
    )


def test_full_hostname_match(test_db):
    """A URL should match a stored full-hostname domain indicator."""

    domain = "login.example.com"

    replace_feed_indicators(
        "openphish",
        [create_indicator(domain, "domain")],
        test_db,
    )

    result = enrich_indicator(
        "https://login.example.com/account",
        test_db,
    )

    assert result["status"] == "matched"
    assert any(
        match["indicator_type"] == "domain"
        and match["indicator"] == domain
        for match in result["matches"]
    )


def test_registered_domain_match(test_db):
    """A subdomain should also be checked against its registered domain."""

    domain = "example.com"

    replace_feed_indicators(
        "openphish",
        [create_indicator(domain, "domain")],
        test_db,
    )

    result = enrich_indicator(
        "https://login.example.com/account",
        test_db,
    )

    assert result["status"] == "matched"
    assert any(
        match["indicator_type"] == "domain"
        and match["indicator"] == domain
        for match in result["matches"]
    )


def test_bare_ip_match(test_db):
    """A bare IP address should be checked against the database."""

    ip = "192.0.2.10"

    replace_feed_indicators(
        "openphish",
        [create_indicator(ip, "ip")],
        test_db,
    )

    result = enrich_indicator(ip, test_db)

    assert result["status"] == "matched"
    assert result["matches"][0]["indicator_type"] == "ip"


def test_url_with_ip_hostname_match(test_db):
    """A URL containing an IP address should check both URL and IP."""

    ip = "192.0.2.10"

    replace_feed_indicators(
        "openphish",
        [create_indicator(ip, "ip")],
        test_db,
    )

    result = enrich_indicator(
        f"http://{ip}/login",
        test_db,
    )

    assert result["status"] == "matched"
    assert any(
        match["indicator_type"] == "ip"
        and match["indicator"] == ip
        for match in result["matches"]
    )


def test_no_match_is_not_reported_as_benign(test_db):
    """An unknown indicator should return no_match, not a benign verdict."""

    result = enrich_indicator(
        "https://unknown-example.com/login",
        test_db,
    )

    assert result["status"] == "no_match"
    assert result["matches"] == []
    assert result["error"] is None


def test_multiple_sources_are_preserved(test_db):
    """Enrichment should preserve all source attributions."""

    url = "https://example.com/login"

    replace_feed_indicators(
        "openphish",
        [create_indicator(url, "url", domain="example.com")],
        test_db,
    )

    replace_feed_indicators(
        "phishing_db_urls",
        [
            create_indicator(
                url,
                "url",
                feed_id="phishing_db_urls",
                source="Phishing.Database",
                domain="example.com",
            )
        ],
        test_db,
    )

    result = enrich_indicator(url, test_db)

    assert result["status"] == "matched"
    assert len(result["matches"]) == 1
    assert len(result["matches"][0]["sources"]) == 2

    source_ids = {
        source["feed_id"]
        for source in result["matches"][0]["sources"]
    }

    assert source_ids == {"openphish", "phishing_db_urls"}


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "   ",
        123,
    ],
)
def test_invalid_input(value, test_db):
    """Empty and unsupported input types should be rejected."""

    result = enrich_indicator(value, test_db)

    assert result["status"] == "invalid_input"
    assert result["matches"] == []
    assert result["error"] is not None


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com/file",
        "https://",
        "https://user:password@example.com/login",
    ],
)
def test_invalid_or_unsupported_url(url, test_db):
    """Unsupported and invalid URLs should not be looked up."""

    result = enrich_indicator(url, test_db)

    assert result["status"] == "invalid_input"
    assert result["matches"] == []


def test_database_error_returns_error_status(tmp_path):
    """A database failure should be distinguished from no_match."""

    invalid_db = tmp_path / "missing_directory" / "database.db"

    result = enrich_indicator(
        "https://example.com/login",
        invalid_db,
    )

    assert result["status"] == "error"
    assert result["error"] is not None



def test_bare_ipv6_match(test_db):
    """A bare IPv6 address should be detected."""

    ip = "2001:db8::1"

    replace_feed_indicators(
        "openphish",
        [create_indicator(ip, "ip")],
        test_db,
    )

    result = enrich_indicator(ip, test_db)

    assert result["status"] == "matched"
    assert any(
        match["indicator_type"] == "ip"
        and match["indicator"] == ip
        for match in result["matches"]
    )


def test_url_with_ipv6_hostname_match(test_db):
    """A URL containing an IPv6 address should check its IP indicator."""

    ip = "2001:db8::1"

    replace_feed_indicators(
        "openphish",
        [create_indicator(ip, "ip")],
        test_db,
    )

    result = enrich_indicator(
        f"http://[{ip}]/login",
        test_db,
    )

    assert result["status"] == "matched"
    assert any(
        match["indicator_type"] == "ip"
        and match["indicator"] == ip
        for match in result["matches"]
    )



def test_url_normalization_before_lookup(test_db):
    """URL normalization should allow matching differently formatted URLs."""

    normalized_url = "https://example.com/login"

    replace_feed_indicators(
        "openphish",
        [
            create_indicator(
                normalized_url,
                "url",
                domain="example.com",
            )
        ],
        test_db,
    )

    result = enrich_indicator(
        "HTTPS://EXAMPLE.COM:443/login",
        test_db,
    )

    assert result["status"] == "matched"
    assert any(
        match["indicator"] == normalized_url
        for match in result["matches"]
    )


def test_url_returns_all_matching_indicators(test_db):
    """A URL should return exact URL, hostname, and registered-domain matches."""

    url = "https://login.example.com/account"

    indicators = [
        create_indicator(
            url,
            "url",
            domain="login.example.com",
        ),
        create_indicator(
            "login.example.com",
            "domain",
        ),
        create_indicator(
            "example.com",
            "domain",
        ),
    ]

    replace_feed_indicators(
        "openphish",
        indicators,
        test_db,
    )

    result = enrich_indicator(url, test_db)

    assert result["status"] == "matched"
    assert len(result["matches"]) == 3

    matched_indicators = {
        match["indicator"]
        for match in result["matches"]
    }

    assert matched_indicators == {
        url,
        "login.example.com",
        "example.com",
    }

    assert len(result["checked_indicators"]) == 3



def test_root_domain_is_checked_only_once(test_db):
    """A root domain should not create duplicate database lookups."""

    domain = "example.com"

    replace_feed_indicators(
        "openphish",
        [create_indicator(domain, "domain")],
        test_db,
    )

    result = enrich_indicator(domain, test_db)

    assert result["status"] == "matched"
    assert len(result["checked_indicators"]) == 1
    assert len(result["matches"]) == 1

    assert result["checked_indicators"][0] == {
        "indicator_type": "domain",
        "indicator": domain,
    }




def test_ismalicious_domain_match(test_db):
    """
    A domain imported from IsMalicious should be detected
    with its original feed attribution.
    """

    domain = "6268aa.com"

    replace_feed_indicators(
        "ismalicious_domains",
        [
            create_indicator(
                domain,
                "domain",
                feed_id="ismalicious_domains",
                source="IsMalicious",
            )
        ],
        test_db,
    )

    result = enrich_indicator(domain, test_db)

    assert result["status"] == "matched"
    assert len(result["matches"]) == 1

    match = result["matches"][0]

    assert match["indicator_type"] == "domain"
    assert match["indicator"] == domain

    assert len(match["sources"]) == 1
    assert match["sources"][0]["feed_id"] == "ismalicious_domains"
    assert match["sources"][0]["source_name"] == "IsMalicious"
    assert match["sources"][0]["feed_type"] == "community"


def test_ismalicious_unknown_domain_returns_no_match(test_db):
    """A domain absent from the IsMalicious feed should return no_match."""

    result = enrich_indicator("example.org", test_db)

    assert result["status"] == "no_match"
    assert result["matches"] == []
    assert result["error"] is None


def test_ismalicious_invalid_domain_returns_invalid_input(test_db):
    """Invalid domain input should be rejected before database lookup."""

    result = enrich_indicator("not a valid domain", test_db)

    assert result["status"] == "invalid_input"
    assert result["checked_indicators"] == []
    assert result["matches"] == []
    assert result["error"] == (
        "Input is not a valid URL, domain, or IP address."
    )



def test_malicious_indicator_not_allowlisted(test_db):
    """A malicious indicator should match threat intelligence only."""

    domain = "malicious-example.com"

    replace_feed_indicators(
        "openphish",
        [create_indicator(domain, "domain")],
        test_db,
    )

    result = enrich_indicator(domain, test_db)

    assert result["status"] == "matched"
    assert len(result["matches"]) == 1
    assert result["matches"][0]["indicator"] == domain
    assert result["allowlist_matches"] == []
    
def test_allowlisted_indicator_not_malicious(test_db):
    """An allowlisted indicator should match the allowlist only."""

    domain = "trusted-example.com"

    add_allowlist_entry(
        indicator=domain,
        indicator_type="domain",
        reason="Approved trusted domain",
        db_path=test_db,
    )

    result = enrich_indicator(domain, test_db)

    assert result["status"] == "no_match"
    assert result["matches"] == []
    assert len(result["allowlist_matches"]) == 1
    assert result["allowlist_matches"][0]["indicator"] == domain
    assert result["allowlist_matches"][0]["reason"] == (
        "Approved trusted domain"
    )
    
def test_indicator_found_in_both_sources(test_db):
    """
    An indicator present in threat intelligence and the allowlist
    must be reported in both results without overriding either.
    """

    domain = "shared-example.com"

    replace_feed_indicators(
        "openphish",
        [create_indicator(domain, "domain")],
        test_db,
    )

    add_allowlist_entry(
        indicator=domain,
        indicator_type="domain",
        reason="Explicitly approved for testing",
        db_path=test_db,
    )

    result = enrich_indicator(domain, test_db)

    assert result["status"] == "matched"

    # The malicious intelligence match must remain.
    assert len(result["matches"]) == 1
    assert result["matches"][0]["indicator"] == domain

    # The allowlist match must also remain.
    assert len(result["allowlist_matches"]) == 1
    assert result["allowlist_matches"][0]["indicator"] == domain
    
def test_indicator_not_found_in_either_source(test_db):
    """An unknown indicator should match neither source."""

    domain = "unknown-example.com"

    result = enrich_indicator(domain, test_db)

    assert result["status"] == "no_match"
    assert result["matches"] == []
    assert result["allowlist_matches"] == []