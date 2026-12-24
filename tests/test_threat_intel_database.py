
import pytest

import src.threat_intel_database as threat_intel_database

from src.threat_intel_database import (
    initialize_database,
    replace_feed_indicators,
    replace_domain_feed_indicators,
    lookup_indicator,
    get_database_stats,
    add_allowlist_entry,
    lookup_allowlist_entry,
    remove_allowlist_entry,
    set_allowlist_entry_enabled
)


@pytest.fixture
def test_db(tmp_path):
    """Create an isolated temporary database for each test."""

    db_path = tmp_path / "test_threat_intel.db"

    initialize_database(db_path)

    return db_path


def create_indicator(
    indicator,
    feed_id="openphish",
    source="OpenPhish",
    line_number=1
):
    """Create a standard test indicator."""

    return {
        "indicator_type": "url",
        "indicator": indicator,
        "domain": "example.com",
        "source": source,
        "source_id": feed_id,
        "feed_type": "community",
        "line_number": line_number
    }


def test_initialize_database_creates_tables(test_db):
    """Database initialization should create all required tables."""

    stats = get_database_stats(test_db)

    assert stats == {
        "indicators": 0,
        "source_associations": 0,
        "feeds_updated": 0
    }


def test_store_indicators(test_db):
    """Valid indicators should be stored successfully."""

    indicators = [
        create_indicator("https://example.com/login"),
        create_indicator(
            "https://example.com/verify",
            line_number=2
        )
    ]

    count = replace_feed_indicators(
        "openphish",
        indicators,
        test_db
    )

    assert count == 2

    stats = get_database_stats(test_db)

    assert stats["indicators"] == 2
    assert stats["source_associations"] == 2
    assert stats["feeds_updated"] == 1


def test_lookup_existing_indicator(test_db):
    """An existing indicator should be retrievable."""

    indicators = [
        create_indicator("https://example.com/login")
    ]

    replace_feed_indicators("openphish", indicators, test_db)

    result = lookup_indicator(
        "https://example.com/login",
        db_path=test_db
    )

    assert result is not None
    assert result["indicator"] == "https://example.com/login"
    assert result["indicator_type"] == "url"
    assert len(result["sources"]) == 1
    assert result["sources"][0]["feed_id"] == "openphish"


def test_lookup_unknown_indicator_returns_none(test_db):
    """Unknown indicators should return None."""

    result = lookup_indicator(
        "https://unknown.example.com",
        db_path=test_db
    )

    assert result is None


def test_same_indicator_can_have_multiple_sources(test_db):
    """One indicator should retain associations with multiple feeds."""

    url = "https://example.com/login"

    replace_feed_indicators(
        "openphish",
        [create_indicator(url)],
        test_db
    )

    replace_feed_indicators(
        "phishing_db_urls",
        [
            create_indicator(
                url,
                feed_id="phishing_db_urls",
                source="Phishing.Database"
            )
        ],
        test_db
    )

    result = lookup_indicator(url, db_path=test_db)

    assert result is not None
    assert len(result["sources"]) == 2

    feed_ids = {
        source["feed_id"]
        for source in result["sources"]
    }

    assert feed_ids == {
        "openphish",
        "phishing_db_urls"
    }

    stats = get_database_stats(test_db)

    assert stats["indicators"] == 1
    assert stats["source_associations"] == 2


def test_replacing_feed_preserves_other_sources(test_db):
    """Updating one feed must not remove another feed's association."""

    url = "https://example.com/login"

    replace_feed_indicators(
        "openphish",
        [create_indicator(url)],
        test_db
    )

    replace_feed_indicators(
        "phishing_db_urls",
        [
            create_indicator(
                url,
                feed_id="phishing_db_urls",
                source="Phishing.Database"
            )
        ],
        test_db
    )

    # Replace OpenPhish with a different indicator.
    replace_feed_indicators(
        "openphish",
        [
            create_indicator("https://different.example.com")
        ],
        test_db
    )

    # The original URL should still exist through the other feed.
    result = lookup_indicator(url, db_path=test_db)

    assert result is not None
    assert len(result["sources"]) == 1
    assert result["sources"][0]["feed_id"] == "phishing_db_urls"


def test_replacing_feed_removes_unreferenced_indicators(test_db):
    """Indicators with no remaining feed associations should be deleted."""

    replace_feed_indicators(
        "openphish",
        [
            create_indicator("https://example.com/login")
        ],
        test_db
    )

    replace_feed_indicators(
        "openphish",
        [
            create_indicator("https://different.example.com")
        ],
        test_db
    )

    result = lookup_indicator(
        "https://example.com/login",
        db_path=test_db
    )

    assert result is None


def test_empty_feed_is_rejected(test_db):
    """An empty update should not erase previously stored indicators."""

    replace_feed_indicators(
        "openphish",
        [
            create_indicator("https://example.com/login")
        ],
        test_db
    )

    with pytest.raises(ValueError):
        replace_feed_indicators(
            "openphish",
            [],
            test_db
        )

    result = lookup_indicator(
        "https://example.com/login",
        db_path=test_db
    )

    assert result is not None


def test_invalid_indicator_list_is_rejected(test_db):
    """Invalid input should be rejected."""

    with pytest.raises(ValueError):
        replace_feed_indicators(
            "openphish",
            "not-a-list",
            test_db
        )


def test_invalid_source_id_is_rejected(test_db):
    """An indicator cannot be stored under a different feed ID."""

    indicator = create_indicator(
        "https://example.com/login",
        feed_id="another-feed"
    )

    with pytest.raises(ValueError):
        replace_feed_indicators(
            "openphish",
            [indicator],
            test_db
        )


def test_duplicate_indicators_are_removed(test_db):
    """Duplicate indicators in the same feed should be stored once."""

    url = "https://example.com/login"

    count = replace_feed_indicators(
        "openphish",
        [
            create_indicator(url, line_number=1),
            create_indicator(url, line_number=2)
        ],
        test_db
    )

    assert count == 1

    stats = get_database_stats(test_db)

    assert stats["indicators"] == 1
    assert stats["source_associations"] == 1


def test_indicator_type_filter(test_db):
    """Lookup should support filtering by indicator type."""

    replace_feed_indicators(
        "openphish",
        [
            create_indicator("https://example.com/login")
        ],
        test_db
    )

    result = lookup_indicator(
        "https://example.com/login",
        indicator_type="domain",
        db_path=test_db
    )

    assert result is None


def test_invalid_indicator_type_is_rejected(test_db):
    """Unsupported indicator types should be rejected."""

    indicator = create_indicator("https://example.com/login")
    indicator["indicator_type"] = "unknown"

    with pytest.raises(ValueError):
        replace_feed_indicators(
            "openphish",
            [indicator],
            test_db
        )


def test_invalid_line_number_is_rejected(test_db):
    """Line numbers must be positive integers or None."""

    indicator = create_indicator("https://example.com/login")
    indicator["line_number"] = 0

    with pytest.raises(ValueError):
        replace_feed_indicators(
            "openphish",
            [indicator],
            test_db
        )


def test_repeated_initialization_is_safe(test_db):
    """Initializing an existing database should not erase its data."""

    replace_feed_indicators(
        "openphish",
        [
            create_indicator("https://example.com/login")
        ],
        test_db
    )

    initialize_database(test_db)

    result = lookup_indicator(
        "https://example.com/login",
        db_path=test_db
    )

    assert result is not None



def create_domain_indicator(
    domain,
    feed_id="ismalicious_domains",
    source="IsMalicious Domains",
    line_number=1
):
    """Create a standard domain indicator for bulk-import tests."""

    return {
        "indicator_type": "domain",
        "indicator": domain,
        "domain": domain,
        "source": source,
        "source_id": feed_id,
        "feed_type": "community",
        "line_number": line_number
    }


def test_bulk_domain_import_accepts_generator(test_db):
    """Bulk import should accept an iterable without requiring a list."""

    indicators = (
        create_domain_indicator(domain, line_number=index)
        for index, domain in enumerate(
            ["malicious-one.example", "malicious-two.example"],
            start=1
        )
    )

    count = replace_domain_feed_indicators(
        "ismalicious_domains",
        indicators,
        test_db
    )

    assert count == 2

    assert lookup_indicator(
        "malicious-one.example",
        indicator_type="domain",
        db_path=test_db
    ) is not None


def test_bulk_domain_import_removes_duplicates(test_db):
    """Duplicate domains should only have one source association."""

    indicators = (
        create_domain_indicator(domain, line_number=index)
        for index, domain in enumerate(
            [
                "duplicate.example",
                "duplicate.example",
                "another.example"
            ],
            start=1
        )
    )

    count = replace_domain_feed_indicators(
        "ismalicious_domains",
        indicators,
        test_db
    )

    assert count == 2
    assert get_database_stats(test_db)["source_associations"] == 2


def test_bulk_domain_import_preserves_other_sources(test_db):
    """Replacing the domain feed must preserve other feed associations."""

    domain = "shared.example"

    # Store the domain under an existing feed first.
    replace_feed_indicators(
        "phishing_db_domains",
        [{
            "indicator_type": "domain",
            "indicator": domain,
            "domain": domain,
            "source": "Phishing.Database",
            "source_id": "phishing_db_domains",
            "feed_type": "community",
            "line_number": 1
        }],
        test_db
    )

    # Import the same domain through the new source.
    indicators = iter([
        create_domain_indicator(domain)
    ])

    replace_domain_feed_indicators(
        "ismalicious_domains",
        indicators,
        test_db
    )

    result = lookup_indicator(
        domain,
        indicator_type="domain",
        db_path=test_db
    )

    feed_ids = {
        source["feed_id"]
        for source in result["sources"]
    }

    assert feed_ids == {
        "phishing_db_domains",
        "ismalicious_domains"
    }


def test_bulk_domain_import_rejects_empty_input(test_db):
    """An empty import must not erase previously stored feed data."""

    replace_domain_feed_indicators(
        "ismalicious_domains",
        iter([create_domain_indicator("existing.example")]),
        test_db
    )

    with pytest.raises(ValueError):
        replace_domain_feed_indicators(
            "ismalicious_domains",
            iter([]),
            test_db
        )

    assert lookup_indicator(
        "existing.example",
        indicator_type="domain",
        db_path=test_db
    ) is not None


def test_bulk_domain_import_rolls_back_invalid_indicator(test_db):
    """An invalid entry must not leave a partially replaced feed."""

    replace_domain_feed_indicators(
        "ismalicious_domains",
        iter([create_domain_indicator("existing.example")]),
        test_db
    )

    invalid_indicators = iter([
        create_domain_indicator("valid.example"),
        {
            **create_domain_indicator("invalid.example"),
            "source_id": "wrong_feed"
        }
    ])

    with pytest.raises(ValueError):
        replace_domain_feed_indicators(
            "ismalicious_domains",
            invalid_indicators,
            test_db
        )

    # The previous feed data must still exist after rollback.
    assert lookup_indicator(
        "existing.example",
        indicator_type="domain",
        db_path=test_db
    ) is not None

    # The partially processed replacement must not be present.
    assert lookup_indicator(
        "valid.example",
        indicator_type="domain",
        db_path=test_db
    ) is None






def test_add_and_lookup_allowlist_entry(test_db):
    """A newly added allowlist entry should be retrievable."""

    result = add_allowlist_entry(
        indicator="trusted.example",
        indicator_type="domain",
        reason="Approved company domain",
        db_path=test_db
    )

    assert result["indicator"] == "trusted.example"
    assert result["indicator_type"] == "domain"
    assert result["reason"] == "Approved company domain"
    assert result["enabled"] is True
    assert result["expires_at"] is None

    # Verify that the entry can be retrieved from the database.
    lookup_result = lookup_allowlist_entry(
        indicator="trusted.example",
        indicator_type="domain",
        db_path=test_db
    )

    assert lookup_result is not None
    assert lookup_result["indicator"] == "trusted.example"
    assert lookup_result["reason"] == "Approved company domain"
    assert lookup_result["enabled"] is True


def test_duplicate_allowlist_entry_is_rejected(test_db):
    """Duplicate entries must not overwrite existing allowlist records."""

    add_allowlist_entry(
        indicator="trusted.example",
        indicator_type="domain",
        reason="Original approval",
        db_path=test_db
    )

    # Attempting to add the same indicator again should fail.
    with pytest.raises(ValueError, match="already exists"):
        add_allowlist_entry(
            indicator="trusted.example",
            indicator_type="domain",
            reason="Different approval",
            db_path=test_db
        )

    # The original reason must remain unchanged.
    result = lookup_allowlist_entry(
        indicator="trusted.example",
        indicator_type="domain",
        db_path=test_db
    )

    assert result["reason"] == "Original approval"


def test_disable_and_enable_allowlist_entry(test_db):
    """Disabled entries should not match, but can be re-enabled."""

    add_allowlist_entry(
        indicator="trusted.example",
        indicator_type="domain",
        reason="Approved company domain",
        db_path=test_db
    )

    # The newly added entry should initially be active.
    assert lookup_allowlist_entry(
        "trusted.example",
        "domain",
        db_path=test_db
    ) is not None

    # Disable the entry without deleting it.
    updated = set_allowlist_entry_enabled(
        "trusted.example",
        "domain",
        False,
        db_path=test_db
    )

    assert updated is True

    # Disabled entries must not be returned as active matches.
    assert lookup_allowlist_entry(
        "trusted.example",
        "domain",
        db_path=test_db
    ) is None

    # Re-enable the existing entry.
    updated = set_allowlist_entry_enabled(
        "trusted.example",
        "domain",
        True,
        db_path=test_db
    )

    assert updated is True

    # The entry should now match again.
    result = lookup_allowlist_entry(
        "trusted.example",
        "domain",
        db_path=test_db
    )

    assert result is not None
    assert result["enabled"] is True


def test_remove_allowlist_entry(test_db):
    """Removing an entry should permanently delete it."""

    add_allowlist_entry(
        indicator="trusted.example",
        indicator_type="domain",
        reason="Approved company domain",
        db_path=test_db
    )

    # Remove the existing entry.
    removed = remove_allowlist_entry(
        "trusted.example",
        "domain",
        db_path=test_db
    )

    assert removed is True

    # The removed entry should no longer be found.
    result = lookup_allowlist_entry(
        "trusted.example",
        "domain",
        db_path=test_db
    )

    assert result is None

    # Removing the same entry again should return False.
    removed_again = remove_allowlist_entry(
        "trusted.example",
        "domain",
        db_path=test_db
    )

    assert removed_again is False


def test_allowlist_entry_with_future_expiration_is_active(test_db):
    """An entry should match while its expiration date is in the future."""

    add_allowlist_entry(
        indicator="temporary.example",
        indicator_type="domain",
        reason="Temporary business exception",
        expires_at="2099-12-31T23:59:59+00:00",
        db_path=test_db
    )

    result = lookup_allowlist_entry(
        "temporary.example",
        "domain",
        db_path=test_db
    )

    assert result is not None
    assert result["expires_at"] == "2099-12-31T23:59:59+00:00"


def test_expired_allowlist_entry_is_not_active(test_db):
    """An expired entry must not be returned as an active match."""

    add_allowlist_entry(
        indicator="expired.example",
        indicator_type="domain",
        reason="Temporary business exception",
        expires_at="2099-12-31T23:59:59+00:00",
        db_path=test_db
    )

    # Simulate expiration by updating the stored date directly.
    # This avoids waiting for a real expiration date.
    with threat_intel_database.database_connection(test_db) as connection:

        connection.execute(
            """
            UPDATE allowlist
            SET expires_at = ?
            WHERE indicator_type = ?
              AND indicator = ?
            """,
            (
                "2000-01-01T00:00:00+00:00",
                "domain",
                "expired.example"
            )
        )

    # The entry still exists in the database, but is no longer active.
    result = lookup_allowlist_entry(
        "expired.example",
        "domain",
        db_path=test_db
    )

    assert result is None


@pytest.mark.parametrize(
    "indicator_type",
    ["unknown", "", None]
)
def test_allowlist_rejects_invalid_indicator_type(
    test_db,
    indicator_type
):
    """Unsupported indicator types must be rejected."""

    with pytest.raises(ValueError):
        add_allowlist_entry(
            indicator="trusted.example",
            indicator_type=indicator_type,
            reason="Approved domain",
            db_path=test_db
        )


@pytest.mark.parametrize(
    "reason",
    ["", "   ", None]
)
def test_allowlist_rejects_invalid_reason(test_db, reason):
    """An allowlist entry must have a meaningful reason."""

    with pytest.raises(ValueError):
        add_allowlist_entry(
            indicator="trusted.example",
            indicator_type="domain",
            reason=reason,
            db_path=test_db
        )


@pytest.mark.parametrize(
    "expires_at",
    [
        "not-a-date",
        "2000-01-01T00:00:00+00:00",
        "2099-12-31T23:59:59",
        12345
    ]
)
def test_allowlist_rejects_invalid_expiration(test_db, expires_at):
    """Invalid, expired, or timezone-naive dates must be rejected."""

    with pytest.raises(ValueError):
        add_allowlist_entry(
            indicator="trusted.example",
            indicator_type="domain",
            reason="Approved domain",
            expires_at=expires_at,
            db_path=test_db
        )


def test_allowlist_rejects_invalid_enabled_value(test_db):
    """The enabled setting must be a boolean."""

    with pytest.raises(ValueError):
        set_allowlist_entry_enabled(
            "trusted.example",
            "domain",
            1,
            db_path=test_db
        )


@pytest.mark.parametrize(
    "indicator, indicator_type",
    [
        # Reject malformed domain names.
        ("not a valid domain", "domain"),

        # Reject IP addresses declared as domains.
        ("192.0.2.10", "domain"),

        # Reject URLs declared as domains.
        ("https://example.com/", "domain"),

        # Reject malformed URLs.
        ("not-a-url", "url"),

        # Reject domains declared as URLs.
        ("example.com", "url"),

        # Reject unsupported URL schemes.
        ("ftp://example.com/", "url"),

        # Reject malformed IP addresses.
        ("999.999.999.999", "ip"),

        # Reject domains declared as IP addresses.
        ("example.com", "ip"),

        # Reject non-normalized domain capitalization.
        ("Example.COM", "domain"),

        # Reject non-normalized IP representations.
        ("2001:0DB8::1", "ip"),
    ]
)
def test_allowlist_rejects_invalid_or_non_normalized_indicators(
    test_db,
    indicator,
    indicator_type
):
    """Invalid or non-normalized indicators must not enter the allowlist."""

    with pytest.raises(ValueError):
        add_allowlist_entry(
            indicator=indicator,
            indicator_type=indicator_type,
            reason="Validation test",
            db_path=test_db
        )


@pytest.mark.parametrize(
    "indicator, indicator_type",
    [
        ("trusted.example", "domain"),
        ("https://trusted.example/", "url"),
        ("192.0.2.10", "ip"),
        ("2001:db8::1", "ip"),
    ]
)
def test_allowlist_accepts_valid_normalized_indicators(
    test_db,
    indicator,
    indicator_type
):
    """Valid, normalized indicators of supported types should be accepted."""

    result = add_allowlist_entry(
        indicator=indicator,
        indicator_type=indicator_type,
        reason="Validation test",
        db_path=test_db
    )

    assert result["indicator"] == indicator
    assert result["indicator_type"] == indicator_type
    
    
