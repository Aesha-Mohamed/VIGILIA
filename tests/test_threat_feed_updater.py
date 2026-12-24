from pathlib import Path

import pytest

from src.threat_feed_updater import (
    update_feed,
    import_local_domain_blocklist,
    import_allowlist_csv
)

from src.threat_feed_parser import normalize_feed_domain

from src.threat_intel_database import (
    lookup_indicator,
    lookup_allowlist_entry,
    get_database_stats,
    replace_feed_indicators
)

@pytest.fixture
def test_config():
    """Provide a minimal OpenPhish configuration."""

    return {
        "schema_version": 1,
        "feeds": [
            {
                "id": "openphish",
                "name": "OpenPhish Community Feed",
                "enabled": True,
                "type": "url",
                "format": "text",
                "url": "https://example.com/feed.txt",
                "update_interval_minutes": 720
            }
        ]
    }


@pytest.fixture
def domains_test_config():
    """Provide a Phishing.Database domains feed with two source files."""

    return {
        "schema_version": 1,
        "feeds": [
            {
                "id": "phishing_db_domains",
                "name": "Phishing.Database Active Domains",
                "enabled": True,
                "type": "domain",
                "format": "text",
                "url": (
                    "https://example.com/"
                    "phishing-domains-ACTIVE1.txt"
                ),
                "additional_urls": [
                    "https://example.com/"
                    "phishing-domains-ACTIVE2.txt"
                ],
                "update_interval_minutes": 360
            }
        ]
    }


@pytest.fixture
def fake_download_result():
    """Provide sample feed content without network access."""

    return {
        "feed_id": "openphish",
        "content": (
            "https://malicious-example.com/login\n"
            "https://fake-bank-example.com/verify\n"
            "https://malicious-example.com/login\n"
        ),
        "bytes_downloaded": 120,
        "content_type": "text/plain",
        "final_url": "https://example.com/feed.txt"
    }


def test_update_feed_success(
    tmp_path,
    test_config,
    fake_download_result,
    monkeypatch
):
    """A successful update should store parsed indicators."""

    from src import threat_feed_updater

    def mock_download(feed):
        return fake_download_result

    monkeypatch.setattr(
        threat_feed_updater,
        "download_text_feed",
        mock_download
    )

    db_path = tmp_path / "test.db"

    result = update_feed(
        "openphish",
        config=test_config,
        db_path=db_path
    )

    assert result["status"] == "success"
    assert result["parsed_indicators"] == 2
    assert result["stored_indicators"] == 2

    stored = lookup_indicator(
        "https://malicious-example.com/login",
        db_path=db_path
    )

    assert stored is not None
    assert stored["sources"][0]["feed_id"] == "openphish"


def test_update_feed_removes_old_indicators(
    tmp_path,
    test_config,
    fake_download_result,
    monkeypatch
):
    """A successful replacement should remove old feed-only entries."""

    from src import threat_feed_updater
    from src.threat_intel_database import replace_feed_indicators

    db_path = tmp_path / "test.db"

    # Insert an indicator from an earlier feed snapshot.
    old_indicator = {
        "indicator_type": "url",
        "indicator": "https://old-example.com/login",
        "domain": "old-example.com",
        "source": "OpenPhish",
        "source_id": "openphish",
        "feed_type": "community",
        "line_number": 1
    }

    replace_feed_indicators(
        "openphish",
        [old_indicator],
        db_path
    )

    monkeypatch.setattr(
        threat_feed_updater,
        "download_text_feed",
        lambda feed: fake_download_result
    )

    update_feed(
        "openphish",
        config=test_config,
        db_path=db_path
    )

    assert lookup_indicator(
        "https://old-example.com/login",
        db_path=db_path
    ) is None


def test_update_feed_preserves_other_feed_sources(
    tmp_path,
    test_config,
    fake_download_result,
    monkeypatch
):
    """Updating OpenPhish must preserve another feed's association."""

    from src import threat_feed_updater
    from src.threat_intel_database import replace_feed_indicators

    db_path = tmp_path / "test.db"

    shared_url = "https://shared-example.com/login"

    other_feed_indicator = {
        "indicator_type": "url",
        "indicator": shared_url,
        "domain": "shared-example.com",
        "source": "Another Feed",
        "source_id": "another_feed",
        "feed_type": "community",
        "line_number": 1
    }

    replace_feed_indicators(
        "another_feed",
        [other_feed_indicator],
        db_path
    )

    # Include the same URL in the new OpenPhish snapshot.
    download_result = {
        **fake_download_result,
        "content": shared_url
    }

    monkeypatch.setattr(
        threat_feed_updater,
        "download_text_feed",
        lambda feed: download_result
    )

    update_feed(
        "openphish",
        config=test_config,
        db_path=db_path
    )

    result = lookup_indicator(
        shared_url,
        db_path=db_path
    )

    assert result is not None

    feed_ids = {
        source["feed_id"]
        for source in result["sources"]
    }

    assert feed_ids == {"another_feed", "openphish"}


def test_update_feed_rejects_unknown_feed(
    tmp_path,
    test_config
):
    """Unknown feeds should be rejected."""

    with pytest.raises(ValueError, match="Unknown threat feed"):
        update_feed(
            "unknown_feed",
            config=test_config,
            db_path=tmp_path / "test.db"
        )


def test_update_feed_rejects_disabled_feed(
    tmp_path,
    test_config
):
    """Disabled feeds should not be downloaded."""

    test_config["feeds"][0]["enabled"] = False

    with pytest.raises(ValueError, match="disabled"):
        update_feed(
            "openphish",
            config=test_config,
            db_path=tmp_path / "test.db"
        )



def test_update_dphish_taxii_success(tmp_path, monkeypatch):
    """A successful dPhish TAXII update should store STIX indicators."""

    from src import threat_feed_updater

    # Provide a minimal dPhish TAXII feed configuration.
    config = {
        "schema_version": 1,
        "feeds": [
            {
                "id": "dphish_taxii",
                "name": "dPhish TAXII Feed",
                "enabled": True,
                "type": "stix",
                "format": "taxii_21",
                "url": "https://example.com/taxii/objects/",
                "update_interval_minutes": 60
            }
        ]
    }

    # Simulate a TAXII response containing two STIX indicators.
    fake_taxii_result = {
        "feed_id": "dphish_taxii",
        "objects": [
            {
                "type": "indicator",
                "id": "indicator--test-ip",
                "pattern": "[ipv4-addr:value = '185.225.19.240']",
                "pattern_type": "stix",
                "valid_from": "2025-01-01T00:00:00Z",
                "valid_until": "2027-12-31T23:59:59Z",
                "revoked": False,
            },
            {
                "type": "indicator",
                "id": "indicator--test-url",
                "pattern": "[url:value = 'https://example.com/login']",
                "pattern_type": "stix",
                "valid_from": "2025-01-01T00:00:00Z",
                "valid_until": "2027-12-31T23:59:59Z",
                "revoked": False,
            }
        ],
        "objects_downloaded": 2,
        "pages_downloaded": 1,
        "bytes_downloaded": 1500,
    }

    # Mock the TAXII downloader to avoid a real network request.
    monkeypatch.setattr(
        threat_feed_updater,
        "download_taxii21_objects",
        lambda feed: fake_taxii_result
    )

    # Use a temporary database to keep the test isolated.
    db_path = tmp_path / "dphish_test.db"

    # Run the dPhish updater.
    result = update_feed(
        "dphish_taxii",
        config=config,
        db_path=db_path
    )

    # Verify that the update completed successfully.
    assert result["status"] == "success"
    assert result["feed_id"] == "dphish_taxii"
    assert result["pages_downloaded"] == 1
    assert result["stix_objects"] == 2
    assert result["parsed_indicators"] == 2
    assert result["stored_indicators"] == 2

    # Verify that the IP indicator was stored.
    stored_ip = lookup_indicator(
        "185.225.19.240",
        db_path=db_path
    )

    assert stored_ip is not None
    assert stored_ip["sources"][0]["feed_id"] == "dphish_taxii"

    # Verify that the URL indicator was stored.
    stored_url = lookup_indicator(
        "https://example.com/login",
        db_path=db_path
    )

    assert stored_url is not None
    assert stored_url["sources"][0]["feed_id"] == "dphish_taxii"



def test_failed_download_does_not_replace_existing_data(
    tmp_path,
    test_config,
    monkeypatch
):
    """A failed download must leave the previous feed data intact."""

    from src import threat_feed_updater
    from src.threat_intel_database import replace_feed_indicators

    db_path = tmp_path / "test.db"

    old_indicator = {
        "indicator_type": "url",
        "indicator": "https://old-example.com/login",
        "domain": "old-example.com",
        "source": "OpenPhish",
        "source_id": "openphish",
        "feed_type": "community",
        "line_number": 1
    }

    replace_feed_indicators(
        "openphish",
        [old_indicator],
        db_path
    )

    def failed_download(feed):
        raise RuntimeError("Simulated download failure")

    monkeypatch.setattr(
        threat_feed_updater,
        "download_text_feed",
        failed_download
    )

    with pytest.raises(RuntimeError, match="Simulated download failure"):
        update_feed(
            "openphish",
            config=test_config,
            db_path=db_path
        )

    result = lookup_indicator(
        "https://old-example.com/login",
        db_path=db_path
    )

    assert result is not None

    stats = get_database_stats(db_path)

    assert stats["indicators"] == 1
###

def test_domains_feed_downloads_and_combines_both_files(
    tmp_path,
    domains_test_config,
    monkeypatch
):
    """Both domain files should be downloaded and stored together."""

    from src import threat_feed_updater

    # Track which URLs are passed to the download function.
    downloaded_urls = []

    # Return different domain samples for each source file.
    def mock_download(feed):
        url = feed["url"]
        downloaded_urls.append(url)

        if url.endswith("ACTIVE1.txt"):
            content = "malicious-one.example\nmalicious-two.example\n"
        else:
            content = "malicious-three.example\n"

        return {
            "content": content,
            "bytes_downloaded": len(content.encode("utf-8")),
            "content_type": "text/plain",
            "final_url": url
        }

    # Replace real network downloads with the mock function.
    monkeypatch.setattr(
        threat_feed_updater,
        "download_text_feed",
        mock_download
    )

    # Use an isolated temporary database.
    db_path = tmp_path / "domains_test.db"

    # Run the domains feed update.
    result = update_feed(
        "phishing_db_domains",
        config=domains_test_config,
        db_path=db_path
    )

    # Confirm that both source files were downloaded.
    assert len(downloaded_urls) == 2

    assert downloaded_urls[0].endswith("ACTIVE1.txt")
    assert downloaded_urls[1].endswith("ACTIVE2.txt")

    # Confirm that the update completed successfully.
    assert result["status"] == "success"
    assert result["source_files_downloaded"] == 2
    assert result["parsed_indicators"] == 3
    assert result["stored_indicators"] == 3

    # Confirm that indicators from both files exist in the database.
    assert lookup_indicator(
        "malicious-one.example",
        db_path=db_path
    ) is not None

    assert lookup_indicator(
        "malicious-three.example",
        db_path=db_path
    ) is not None


def test_domains_feed_second_download_failure_preserves_existing_data(
    tmp_path,
    domains_test_config,
    monkeypatch
):
    """Failure of the second file must not replace existing feed data."""

    from src import threat_feed_updater
    from src.threat_intel_database import replace_feed_indicators

    # Create an isolated database.
    db_path = tmp_path / "domains_test.db"

    # Insert an indicator from an earlier successful update.
    old_indicator = {
        "indicator_type": "domain",
        "indicator": "old-malicious.example",
        "domain": "old-malicious.example",
        "source": "Phishing.Database",
        "source_id": "phishing_db_domains",
        "feed_type": "community",
        "line_number": 1
    }

    replace_feed_indicators(
        "phishing_db_domains",
        [old_indicator],
        db_path
    )

    # Count download attempts to simulate failure on the second file.
    download_attempts = []

    def mock_download(feed):
        download_attempts.append(feed["url"])

        # The first source file downloads successfully.
        if len(download_attempts) == 1:
            content = "new-malicious.example\n"

            return {
                "content": content,
                "bytes_downloaded": len(content),
                "content_type": "text/plain",
                "final_url": feed["url"]
            }

        # The second source file fails.
        raise RuntimeError("Second source download failed")

    # Replace the real downloader with the controlled mock.
    monkeypatch.setattr(
        threat_feed_updater,
        "download_text_feed",
        mock_download
    )

    # The update should fail before replacing the existing records.
    with pytest.raises(
        RuntimeError,
        match="Second source download failed"
    ):
        update_feed(
            "phishing_db_domains",
            config=domains_test_config,
            db_path=db_path
        )

    # Confirm that both download attempts happened.
    assert len(download_attempts) == 2

    # The previous indicator must still exist.
    assert lookup_indicator(
        "old-malicious.example",
        db_path=db_path
    ) is not None

    # The first file's new indicator must not have been stored.
    assert lookup_indicator(
        "new-malicious.example",
        db_path=db_path
    ) is None

    # Confirm that the original database still contains one indicator.
    stats = get_database_stats(db_path)
    assert stats["indicators"] == 1


def test_domains_feed_removes_duplicates_across_files(
    tmp_path,
    domains_test_config,
    monkeypatch
):
    """A domain appearing in both files should only be stored once."""

    from src import threat_feed_updater

    # Return overlapping domains from the two source files.
    def mock_download(feed):
        if feed["url"].endswith("ACTIVE1.txt"):
            content = (
                "shared-malicious.example\n"
                "first-only.example\n"
            )
        else:
            content = (
                "shared-malicious.example\n"
                "second-only.example\n"
            )

        return {
            "content": content,
            "bytes_downloaded": len(content),
            "content_type": "text/plain",
            "final_url": feed["url"]
        }

    # Mock downloads so the test does not access the internet.
    monkeypatch.setattr(
        threat_feed_updater,
        "download_text_feed",
        mock_download
    )

    # Use a temporary database.
    db_path = tmp_path / "domains_test.db"

    # Run the update.
    result = update_feed(
        "phishing_db_domains",
        config=domains_test_config,
        db_path=db_path
    )

    # Four input lines contain only three unique domains.
    assert result["parsed_indicators"] == 3
    assert result["stored_indicators"] == 3

    # Confirm that the shared domain exists only once.
    shared = lookup_indicator(
        "shared-malicious.example",
        db_path=db_path
    )

    assert shared is not None

    # Confirm the database contains exactly three indicators.
    stats = get_database_stats(db_path)
    assert stats["indicators"] == 3


def test_update_feodo_tracker_success(tmp_path, monkeypatch):
    """Download, parse, and store Feodo Tracker IP indicators."""

    config = {
        "schema_version": 1,
        "feeds": [
            {
                "id": "feodo_tracker",
                "name": "Feodo Tracker",
                "enabled": True,
                "type": "ip",
                "format": "text",
                "url": "https://example.com/feodo.txt",
                "update_interval_minutes": 15,
            }
        ],
    }

    # Simulate the content downloaded from Feodo Tracker.
    fake_content = (
        "# Feodo Tracker IP Blocklist\n"
        "1.2.3.4\n"
        "8.8.8.8\n"
        "1.2.3.4\n"
        "invalid-ip\n"
        "2001:db8::1\n"
    )

    # Mock the downloader to avoid making a real network request.
    def mock_download_text_feed(feed):
        assert feed["url"] == "https://example.com/feodo.txt"

        return {
            "content": fake_content,
            "bytes_downloaded": len(fake_content.encode("utf-8")),
        }

    monkeypatch.setattr(
        "src.threat_feed_updater.download_text_feed",
        mock_download_text_feed,
    )

    # Run the updater using a temporary database.
    result = update_feed(
        "feodo_tracker",
        config=config,
        db_path=tmp_path / "threat_intel.db",
    )

    # Three unique valid IP addresses should be stored.
    assert result["feed_id"] == "feodo_tracker"
    assert result["status"] == "success"
    assert result["parsed_indicators"] == 3
    assert result["stored_indicators"] == 3
    assert result["source_files_downloaded"] == 1
    
    
    

def test_import_local_domain_blocklist_success(tmp_path):
    """Import valid domains from a local text file."""

    # Create a temporary blocklist containing comments,
    # blank lines, valid domains, and one invalid entry.
    blocklist = tmp_path / "blocklist.txt"

    blocklist.write_text(
        "# IsMalicious test blocklist\n"
        "malicious-one.example\n"
        "\n"
        "malicious-two.example\n"
        "invalid domain\n",
        encoding="utf-8"
    )

    # Use an isolated database for this test.
    db_path = tmp_path / "threat_intel.db"

    # Import the local blocklist.
    result = import_local_domain_blocklist(
        blocklist,
        db_path=db_path
    )

    # Confirm the import succeeded.
    assert result["status"] == "success"
    assert result["feed_id"] == "ismalicious_domains"
    assert result["stored_indicators"] == 2
    assert result["invalid_entries"] == 1

    # Confirm both valid domains were stored.
    assert lookup_indicator(
        "malicious-one.example",
        indicator_type="domain",
        db_path=db_path
    ) is not None

    assert lookup_indicator(
        "malicious-two.example",
        indicator_type="domain",
        db_path=db_path
    ) is not None


def test_import_local_domain_blocklist_removes_duplicates(tmp_path):
    """Duplicate domains should only be imported once."""

    blocklist = tmp_path / "blocklist.txt"

    blocklist.write_text(
        "duplicate.example\n"
        "another.example\n"
        "duplicate.example\n",
        encoding="utf-8"
    )

    result = import_local_domain_blocklist(
        blocklist,
        db_path=tmp_path / "threat_intel.db"
    )

    assert result["status"] == "success"
    assert result["stored_indicators"] == 2
    assert result["duplicate_entries"] == 1


def test_import_local_domain_blocklist_rejects_empty_file(tmp_path):
    """An empty blocklist must not replace existing database data."""

    blocklist = tmp_path / "blocklist.txt"
    blocklist.write_text(
        "existing.example\n",
        encoding="utf-8"
    )

    db_path = tmp_path / "threat_intel.db"

    import_local_domain_blocklist(
        blocklist,
        db_path=db_path
    )

    # Replace the file content with comments only.
    blocklist.write_text(
        "# Empty blocklist\n\n",
        encoding="utf-8"
    )

    with pytest.raises(ValueError):
        import_local_domain_blocklist(
            blocklist,
            db_path=db_path
        )

    # The previously imported domain must remain.
    assert lookup_indicator(
        "existing.example",
        indicator_type="domain",
        db_path=db_path
    ) is not None


def test_import_local_domain_blocklist_rejects_missing_file(tmp_path):
    """A missing local file must be rejected."""

    with pytest.raises(FileNotFoundError):
        import_local_domain_blocklist(
            tmp_path / "missing.txt",
            db_path=tmp_path / "threat_intel.db"
        )




def test_import_local_domain_blocklist_handles_large_file(tmp_path):
    """Import a large blocklist without loading it all into memory."""

    blocklist = tmp_path / "large_blocklist.txt"

    # Generate 10,000 unique domain entries.
    with blocklist.open("w", encoding="utf-8") as file:
        for number in range(10_000):
            file.write(f"malicious-{number}.example\n")

    db_path = tmp_path / "threat_intel.db"

    result = import_local_domain_blocklist(
        blocklist,
        db_path=db_path
    )

    assert result["status"] == "success"
    assert result["stored_indicators"] == 10_000
    assert result["invalid_entries"] == 0
    assert result["duplicate_entries"] == 0
    assert result["valid_entries"] == 10_000

    # Verify that the imported records are searchable.
    assert lookup_indicator(
        "malicious-9999.example",
        indicator_type="domain",
        db_path=db_path
    ) is not None
#==========================
def test_import_allowlist_csv_success(tmp_path):
    """Import valid approved indicators from a CSV file."""

    # Create a CSV file containing approved indicators.
    allowlist = tmp_path / "allowlist.csv"

    allowlist.write_text(
        "indicator_type,indicator,reason,expires_at\n"
        "domain,company.example,Trusted company domain,\n"
        "domain,vendor.example,Approved business vendor,\n",
        encoding="utf-8"
    )

    # Use an isolated database for this test.
    db_path = tmp_path / "threat_intel.db"

    # Import the CSV entries.
    result = import_allowlist_csv(
        allowlist,
        db_path=db_path
    )

    # Confirm both entries were imported successfully.
    assert result["status"] == "success"
    assert result["imported_entries"] == 2
    assert result["invalid_entries"] == 0
    assert result["duplicate_entries"] == 0

    # Confirm the first domain exists in the allowlist.
    first_entry = lookup_allowlist_entry(
        "company.example",
        indicator_type="domain",
        db_path=db_path
    )

    assert first_entry is not None
    assert first_entry["reason"] == "Trusted company domain"

    # Confirm the second domain also exists.
    second_entry = lookup_allowlist_entry(
        "vendor.example",
        indicator_type="domain",
        db_path=db_path
    )

    assert second_entry is not None
    assert second_entry["reason"] == "Approved business vendor"


# Test duplicate entries.
def test_import_allowlist_csv_skips_duplicates(tmp_path):
    """Existing allowlist entries should not be duplicated or overwritten."""

    allowlist = tmp_path / "allowlist.csv"

    allowlist.write_text(
        "indicator_type,indicator,reason,expires_at\n"
        "domain,company.example,New reason,\n",
        encoding="utf-8"
    )

    db_path = tmp_path / "threat_intel.db"

    # Add the indicator before importing the CSV.
    from src.threat_intel_database import add_allowlist_entry

    add_allowlist_entry(
        indicator="company.example",
        indicator_type="domain",
        reason="Original reason",
        db_path=db_path
    )

    # Attempt to import the same indicator.
    result = import_allowlist_csv(
        allowlist,
        db_path=db_path
    )

    assert result["status"] == "success"
    assert result["imported_entries"] == 0
    assert result["duplicate_entries"] == 1
    assert result["invalid_entries"] == 0

    # Verify that the original entry was not overwritten.
    entry = lookup_allowlist_entry(
        "company.example",
        indicator_type="domain",
        db_path=db_path
    )

    assert entry is not None
    assert entry["reason"] == "Original reason"
    
def test_import_allowlist_csv_skips_invalid_entries(tmp_path):
    """Invalid CSV entries should be skipped while valid entries are imported."""

    allowlist = tmp_path / "allowlist.csv"

    allowlist.write_text(
        "indicator_type,indicator,reason,expires_at\n"
        "domain,valid.example,Trusted domain,\n"
        "invalid_type,bad.example,Invalid indicator type,\n"
        "domain,,Missing indicator,\n"
        "domain,another.example,,\n",
        encoding="utf-8"
    )

    db_path = tmp_path / "threat_intel.db"

    result = import_allowlist_csv(
        allowlist,
        db_path=db_path
    )

    assert result["status"] == "success"
    assert result["imported_entries"] == 1
    assert result["invalid_entries"] == 3
    assert result["duplicate_entries"] == 0

    # Confirm the valid entry was saved.
    entry = lookup_allowlist_entry(
        "valid.example",
        indicator_type="domain",
        db_path=db_path
    )

    assert entry is not None

    # Confirm invalid entries were not saved.
    assert lookup_allowlist_entry(
        "bad.example",
        indicator_type="domain",
        db_path=db_path
    ) is None