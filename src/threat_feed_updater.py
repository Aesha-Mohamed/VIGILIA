
"""
Threat Feed Updater

Coordinates downloading, parsing, and storing threat intelligence feeds.

Feed downloads happen during updates, not during email analysis.
"""
import csv
from pathlib import Path


from src.threat_feed_manager import (
    load_feed_config,
    get_feed_by_id,
    download_text_feed,
    download_taxii21_objects
)

from src.threat_feed_parser import (
    parse_openphish_feed,
    parse_phishing_database_urls,
    parse_phishing_database_domains,
    parse_phishing_database_ips,
    parse_feodo_tracker_feed,
    parse_dphish_stix_objects,
    normalize_feed_domain
)

from src.threat_intel_database import (
    initialize_database,
    replace_feed_indicators,
    replace_domain_feed_indicators,
    add_allowlist_entry,
    DATABASE_PATH
)


# Map each supported feed ID to its corresponding parser function.
# This makes adding new feeds easier without extending multiple if/else blocks.
FEED_PARSERS = {
    "openphish": parse_openphish_feed,
    "phishing_db_urls": parse_phishing_database_urls,
    "phishing_db_domains": parse_phishing_database_domains,
    "phishing_db_ips": parse_phishing_database_ips,

    # Parse Feodo Tracker's C2 IP blocklist.
    "feodo_tracker": parse_feodo_tracker_feed,
}


def update_feed(
    feed_id,
    config=None,
    db_path=DATABASE_PATH
):
    """
    Download, parse, and store one supported threat feed.

    Supports:
        - OpenPhish public text feed
        - Phishing.Database URLs
        - Phishing.Database domains (multiple source files)
        - Phishing.Database IP addresses
        - Feodo Tracker C2 IP blocklist

    Returns:
        A summary dictionary describing the update.
    """

    # Load the configuration if it was not supplied.
    if config is None:
        config = load_feed_config()

    # Find the requested feed.
    feed = get_feed_by_id(feed_id, config)

    if feed is None:
        raise ValueError(f"Unknown threat feed: {feed_id}")

    if not feed["enabled"]:
        raise ValueError(f"Threat feed is disabled: {feed_id}")
    
    
    # Handle TAXII 2.1 feeds separately because they return
    # JSON envelopes containing STIX objects, not plain text.
    if feed["format"] == "taxii_21":

        # Ensure this implementation receives a STIX feed.
        if feed["type"] != "stix":
            raise ValueError(
                f"TAXII feed {feed_id} must have type 'stix'."
            )

        # Download every page from the TAXII collection.
        # The downloader raises an exception if any page fails.
        download_result = download_taxii21_objects(feed)

        # Extract and validate supported indicators from STIX objects.
        indicators = parse_dphish_stix_objects(
            download_result["objects"]
        )

        # Never replace existing feed data with an empty result.
        if not indicators:
            raise ValueError(
                f"No supported indicators were extracted from {feed_id}."
            )

        # Initialize the local database only after successful downloading
        # and parsing.
        initialize_database(db_path)

        # Replace this feed's previous indicators with the new validated set.
        stored_count = replace_feed_indicators(
            feed_id=feed_id,
            indicators=indicators,
            db_path=db_path
        )

        # Return a summary of the completed TAXII update.
        return {
            "feed_id": feed_id,
            "feed_name": feed["name"],
            "downloaded_bytes": download_result["bytes_downloaded"],
            "pages_downloaded": download_result["pages_downloaded"],
            "stix_objects": download_result["objects_downloaded"],
            "parsed_indicators": len(indicators),
            "stored_indicators": stored_count,
            "status": "success"
        }


    # Find the parser registered for this feed.
    parser = FEED_PARSERS.get(feed_id)

    if parser is None:
        raise NotImplementedError(
            f"No parser is implemented yet for feed: {feed_id}"
        )

    # These supported feeds must use the plain-text format.
    if feed["format"] != "text":
        raise ValueError(
            f"Feed {feed_id} must use the text feed format."
        )

    # Initialize the local database.
    initialize_database(db_path)

    # Collect the primary URL and any additional URLs.
    # Most feeds have one URL; the domains feed has two source files.
    source_urls = [feed["url"]]
    source_urls.extend(feed.get("additional_urls", []))

    # Download every source before changing the database.
    # If any download fails, the exception stops execution here.
    downloaded_contents = []
    total_downloaded_bytes = 0

    for source_url in source_urls:

        # Reuse the existing secure text downloader.
        # Only the URL is overridden; all other feed settings are preserved.
        source_feed = {
            **feed,
            "url": source_url
        }

        download_result = download_text_feed(source_feed)

        # Keep the downloaded text for parsing after all downloads succeed.
        downloaded_contents.append(download_result["content"])

        # Accumulate the total number of downloaded bytes.
        total_downloaded_bytes += download_result["bytes_downloaded"]

    # Combine the source files into one text feed.
    # A newline prevents the end of one file joining the start of another.
    combined_content = "\n".join(downloaded_contents)

    # Parse and validate the combined indicators.
    indicators = parser(combined_content)

    # Store the parsed indicators only after all downloads and parsing finish.
    # Existing associations for this feed are replaced safely.
    stored_count = replace_feed_indicators(
        feed_id=feed_id,
        indicators=indicators,
        db_path=db_path
    )

    # Return a summary of the completed update.
    return {
        "feed_id": feed_id,
        "feed_name": feed["name"],
        "downloaded_bytes": total_downloaded_bytes,
        "source_files_downloaded": len(source_urls),
        "parsed_indicators": len(indicators),
        "stored_indicators": stored_count,
        "status": "success"
    }





def import_local_domain_blocklist(
    blocklist_path,
    db_path=DATABASE_PATH
):
    """
    Import domains from a local text blocklist into the threat
    intelligence database.

    The file is processed line by line to avoid loading a large
    blocklist into memory.

    Blank lines and comments are ignored. Invalid domains are
    counted and skipped. Duplicate domains are removed by the
    database staging process.

    Existing records belonging to this feed are replaced only
    after the complete input has been validated successfully.
    """

    blocklist_path = Path(blocklist_path)

    # Make sure the supplied path points to an existing file.
    if not blocklist_path.is_file():
        raise FileNotFoundError(blocklist_path)

    # Keep counters without storing the complete blocklist in memory.
    invalid_entries = 0

    # The database function fills these statistics after a successful
    # transaction, including the number of duplicate domains.
    import_stats = {}

    def generate_indicators():
        """
        Read, validate, and yield one domain record at a time.

        A generator allows the database importer to process large
        files in batches instead of building a large Python list.
        """

        nonlocal invalid_entries

        with blocklist_path.open(
            "r",
            encoding="utf-8-sig"
        ) as blocklist_file:

            for line_number, line in enumerate(
                blocklist_file,
                start=1
            ):

                # Remove surrounding whitespace.
                value = line.strip()

                # Ignore blank lines and comment lines.
                if not value or value.startswith("#"):
                    continue

                # Normalize and validate the domain.
                domain = normalize_feed_domain(value)

                # Skip invalid entries and record their count.
                if domain is None:
                    invalid_entries += 1
                    continue

                # Yield one normalized indicator record.
                yield {
                    "indicator_type": "domain",
                    "indicator": domain,
                    "domain": domain,
                    "source": "IsMalicious",
                    "source_id": "ismalicious_domains",
                    "feed_type": "community",
                    "line_number": line_number
                }

    # Initialize the database before importing.
    initialize_database(db_path)

    # Stream the generated records into the database.
    # The database handles batching, deduplication, and transactions.
    stored_indicators = replace_domain_feed_indicators(
        feed_id="ismalicious_domains",
        indicators=generate_indicators(),
        db_path=db_path,
        stats=import_stats
    )

    # Return a summary of the completed import.
    return {
        "status": "success",
        "feed_id": "ismalicious_domains",
        "stored_indicators": stored_indicators,
        "invalid_entries": invalid_entries,
        "duplicate_entries": import_stats["duplicate_entries"],
        "valid_entries": import_stats["valid_entries"]
    }
#================================
#allowlists

def import_allowlist_csv(
    csv_path,
    db_path=DATABASE_PATH
):
    """
    Import approved indicators from a CSV file into the local allowlist.

    Required CSV columns:
        indicator_type, indicator, reason

    Optional CSV column:
        expires_at

    Each row is validated and inserted independently.
    Existing allowlist entries are not replaced.
    """

    csv_path = Path(csv_path)

    # Make sure the supplied path points to an existing file.
    if not csv_path.is_file():
        raise FileNotFoundError(csv_path)

    # Track the results of the import.
    imported_entries = 0
    invalid_entries = 0
    duplicate_entries = 0

    # Open the CSV file.
    # utf-8-sig also handles files saved with a UTF-8 BOM.
    with csv_path.open(
        "r",
        encoding="utf-8-sig",
        newline=""
    ) as csv_file:

        # Read rows using the column names in the first row.
        reader = csv.DictReader(csv_file)

        # Check that all required columns exist.
        required_columns = {
            "indicator_type",
            "indicator",
            "reason"
        }

        if not reader.fieldnames or not required_columns.issubset(
            set(reader.fieldnames)
        ):
            raise ValueError(
                "CSV must contain: indicator_type, indicator, reason"
            )

        # Process each CSV row independently.
        for row in reader:

            # Ignore completely blank rows.
            if not row or not any(
                value and value.strip()
                for value in row.values()
                if isinstance(value, str)
            ):
                continue

            # Read and clean the required values.
            indicator_type = (
                row.get("indicator_type") or ""
            ).strip().lower()

            indicator = (
                row.get("indicator") or ""
            ).strip()

            reason = (
                row.get("reason") or ""
            ).strip()

            # Expiration is optional.
            expires_at = (
                row.get("expires_at") or ""
            ).strip() or None

            try:

                # Reuse the existing database function.
                # It validates the entry and stores it in the allowlist.
                add_allowlist_entry(
                    indicator=indicator,
                    indicator_type=indicator_type,
                    reason=reason,
                    expires_at=expires_at,
                    db_path=db_path
                )

                imported_entries += 1

            except ValueError as error:

                # Distinguish duplicate entries from other invalid rows.
                if "already exists" in str(error).lower():
                    duplicate_entries += 1
                else:
                    invalid_entries += 1

    # Return a summary of the import.
    return {
        "status": "success",
        "imported_entries": imported_entries,
        "invalid_entries": invalid_entries,
        "duplicate_entries": duplicate_entries
    }