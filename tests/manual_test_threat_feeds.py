
"""
Manual Integration Test: Threat Intelligence Feeds

Downloads the four supported feeds, parses them, and stores
their indicators in a temporary SQLite database.

This script is for manual integration testing, not pytest.
It does not visit or execute any indicator URLs.
"""
import sys
from pathlib import Path

# Add the project root directory to Python's module search path.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import tempfile
from pathlib import Path

from src.threat_feed_manager import load_feed_config
from src.threat_feed_updater import update_feed
from src.threat_intel_database import (
    get_database_stats,
    lookup_indicator
)


# Load the real feed configuration.
config = load_feed_config()

# Use a temporary database to protect the project's real database.
with tempfile.TemporaryDirectory() as temp_dir:

    test_db = Path(temp_dir) / "threat_intel_test.db"

    # These are the four feeds whose parsers are implemented.
    feed_ids = [
        "openphish",
        "phishing_db_urls",
        "phishing_db_domains",
        "phishing_db_ips"
    ]

    print("\n========== THREAT FEED INTEGRATION TEST ==========\n")

    for feed_id in feed_ids:

        print(f"\nTesting feed: {feed_id}")

        try:
            # Download, parse, and store this feed.
            result = update_feed(
                feed_id=feed_id,
                config=config,
                db_path=test_db
            )

            print(f"Status: {result['status']}")
            print(f"Downloaded bytes: {result['downloaded_bytes']:,}")
            print(f"Parsed indicators: {result['parsed_indicators']:,}")
            print(f"Stored indicators: {result['stored_indicators']:,}")

        except Exception as error:
            print(f"FAILED: {type(error).__name__}: {error}")

    # Display the final database statistics.
    print("\n========== TEMPORARY DATABASE STATISTICS ==========\n")

    stats = get_database_stats(db_path=test_db)

    for key, value in stats.items():
        print(f"{key}: {value}")

    print("\n========== TEST COMPLETED ==========\n")
