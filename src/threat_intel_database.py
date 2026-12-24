
"""
Threat Intelligence Database

Stores normalized indicators and their feed sources in SQLite.

The database is local. Email analysis can query it without
making external network requests.
"""

'''
- Stores unique indicators.
- Preserves multiple feed sources for the same indicator.
- Replaces one feed's old data without deleting other feeds' data.
- Uses transactions to avoid partially updated feed data.
- Refuses empty feed updates by default to protect existing data.
- Records successful feed updates.
- Supports local indicator lookups.
- Deletes indicators that are no longer present in any feed.
'''


import ipaddress
import sqlite3

from datetime import datetime, timezone
from pathlib import Path
from contextlib import contextmanager

from src.threat_feed_parser import (
    normalize_feed_url,
    normalize_feed_domain,
)

# Store the database inside the datasets directory.
PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATABASE_PATH = PROJECT_ROOT / "datasets" / "threat_intel.db"


def get_connection(db_path=DATABASE_PATH):
    """
    Create a SQLite database connection.

    Foreign keys are enabled to maintain referential integrity.
    """

    db_path = Path(db_path)

    # Create the parent directory if it does not exist.
    db_path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row

    # Enable foreign key constraints.
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


@contextmanager
def database_connection(db_path=DATABASE_PATH):
    """
    Provide a database connection that is always closed.

    The SQLite connection context handles committing or rolling
    back transactions. The finally block ensures the connection
    is closed even if an error occurs.
    """

    # Create the database connection.
    connection = get_connection(db_path)

    try:
        # Handle the transaction.
        with connection:
            yield connection

    finally:
        # Always close the connection to release the database file.
        connection.close()


def initialize_database(db_path=DATABASE_PATH):
    """
    Create the database tables and indexes if they do not exist.
    """

    with database_connection(db_path) as connection:

        connection.executescript("""
            CREATE TABLE IF NOT EXISTS indicators (
                indicator_id INTEGER PRIMARY KEY AUTOINCREMENT,

                indicator_type TEXT NOT NULL,
                indicator TEXT NOT NULL,
                domain TEXT,

                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,

                UNIQUE(indicator_type, indicator)
            );

            CREATE TABLE IF NOT EXISTS indicator_sources (
                indicator_id INTEGER NOT NULL,

                feed_id TEXT NOT NULL,
                source_name TEXT NOT NULL,
                feed_type TEXT NOT NULL,

                line_number INTEGER,

                last_seen TEXT NOT NULL,

                PRIMARY KEY(indicator_id, feed_id),

                FOREIGN KEY(indicator_id)
                    REFERENCES indicators(indicator_id)
                    ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS feed_sync_state (
                feed_id TEXT PRIMARY KEY,

                last_successful_update TEXT,
                indicators_count INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'never_updated'
            );
            
            CREATE TABLE IF NOT EXISTS allowlist (
                allowlist_id INTEGER PRIMARY KEY AUTOINCREMENT,

                indicator_type TEXT NOT NULL,
                indicator TEXT NOT NULL,

                reason TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT,

                enabled INTEGER NOT NULL DEFAULT 1,

                UNIQUE(indicator_type, indicator),

                CHECK(indicator_type IN ('url', 'domain', 'ip')),
                CHECK(enabled IN (0, 1))
            );

            CREATE INDEX IF NOT EXISTS idx_indicator_value
                ON indicators(indicator);

            CREATE INDEX IF NOT EXISTS idx_indicator_domain
                ON indicators(domain);

            CREATE INDEX IF NOT EXISTS idx_source_feed
                ON indicator_sources(feed_id);
                
            CREATE INDEX IF NOT EXISTS idx_allowlist_lookup
                ON allowlist(indicator_type, indicator, enabled);
        """)


def replace_feed_indicators(
    feed_id,
    indicators,
    db_path=DATABASE_PATH,
    allow_empty=False
):
    """
    Replace all stored indicators belonging to one feed.

    Other feeds' associations are preserved.

    The replacement is performed inside a transaction so that
    a failed update cannot leave partially updated feed data.

    Empty feeds are rejected by default to prevent accidental
    deletion of existing indicators.
    """

    if not isinstance(feed_id, str) or not feed_id.strip():
        raise ValueError("Feed ID must be a non-empty string.")

    if not isinstance(indicators, list):
        raise ValueError("Indicators must be provided as a list.")

    if not indicators and not allow_empty:
        raise ValueError(
            "Refusing to replace feed data with an empty indicator list."
        )

    now = datetime.now(timezone.utc).isoformat()

    prepared = []
    seen = set()

    # Validate and deduplicate indicators before modifying the database.
    for item in indicators:

        if not isinstance(item, dict):
            raise ValueError("Each indicator must be a dictionary.")

        indicator_type = item.get("indicator_type")
        indicator = item.get("indicator")
        source_id = item.get("source_id")

        if indicator_type not in {"url", "domain", "ip"}:
            raise ValueError("Unsupported indicator type.")

        if not isinstance(indicator, str) or not indicator.strip():
            raise ValueError("Indicator value must be non-empty.")

        if source_id != feed_id:
            raise ValueError(
                "Indicator source_id does not match the requested feed."
            )

        source_name = item.get("source")
        feed_type = item.get("feed_type")
        line_number = item.get("line_number")
        domain = item.get("domain")

        if not isinstance(source_name, str) or not source_name.strip():
            raise ValueError("Source name must be non-empty.")

        if not isinstance(feed_type, str) or not feed_type.strip():
            raise ValueError("Feed type must be non-empty.")

        if (
            line_number is not None
            and (
                isinstance(line_number, bool)
                or not isinstance(line_number, int)
                or line_number < 1
            )
        ):
            raise ValueError("Line number must be a positive integer.")

        key = (indicator_type, indicator)

        if key in seen:
            continue

        seen.add(key)

        prepared.append({
            "indicator_type": indicator_type,
            "indicator": indicator,
            "domain": domain,
            "source_name": source_name,
            "feed_type": feed_type,
            "line_number": line_number
        })

    if not prepared and not allow_empty:
        raise ValueError("No valid indicators were provided.")

    # Ensure the database schema exists before storing indicators.
    initialize_database(db_path)
    
    with database_connection(db_path) as connection:

        # Remove the old associations for this feed only.
        connection.execute(
            """
            DELETE FROM indicator_sources
            WHERE feed_id = ?
            """,
            (feed_id,)
        )

        # Insert or update the feed's current indicators.
        for item in prepared:

            connection.execute(
                """
                INSERT INTO indicators (
                    indicator_type,
                    indicator,
                    domain,
                    first_seen,
                    last_seen
                )
                VALUES (?, ?, ?, ?, ?)

                ON CONFLICT(indicator_type, indicator)
                DO UPDATE SET
                    domain = excluded.domain,
                    last_seen = excluded.last_seen
                """,
                (
                    item["indicator_type"],
                    item["indicator"],
                    item["domain"],
                    now,
                    now
                )
            )

            row = connection.execute(
                """
                SELECT indicator_id
                FROM indicators
                WHERE indicator_type = ?
                  AND indicator = ?
                """,
                (
                    item["indicator_type"],
                    item["indicator"]
                )
            ).fetchone()

            connection.execute(
                """
                INSERT INTO indicator_sources (
                    indicator_id,
                    feed_id,
                    source_name,
                    feed_type,
                    line_number,
                    last_seen
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    row["indicator_id"],
                    feed_id,
                    item["source_name"],
                    item["feed_type"],
                    item["line_number"],
                    now
                )
            )

        # Remove indicators no longer referenced by any feed.
        connection.execute(
            """
            DELETE FROM indicators
            WHERE NOT EXISTS (
                SELECT 1
                FROM indicator_sources
                WHERE indicator_sources.indicator_id =
                      indicators.indicator_id
            )
            """
        )

        # Record the successful feed update.
        connection.execute(
            """
            INSERT INTO feed_sync_state (
                feed_id,
                last_successful_update,
                indicators_count,
                status
            )
            VALUES (?, ?, ?, 'success')

            ON CONFLICT(feed_id)
            DO UPDATE SET
                last_successful_update = excluded.last_successful_update,
                indicators_count = excluded.indicators_count,
                status = 'success'
            """,
            (feed_id, now, len(prepared))
        )

    return len(prepared)



def replace_domain_feed_indicators(
    feed_id,
    indicators,
    db_path=DATABASE_PATH,
    stats=None
):
    """
    Replace one feed's domain indicators using a memory-efficient
    streaming approach.

    Unlike replace_feed_indicators(), this function accepts any
    iterable, including generators.

    Domains are processed in batches and staged in a temporary
    SQLite table. This avoids building a huge list or set in Python.

    Duplicate domains are stored only once. The first occurrence's
    line number is preserved.

    The old feed data is not deleted until all incoming records
    have been validated and staged successfully.
    """

    # Validate the requested feed ID before opening the database.
    if not isinstance(feed_id, str) or not feed_id.strip():
        raise ValueError("Feed ID must be a non-empty string.")

    # Ensure the database schema exists.
    initialize_database(db_path)

    # Record one timestamp for this complete import operation.
    now = datetime.now(timezone.utc).isoformat()

    # Use batches to limit memory consumption.
    batch_size = 1000
    batch = []

    # Count every valid record received, including duplicates.
    # This allows us to calculate how many duplicate domains were ignored.
    valid_count = 0

    # Open a transaction. Any failure will roll back the changes.
    with database_connection(db_path) as connection:

        # Create a temporary staging table.
        # Its primary key automatically prevents duplicate domains.
        connection.execute("""
            CREATE TEMP TABLE staged_domain_indicators (
                domain TEXT PRIMARY KEY,
                line_number INTEGER,
                source_name TEXT NOT NULL,
                feed_type TEXT NOT NULL
            )
        """)

        # Read and validate indicators one at a time.
        try:
            indicator_iterator = iter(indicators)
        except TypeError as exc:
            raise ValueError(
                "Indicators must be provided as an iterable."
            ) from exc

        for item in indicator_iterator:

            # Every record must be a dictionary.
            if not isinstance(item, dict):
                raise ValueError(
                    "Each indicator must be a dictionary."
                )

            indicator_type = item.get("indicator_type")
            indicator = item.get("indicator")
            source_id = item.get("source_id")
            source_name = item.get("source")
            feed_type = item.get("feed_type")
            line_number = item.get("line_number")

            # This bulk function is specifically for domain indicators.
            if indicator_type != "domain":
                raise ValueError(
                    "Only domain indicators are supported."
                )

            # Reject missing or invalid domain values.
            if (
                not isinstance(indicator, str)
                or not indicator.strip()
            ):
                raise ValueError(
                    "Domain indicator must be a non-empty string."
                )

            # Prevent records from being stored under the wrong feed.
            if source_id != feed_id:
                raise ValueError(
                    "Indicator source_id does not match the requested feed."
                )

            # Validate source attribution.
            if (
                not isinstance(source_name, str)
                or not source_name.strip()
            ):
                raise ValueError("Source name must be non-empty.")

            if (
                not isinstance(feed_type, str)
                or not feed_type.strip()
            ):
                raise ValueError("Feed type must be non-empty.")

            # Validate the original feed line number.
            if (
                line_number is not None
                and (
                    isinstance(line_number, bool)
                    or not isinstance(line_number, int)
                    or line_number < 1
                )
            ):
                raise ValueError(
                    "Line number must be a positive integer."
                )

            
            # Count this validated record before SQLite removes duplicates.
            valid_count += 1
            
            # Add the domain to the current batch.
            # INSERT OR IGNORE will keep only the first occurrence
            # of a duplicated domain in the staging table.
            batch.append((
                indicator,
                line_number,
                source_name,
                feed_type
            ))

            # Write a batch when it reaches the configured size.
            if len(batch) >= batch_size:

                connection.executemany(
                    """
                    INSERT OR IGNORE INTO staged_domain_indicators
                    (domain, line_number, source_name, feed_type)
                    VALUES (?, ?, ?, ?)
                    """,
                    batch
                )

                # Release the batch from memory.
                batch.clear()

        # Insert the remaining records, if any.
        if batch:

            connection.executemany(
                """
                INSERT OR IGNORE INTO staged_domain_indicators
                (domain, line_number, source_name, feed_type)
                VALUES (?, ?, ?, ?)
                """,
                batch
            )

            batch.clear()

        # Count unique staged domains.
        unique_count = connection.execute(
            """
            SELECT COUNT(*)
            FROM staged_domain_indicators
            """
        ).fetchone()[0]

        # Never replace existing data with an empty import.
        if unique_count == 0:
            raise ValueError(
                "Refusing to replace feed data with an empty indicator set."
            )

        # All incoming records have now been validated.
        # It is now safe to remove this feed's previous associations.
        connection.execute(
            """
            DELETE FROM indicator_sources
            WHERE feed_id = ?
            """,
            (feed_id,)
        )

        # Insert new domain indicators.
        # Existing indicators from other feeds are updated rather
        # than duplicated.
        connection.execute(
            """
            INSERT INTO indicators (
                indicator_type,
                indicator,
                domain,
                first_seen,
                last_seen
            )
            SELECT
                'domain',
                domain,
                domain,
                ?,
                ?
            FROM staged_domain_indicators
            WHERE 1

            ON CONFLICT(indicator_type, indicator)
            DO UPDATE SET
                domain = excluded.domain,
                last_seen = excluded.last_seen
            """,
            (now, now)
        )

        # Create source associations for the imported domains.
        # Joining against indicators retrieves their database IDs.
        connection.execute(
            """
            INSERT INTO indicator_sources (
                indicator_id,
                feed_id,
                source_name,
                feed_type,
                line_number,
                last_seen
            )
            SELECT
                indicators.indicator_id,
                ?,
                staged_domain_indicators.source_name,
                staged_domain_indicators.feed_type,
                staged_domain_indicators.line_number,
                ?
            FROM staged_domain_indicators
            JOIN indicators
                ON indicators.indicator_type = 'domain'
            AND indicators.indicator =
                staged_domain_indicators.domain
            """,
            (feed_id, now)
        )

        # Remove indicators that are no longer associated with
        # any feed. Other feeds' associations remain untouched.
        connection.execute(
            """
            DELETE FROM indicators
            WHERE NOT EXISTS (
                SELECT 1
                FROM indicator_sources
                WHERE indicator_sources.indicator_id =
                      indicators.indicator_id
            )
            """
        )

        # Record the successful import in the feed sync table.
        connection.execute(
            """
            INSERT INTO feed_sync_state (
                feed_id,
                last_successful_update,
                indicators_count,
                status
            )
            VALUES (?, ?, ?, 'success')

            ON CONFLICT(feed_id)
            DO UPDATE SET
                last_successful_update = excluded.last_successful_update,
                indicators_count = excluded.indicators_count,
                status = 'success'
            """,
            (feed_id, now, unique_count)
        )

        # Remove the temporary staging table.
        connection.execute(
            "DROP TABLE staged_domain_indicators"
        )

    # Populate optional statistics after the database transaction succeeds.
    # The original integer return value is preserved for existing callers.
    if stats is not None:
        stats["valid_entries"] = valid_count
        stats["duplicate_entries"] = valid_count - unique_count

    # Return the number of unique domains successfully imported.
    return unique_count




def lookup_indicator(
    indicator,
    indicator_type=None,
    db_path=DATABASE_PATH
):
    """
    Search the local database for an indicator.

    Returns the matching indicator and all its known sources.
    Returns None when no match exists.
    """

    if not isinstance(indicator, str) or not indicator.strip():
        raise ValueError("Indicator must be a non-empty string.")

    with database_connection(db_path) as connection:

        if indicator_type is None:

            row = connection.execute(
                """
                SELECT *
                FROM indicators
                WHERE indicator = ?
                """,
                (indicator,)
            ).fetchone()

        else:

            row = connection.execute(
                """
                SELECT *
                FROM indicators
                WHERE indicator = ?
                  AND indicator_type = ?
                """,
                (indicator, indicator_type)
            ).fetchone()

        if row is None:
            return None

        sources = connection.execute(
            """
            SELECT
                feed_id,
                source_name,
                feed_type,
                line_number,
                last_seen
            FROM indicator_sources
            WHERE indicator_id = ?
            ORDER BY source_name
            """,
            (row["indicator_id"],)
        ).fetchall()

        result = dict(row)
        result["sources"] = [dict(source) for source in sources]

        return result


def get_database_stats(db_path=DATABASE_PATH):
    """
    Return basic database statistics.
    """

    with database_connection(db_path) as connection:

        indicator_count = connection.execute(
            "SELECT COUNT(*) FROM indicators"
        ).fetchone()[0]

        source_count = connection.execute(
            "SELECT COUNT(*) FROM indicator_sources"
        ).fetchone()[0]

        feed_count = connection.execute(
            "SELECT COUNT(*) FROM feed_sync_state"
        ).fetchone()[0]

    return {
        "indicators": indicator_count,
        "source_associations": source_count,
        "feeds_updated": feed_count
    }

#=============
#Allowlists


def add_allowlist_entry(
    indicator,
    indicator_type,
    reason,
    expires_at=None,
    db_path=DATABASE_PATH
):
    """
    Add an indicator to the internal allowlist.

    The indicator must already be normalized before being stored.

    Duplicate entries are rejected rather than silently overwriting
    an existing entry. This prevents accidental changes to an
    existing trust exception.
    
    expires_at is optional. When provided, it must be a timezone-aware
    datetime object or an ISO 8601 timestamp containing a timezone.
    """

        # Validate the indicator type.
    if indicator_type not in {"url", "domain", "ip"}:
        raise ValueError("Unsupported allowlist indicator type.")

    # Validate that the indicator is a non-empty string.
    if not isinstance(indicator, str) or not indicator.strip():
        raise ValueError("Indicator must be a non-empty string.")

    # Remove surrounding whitespace for validation.
    indicator = indicator.strip()

    # Validate and normalize the indicator according to its declared type.
    if indicator_type == "domain":

        # Domains must follow the project's domain normalization rules.
        normalized_indicator = normalize_feed_domain(indicator)

    elif indicator_type == "url":

        # URLs must be valid HTTP or HTTPS indicators.
        normalized_indicator = normalize_feed_url(indicator)

    else:

        # IP indicators must be valid IPv4 or IPv6 addresses.
        try:
            normalized_indicator = str(ipaddress.ip_address(indicator))
        except ValueError:
            normalized_indicator = None

    # Reject invalid indicators.
    if normalized_indicator is None:
        raise ValueError(
            f"Invalid {indicator_type} indicator."
        )

    # Require the supplied indicator to already be normalized.
    if indicator != normalized_indicator:
        raise ValueError(
            "Indicator must already be normalized."
        )

    # Validate the reason for trusting this indicator.
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("Allowlist reason must be a non-empty string.")

    # Generate a UTC timestamp for when the entry is created.
    now = datetime.now(timezone.utc)

    # Convert the optional expiration timestamp to UTC.
    expiration_value = None

    if expires_at is not None:

        # Accept either a datetime object or an ISO 8601 string.
        if isinstance(expires_at, datetime):
            expiration_datetime = expires_at

        elif isinstance(expires_at, str):

            try:
                expiration_datetime = datetime.fromisoformat(
                    expires_at.replace("Z", "+00:00")
                )
            except ValueError as exc:
                raise ValueError(
                    "Expiration must be a valid ISO 8601 timestamp."
                ) from exc

        else:
            raise ValueError(
                "Expiration must be a datetime or ISO 8601 string."
            )

        # Require timezone information to avoid ambiguous expiration times.
        if (
            expiration_datetime.tzinfo is None
            or expiration_datetime.utcoffset() is None
        ):
            raise ValueError(
                "Expiration timestamp must include a timezone."
            )

        # Store all timestamps consistently in UTC.
        expiration_datetime = expiration_datetime.astimezone(timezone.utc)

        # An expiration date must be in the future.
        if expiration_datetime <= now:
            raise ValueError(
                "Expiration timestamp must be in the future."
            )

        expiration_value = expiration_datetime.isoformat()

    # Ensure the database schema exists.
    initialize_database(db_path)

    # Store the allowlist entry.
    with database_connection(db_path) as connection:

        try:
            connection.execute(
                """
                INSERT INTO allowlist (
                    indicator_type,
                    indicator,
                    reason,
                    created_at,
                    expires_at,
                    enabled
                )
                VALUES (?, ?, ?, ?, ?, 1)
                """,
                (
                    indicator_type,
                    indicator.strip(),
                    reason.strip(),
                    now.isoformat(),
                    expiration_value
                )
            )

        except sqlite3.IntegrityError as exc:
            raise ValueError(
                "This indicator already exists in the allowlist."
            ) from exc

    return {
        "indicator_type": indicator_type,
        "indicator": indicator.strip(),
        "reason": reason.strip(),
        "created_at": now.isoformat(),
        "expires_at": expiration_value,
        "enabled": True
    }


def lookup_allowlist_entry(
    indicator,
    indicator_type,
    db_path=DATABASE_PATH
):
    """
    Look up an exact indicator in the internal allowlist.

    Only enabled and non-expired entries are considered active.

    Returns the matching entry as a dictionary, or None if the
    indicator is not currently allowlisted.
    """

    # Validate the indicator type.
    if indicator_type not in {"url", "domain", "ip"}:
        raise ValueError("Unsupported allowlist indicator type.")

    # Validate the indicator value.
    if not isinstance(indicator, str) or not indicator.strip():
        raise ValueError("Indicator must be a non-empty string.")

    # Obtain the current UTC time for expiration checking.
    now = datetime.now(timezone.utc).isoformat()

    with database_connection(db_path) as connection:

        row = connection.execute(
            """
            SELECT
                allowlist_id,
                indicator_type,
                indicator,
                reason,
                created_at,
                expires_at,
                enabled
            FROM allowlist
            WHERE indicator_type = ?
              AND indicator = ?
              AND enabled = 1
              AND (
                    expires_at IS NULL
                    OR expires_at > ?
              )
            """,
            (
                indicator_type,
                indicator.strip(),
                now
            )
        ).fetchone()

        if row is None:
            return None

        result = dict(row)

        # Convert the SQLite integer into a Python boolean.
        result["enabled"] = bool(result["enabled"])

        return result


def remove_allowlist_entry(
    indicator,
    indicator_type,
    db_path=DATABASE_PATH
):
    """
    Permanently remove an exact indicator from the allowlist.

    Returns True if an entry was deleted, or False if it did not exist.
    """

    # Validate the indicator type.
    if indicator_type not in {"url", "domain", "ip"}:
        raise ValueError("Unsupported allowlist indicator type.")

    if not isinstance(indicator, str) or not indicator.strip():
        raise ValueError("Indicator must be a non-empty string.")

    with database_connection(db_path) as connection:

        cursor = connection.execute(
            """
            DELETE FROM allowlist
            WHERE indicator_type = ?
              AND indicator = ?
            """,
            (
                indicator_type,
                indicator.strip()
            )
        )

        return cursor.rowcount > 0


def set_allowlist_entry_enabled(
    indicator,
    indicator_type,
    enabled,
    db_path=DATABASE_PATH
):
    """
    Enable or disable an existing allowlist entry.

    Disabling preserves the entry and its metadata.
    Re-enabling does not override an expired expiration date.

    Returns True if an existing entry was updated, otherwise False.
    """

    # Validate the indicator type.
    if indicator_type not in {"url", "domain", "ip"}:
        raise ValueError("Unsupported allowlist indicator type.")

    if not isinstance(indicator, str) or not indicator.strip():
        raise ValueError("Indicator must be a non-empty string.")

    # Require a real boolean, not an integer such as 0 or 1.
    if not isinstance(enabled, bool):
        raise ValueError("Enabled must be a boolean value.")

    with database_connection(db_path) as connection:

        cursor = connection.execute(
            """
            UPDATE allowlist
            SET enabled = ?
            WHERE indicator_type = ?
              AND indicator = ?
            """,
            (
                int(enabled),
                indicator_type,
                indicator.strip()
            )
        )

        return cursor.rowcount > 0
