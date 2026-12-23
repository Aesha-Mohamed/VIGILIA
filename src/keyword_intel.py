
"""
Keyword Intelligence Manager

Loads, validates, and manages the project's local phishing-language
intelligence database.

Responsibilities:
- Load the JSON keyword database.
- Validate its structure and metadata.
- Validate categories, indicators, and source references.
- Retrieve indicators by category.
- Preserve source attribution and indicator metadata.
- Support enabled and disabled indicators.
- Detect duplicate indicators.
- Generate database statistics.
"""

import json
from pathlib import Path
from typing import Any


# Locate the keyword database relative to the project directory.
# This avoids depending on the terminal's current working directory.
DATABASE_PATH = (
    Path(__file__).resolve().parent.parent
    / "datasets"
    / "phishing_keywords.json"
)


# Define the signal-strength values accepted by the database.
VALID_SIGNAL_STRENGTHS = {
    "low",
    "medium",
    "high",
}


def load_keyword_database(
    file_path: str | Path = DATABASE_PATH,
) -> dict[str, Any]:
    """
    Load and validate the local keyword intelligence database.

    Args:
        file_path: Location of the JSON database.

    Raises:
        FileNotFoundError: If the database does not exist.
        ValueError: If the JSON structure or its contents are invalid.

    Returns:
        A validated database dictionary.
    """

    # Convert the supplied path into a Path object.
    file_path = Path(file_path)

    # Make sure the database file exists before reading it.
    if not file_path.is_file():
        raise FileNotFoundError(
            f"Keyword intelligence database not found: {file_path}"
        )

    # Read the file using UTF-8 and parse its JSON contents.
    try:
        database = json.loads(
            file_path.read_text(encoding="utf-8")
        )
    except json.JSONDecodeError as error:
        raise ValueError(
            f"Invalid JSON in keyword database: {error}"
        ) from error
    except UnicodeDecodeError as error:
        raise ValueError(
            "Keyword database must use valid UTF-8 encoding."
        ) from error

    # The top-level JSON structure must be an object.
    if not isinstance(database, dict):
        raise ValueError(
            "The keyword database must be a JSON object."
        )

    # Validate the database schema version.
    # Using type() prevents True from being accepted as version 1.
    if (
        type(database.get("schema_version")) is not int
        or database["schema_version"] != 1
    ):
        raise ValueError(
            "Unsupported or missing database schema version."
        )

    # Validate the optional database description.
    description = database.get("description")

    if description is not None and (
        not isinstance(description, str) or not description.strip()
    ):
        raise ValueError(
            "Database description must be a non-empty string."
        )

    # ---------------------------------------------------------
    # Validate registered intelligence sources.
    # ---------------------------------------------------------

    sources = database.get("sources")

    if not isinstance(sources, list) or not sources:
        raise ValueError(
            "The database must contain a non-empty sources list."
        )

    source_ids = set()

    for source in sources:

        # Every source must be represented by a JSON object.
        if not isinstance(source, dict):
            raise ValueError(
                "Every source must be a JSON object."
            )

        # Validate the source identifier.
        source_id = source.get("source_id")

        if not isinstance(source_id, str) or not source_id.strip():
            raise ValueError(
                "Every source must have a valid source_id."
            )

        # Source identifiers must be unique.
        if source_id in source_ids:
            raise ValueError(
                f"Duplicate source ID: {source_id}"
            )

        source_ids.add(source_id)

        # Validate the source's descriptive metadata.
        for field in ("name", "type", "description"):

            value = source.get(field)

            if not isinstance(value, str) or not value.strip():
                raise ValueError(
                    f"Source '{source_id}' has an invalid '{field}'."
                )

    # ---------------------------------------------------------
    # Validate indicator categories.
    # ---------------------------------------------------------

    categories = database.get("categories")

    if not isinstance(categories, dict) or not categories:
        raise ValueError(
            "The database must contain a non-empty categories object."
        )

    # Keep track of IDs to ensure each indicator has a unique ID.
    indicator_ids = set()

    for category, indicators in categories.items():

        # Category names must be valid non-empty strings.
        if not isinstance(category, str) or not category.strip():
            raise ValueError(
                "Category names must be non-empty strings."
            )

        # Each category must contain a list of indicators.
        if not isinstance(indicators, list):
            raise ValueError(
                f"Indicators in category '{category}' must be a list."
            )

        for indicator in indicators:

            if not isinstance(indicator, dict):
                raise ValueError(
                    f"Invalid indicator in category '{category}'."
                )

            # Validate the indicator phrase.
            phrase = indicator.get("phrase")

            if not isinstance(phrase, str) or not phrase.strip():
                raise ValueError(
                    f"An indicator in '{category}' has an invalid phrase."
                )

            # Validate its source reference.
            source_id = indicator.get("source_id")

            if (
                not isinstance(source_id, str)
                or source_id not in source_ids
            ):
                raise ValueError(
                    f"Unknown source '{source_id}' "
                    f"in category '{category}'."
                )

            # Validate signal strength without assuming its type.
            signal_strength = indicator.get("signal_strength")

            if (
                not isinstance(signal_strength, str)
                or signal_strength not in VALID_SIGNAL_STRENGTHS
            ):
                raise ValueError(
                    f"Invalid signal strength for '{phrase}': "
                    f"{signal_strength}"
                )

            # Validate the optional unique indicator identifier.
            indicator_id = indicator.get("indicator_id")

            if indicator_id is not None:

                if (
                    not isinstance(indicator_id, str)
                    or not indicator_id.strip()
                ):
                    raise ValueError(
                        f"Invalid indicator_id for phrase '{phrase}'."
                    )

                if indicator_id in indicator_ids:
                    raise ValueError(
                        f"Duplicate indicator ID: {indicator_id}"
                    )

                indicator_ids.add(indicator_id)

            # Validate the optional indicator description.
            indicator_description = indicator.get("description")

            if indicator_description is not None and (
                not isinstance(indicator_description, str)
                or not indicator_description.strip()
            ):
                raise ValueError(
                    f"Invalid description for indicator '{phrase}'."
                )

            # Validate the enabled flag.
            # If omitted, the indicator is considered enabled.
            enabled = indicator.get("enabled", True)

            if not isinstance(enabled, bool):
                raise ValueError(
                    f"The enabled field for '{phrase}' must be boolean."
                )

            # Validate optional tags.
            tags = indicator.get("tags", [])

            if not isinstance(tags, list):
                raise ValueError(
                    f"Tags for indicator '{phrase}' must be a list."
                )

            if any(
                not isinstance(tag, str) or not tag.strip()
                for tag in tags
            ):
                raise ValueError(
                    f"Every tag for indicator '{phrase}' "
                    "must be a non-empty string."
                )

    return database


def get_indicators(
    category: str | None = None,
    database: dict[str, Any] | None = None,
    enabled_only: bool = True,
) -> list[dict[str, Any]]:
    """
    Retrieve indicators, optionally filtered by category.

    By default, disabled indicators are excluded.

    Each returned indicator preserves its original metadata
    and includes its category and registered source details.

    Args:
        category: Optional category name.
        database: Previously loaded database.
        enabled_only: Whether to exclude disabled indicators.

    Returns:
        A list of enriched indicator dictionaries.
    """

    # Validate the filtering option.
    if not isinstance(enabled_only, bool):
        raise ValueError("enabled_only must be a boolean.")

    # Load the database when one was not supplied.
    if database is None:
        database = load_keyword_database()

    # Build a lookup table for efficient source attribution.
    source_lookup = {
        source["source_id"]: source
        for source in database["sources"]
    }

    # Select either one category or all available categories.
    if category is not None:

        if category not in database["categories"]:
            raise ValueError(
                f"Unknown keyword category: {category}"
            )

        selected_categories = {
            category: database["categories"][category]
        }

    else:
        selected_categories = database["categories"]

    results = []

    # Collect indicators and enrich them with their metadata.
    for category_name, indicators in selected_categories.items():

        for indicator in indicators:

            # Treat missing enabled fields as True for compatibility.
            is_enabled = indicator.get("enabled", True)

            # Skip disabled indicators when enabled_only is True.
            if enabled_only and not is_enabled:
                continue

            source_id = indicator["source_id"]

            # Preserve all original fields, including indicator IDs,
            # descriptions, signal strength, and tags.
            enriched_indicator = {
                **indicator,
                "category": category_name,
                "source": source_lookup[source_id],
            }

            results.append(enriched_indicator)

    return results


def find_duplicate_indicators(
    database: dict[str, Any] | None = None,
) -> dict[str, list[str]]:
    """
    Identify duplicate phrases across categories.

    Duplicate matching ignores capitalization and repeated whitespace.

    Returns:
        A dictionary mapping normalized phrases to their categories.
    """

    # Load the database when one was not supplied.
    if database is None:
        database = load_keyword_database()

    phrase_categories: dict[str, list[str]] = {}

    # Inspect every indicator in every category.
    for category, indicators in database["categories"].items():

        for indicator in indicators:

            # Normalize phrases to make duplicate comparison consistent.
            normalized_phrase = " ".join(
                indicator["phrase"].casefold().split()
            )

            phrase_categories.setdefault(
                normalized_phrase, []
            ).append(category)

    # Return only phrases appearing more than once.
    return {
        phrase: categories
        for phrase, categories in phrase_categories.items()
        if len(categories) > 1
    }


def get_database_summary(
    database: dict[str, Any] | None = None,
) -> dict[str, int]:
    """
    Return statistics about the keyword intelligence database.

    Includes total, enabled, and disabled indicator counts.
    """

    # Load the database when one was not supplied.
    if database is None:
        database = load_keyword_database()

    # Count indicators across every category.
    all_indicators = [
        indicator
        for indicators in database["categories"].values()
        for indicator in indicators
    ]

    # Count enabled indicators. Missing enabled fields default to True.
    enabled_count = sum(
        indicator.get("enabled", True)
        for indicator in all_indicators
    )

    total_count = len(all_indicators)

    return {
        "source_count": len(database["sources"]),
        "category_count": len(database["categories"]),
        "indicator_count": total_count,
        "enabled_indicator_count": enabled_count,
        "disabled_indicator_count": total_count - enabled_count,
    }
