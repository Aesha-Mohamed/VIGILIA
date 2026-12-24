
"""
Threat Feed Manager

Responsible for loading and validating threat feed configurations.

Downloading, parsing, and updating feeds will be implemented
in subsequent steps.
"""

import json
import requests
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


# Locate the feed configuration relative to the project directory.
CONFIG_PATH = (
    Path(__file__).resolve().parent.parent
    / "datasets"
    / "threat_feeds.json"
)


# Supported feed indicator types.
SUPPORTED_FEED_TYPES = {
    "url",
    "domain",
    "ip",
    "mixed",
    "stix",
}


# Supported feed formats.
SUPPORTED_FEED_FORMATS = {
    "text",
    "json_api",
    "taxii_21",
}


def load_feed_config(
    file_path: str | Path = CONFIG_PATH
) -> dict[str, Any]:
    """
    Load and validate the threat feed configuration.

    Returns:
        The validated configuration dictionary.

    Raises:
        FileNotFoundError: Configuration file does not exist.
        ValueError: Configuration contains invalid data.
    """

    file_path = Path(file_path)

    if not file_path.is_file():
        raise FileNotFoundError(
            f"Threat feed configuration not found: {file_path}"
        )

    # Read and parse the JSON configuration.
    try:
        config = json.loads(
            file_path.read_text(encoding="utf-8")
        )

    except json.JSONDecodeError as error:
        raise ValueError(
            f"Invalid threat feed configuration JSON: {error}"
        ) from error

    except UnicodeDecodeError as error:
        raise ValueError(
            "Threat feed configuration must use UTF-8."
        ) from error

    # Validate the top-level structure.
    if not isinstance(config, dict):
        raise ValueError(
            "Threat feed configuration must be a JSON object."
        )

    if config.get("schema_version") != 1:
        raise ValueError(
            "Unsupported or missing feed configuration schema version."
        )

    feeds = config.get("feeds")

    if not isinstance(feeds, list):
        raise ValueError(
            "The feeds field must be a list."
        )

    # Feed IDs must be unique.
    seen_ids = set()

    for index, feed in enumerate(feeds):

        if not isinstance(feed, dict):
            raise ValueError(
                f"Feed entry {index} must be a JSON object."
            )

        # Validate the feed ID.
        feed_id = feed.get("id")

        if not isinstance(feed_id, str) or not feed_id.strip():
            raise ValueError(
                f"Feed entry {index} has an invalid ID."
            )

        if feed_id in seen_ids:
            raise ValueError(
                f"Duplicate feed ID: {feed_id}"
            )

        seen_ids.add(feed_id)

        # Validate the feed name.
        name = feed.get("name")

        if not isinstance(name, str) or not name.strip():
            raise ValueError(
                f"Feed {feed_id} has an invalid name."
            )

        # Validate the enabled flag.
        if not isinstance(feed.get("enabled"), bool):
            raise ValueError(
                f"Feed {feed_id} must have a boolean enabled value."
            )

        # Validate the indicator type.
        if feed.get("type") not in SUPPORTED_FEED_TYPES:
            raise ValueError(
                f"Feed {feed_id} has an unsupported indicator type."
            )

        # Validate the feed format.
        if feed.get("format") not in SUPPORTED_FEED_FORMATS:
            raise ValueError(
                f"Feed {feed_id} has an unsupported format."
            )

        # Validate the feed URL.
        url = feed.get("url")

        if not isinstance(url, str) or not url.strip():
            raise ValueError(
                f"Feed {feed_id} has an invalid URL."
            )

        parsed_url = urlsplit(url)

        if (
            parsed_url.scheme != "https"
            or not parsed_url.hostname
            or parsed_url.username is not None
            or parsed_url.password is not None
        ):
            raise ValueError(
                f"Feed {feed_id} must use a valid HTTPS URL."
            )

        # Validate the update interval.
        interval = feed.get("update_interval_minutes")

        # bool is a subclass of int in Python, so reject it explicitly.
        if (
            isinstance(interval, bool)
            or not isinstance(interval, int)
            or interval <= 0
        ):
            raise ValueError(
                f"Feed {feed_id} must have a positive integer "
                "update interval."
            )

    return config


def get_enabled_feeds(
    config: dict[str, Any] | None = None
) -> list[dict[str, Any]]:
    """
    Return only the enabled feeds.

    If no configuration is provided, load it from disk.
    """

    if config is None:
        config = load_feed_config()

    return [
        feed
        for feed in config["feeds"]
        if feed["enabled"]
    ]


def get_feed_by_id(
    feed_id: str,
    config: dict[str, Any] | None = None
) -> dict[str, Any] | None:
    """
    Find a feed by its unique ID.

    Returns None if the feed does not exist.
    """

    if config is None:
        config = load_feed_config()

    for feed in config["feeds"]:
        if feed["id"] == feed_id:
            return feed

    return None
#======================================
'''
- Download a configured text feed over HTTPS.
- Use a timeout.
- Check the HTTP response and content type.
- Limit the maximum download size.
- Reject empty responses and HTML error pages.
- Return the downloaded content without executing or opening any indicators.
'''

def download_text_feed(
    feed: dict[str, Any],
    timeout: int = 20,
    max_bytes: int = 50 * 1024 * 1024
) -> dict[str, Any]:
    """
    Download a plain-text threat intelligence feed safely.

    The function downloads the feed as text only.
    It never visits or executes URLs contained inside the feed.

    Args:
        feed: Feed configuration dictionary.
        timeout: Maximum time to wait for the server.
        max_bytes: Maximum permitted download size (10 MB by default).

    Returns:
        Download metadata and the feed content.

    Raises:
        ValueError: If the feed configuration or response is invalid.
        requests.RequestException: If the HTTP request fails.
    """

    # Only text feeds are supported by this downloader.
    if feed.get("format") != "text":
        raise ValueError(
            "This downloader only supports plain-text feeds."
        )

    # Verify that the configured feed URL uses HTTPS.
    parsed_url = urlsplit(feed.get("url", ""))

    if (
        parsed_url.scheme != "https"
        or not parsed_url.hostname
        or parsed_url.username is not None
        or parsed_url.password is not None
    ):
        raise ValueError("Feed URL must be a valid HTTPS URL.")

    # Prepare a recognizable user agent for the feed request.
    headers = {
        "User-Agent": "PhishingDetectionSystem/1.0"
    }

    # Start the HTTP request without downloading the entire response at once.
    response = requests.get(
        feed["url"],
        headers=headers,
        timeout=timeout,
        stream=True
    )

    try:
        # Reject unsuccessful HTTP responses.
        response.raise_for_status()

        # Read the response content type.
        content_type = response.headers.get(
            "Content-Type", ""
        ).lower()

        # Accept common plain-text response types.
        if not (
            content_type.startswith("text/plain")
            or content_type.startswith("application/octet-stream")
        ):
            raise ValueError(
                f"Unexpected feed content type: {content_type}"
            )

        # Download the response in chunks to enforce the size limit.
        downloaded_chunks = []
        total_bytes = 0

        for chunk in response.iter_content(chunk_size=8192):

            # Ignore empty chunks.
            if not chunk:
                continue

            total_bytes += len(chunk)

            # Stop downloading if the response exceeds the configured limit.
            if total_bytes > max_bytes:
                raise ValueError(
                    f"Feed exceeds the maximum size of {max_bytes} bytes."
                )

            downloaded_chunks.append(chunk)

        # Decode the downloaded bytes as UTF-8.
        content = b"".join(downloaded_chunks).decode("utf-8-sig")

        # Reject empty feeds.
        if not content.strip():
            raise ValueError("Downloaded feed is empty.")

        # Reject HTML error pages returned with an incorrect content type.
        beginning = content.lstrip().lower()

        if (
            beginning.startswith("<!doctype html")
            or beginning.startswith("<html")
        ):
            raise ValueError(
                "The server returned an HTML page instead of a feed."
            )

        # Return the content and useful download metadata.
        return {
            "feed_id": feed["id"],
            "content": content,
            "bytes_downloaded": total_bytes,
            "content_type": content_type,
            "final_url": response.url
        }

    finally:
        # Always close the response, including when validation fails.
        response.close()
#===================================


def download_taxii21_objects(
    feed: dict[str, Any],
    timeout: int = 30,
    max_bytes: int = 50 * 1024 * 1024,
    max_pages: int = 1000
) -> dict[str, Any]:
    """
    Download STIX objects from a TAXII 2.1 collection.

    Supports TAXII pagination through the 'next' token.

    Safety measures:
        - HTTPS URLs only.
        - TAXII 2.1 Accept header.
        - Request timeout.
        - Maximum total download size.
        - Maximum number of pages.
        - Repeated pagination tokens are rejected.
        - HTTP redirects are not followed.

    This function downloads TAXII data only.
    It never visits or resolves any indicators inside STIX objects.
    """

    # Ensure that this downloader is used only for TAXII 2.1 feeds.
    if feed.get("format") != "taxii_21":
        raise ValueError(
            "This downloader only supports TAXII 2.1 feeds."
        )

    # Validate the configured collection URL.
    collection_url = feed.get("url", "")
    parsed_url = urlsplit(collection_url)

    if (
        parsed_url.scheme != "https"
        or not parsed_url.hostname
        or parsed_url.username is not None
        or parsed_url.password is not None
    ):
        raise ValueError(
            "TAXII collection URL must be a valid HTTPS URL."
        )

    # Prepare headers required for a TAXII 2.1 request.
    headers = {
        "Accept": "application/taxii+json;version=2.1",
        "User-Agent": "PhishingDetectionSystem/1.0"
    }

    # Store all downloaded STIX objects.
    all_objects = []

    # Track pagination tokens to prevent infinite request loops.
    seen_tokens = set()

    # Track the total number of downloaded bytes.
    total_bytes = 0

    # Count the number of successfully processed pages.
    pages_downloaded = 0

    # The first request does not require a pagination token.
    next_token = None

    # Continue until the server reports that no more pages exist.
    while True:

        # Enforce the maximum number of pages.
        if pages_downloaded >= max_pages:
            raise ValueError(
                "TAXII feed exceeded the maximum number of pages."
            )

        # Send the next token only when requesting a subsequent page.
        params = {}

        if next_token is not None:
            params["next"] = next_token

        # Request the current TAXII page.
        response = requests.get(
            collection_url,
            headers=headers,
            params=params,
            timeout=timeout,
            stream=True,
            allow_redirects=False
        )

        try:
            # Reject unsuccessful HTTP responses.
            response.raise_for_status()

            # Verify that the server returned a TAXII JSON response.
            content_type = response.headers.get(
                "Content-Type", ""
            ).lower()

            if not content_type.startswith("application/taxii+json"):
                raise ValueError(
                    f"Unexpected TAXII content type: {content_type}"
                )

            # Download the response while enforcing the total size limit.
            response_chunks = []
            page_bytes = 0

            for chunk in response.iter_content(chunk_size=8192):

                # Ignore empty chunks.
                if not chunk:
                    continue

                page_bytes += len(chunk)
                total_bytes += len(chunk)

                # Stop if the total download exceeds the configured limit.
                if total_bytes > max_bytes:
                    raise ValueError(
                        "TAXII feed exceeded the maximum download size."
                    )

                response_chunks.append(chunk)

            # Decode the response as JSON.
            try:
                page_data = json.loads(
                    b"".join(response_chunks).decode("utf-8-sig")
                )

            except (json.JSONDecodeError, UnicodeDecodeError) as error:
                raise ValueError(
                    "TAXII server returned invalid JSON."
                ) from error

        finally:
            # Always close the HTTP response.
            response.close()

        # Verify the TAXII response envelope.
        if not isinstance(page_data, dict):
            raise ValueError(
                "TAXII response must be a JSON object."
            )

        objects = page_data.get("objects")
        more = page_data.get("more", False)
        returned_token = page_data.get("next")

        # Validate the objects collection.
        if not isinstance(objects, list):
            raise ValueError(
                "TAXII response does not contain a valid objects list."
            )

        # Validate the pagination flag.
        if not isinstance(more, bool):
            raise ValueError(
                "TAXII response contains an invalid 'more' value."
            )

        # Collect the STIX objects from this page.
        all_objects.extend(objects)

        # Count the successfully downloaded page.
        pages_downloaded += 1

        # Stop when the server confirms that no more pages exist.
        if not more:
            break

        # A next token is required to continue pagination.
        if not isinstance(returned_token, str) or not returned_token:
            raise ValueError(
                "TAXII server reports more pages but provides no next token."
            )

        # Reject repeated tokens to prevent an infinite pagination loop.
        if returned_token in seen_tokens:
            raise ValueError(
                "TAXII server returned a repeated pagination token."
            )

        seen_tokens.add(returned_token)

        # Use the returned token for the next collection request.
        next_token = returned_token

    # Return the complete collection response and download statistics.
    return {
        "feed_id": feed["id"],
        "objects": all_objects,
        "objects_downloaded": len(all_objects),
        "pages_downloaded": pages_downloaded,
        "bytes_downloaded": total_bytes
    }
