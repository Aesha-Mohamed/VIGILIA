
"""
Content Analyzer Module

Analyzes email text and HTML content to identify suspicious
language and structural indicators commonly associated with
phishing attacks.

This module identifies evidence; it does not make the final
phishing verdict.
"""

import re
from pathlib import Path
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from .keyword_intel import load_keyword_database, get_indicators


# ============================================================
# CONFIGURATION AND DATABASE LOADING
# ============================================================

# Locate the project's local English stopwords database.
# The file is stored in the datasets folder at the project root.
STOPWORDS_PATH = (
    Path(__file__).resolve().parent.parent
    / "datasets"
    / "stopwords_en.txt"
)

# Preserve these words because they can change sentence meaning.
# Removing them could cause incorrect phishing detections.
NEGATION_WORDS = {
    "not",
    "no",
    "nor",
    "never",
    "neither",
    "nobody",
    "nothing",
    "nowhere",
    "hardly",
    "barely",
    "without",
}


def load_stopwords(file_path: Path = STOPWORDS_PATH) -> set[str]:
    """
    Load English stopwords from the local text file.

    Negation words are excluded from the returned set so that
    important sentence meaning is preserved.

    Args:
        file_path: Path to the local stopwords file.

    Returns:
        A set containing normalized English stopwords.

    Raises:
        FileNotFoundError: If the stopwords file does not exist.
    """

    # Make sure the stopwords database exists.
    if not file_path.exists():
        raise FileNotFoundError(
            f"Stopwords database not found: {file_path}"
        )

    # Read the words and normalize them to lowercase.
    words = {
        line.strip().lower()
        for line in file_path.read_text(
            encoding="utf-8"
        ).splitlines()
        if line.strip()
    }

    # Preserve negation words instead of filtering them.
    words.difference_update(NEGATION_WORDS)

    return words


# Load stopwords once when this module is imported.
# This avoids repeatedly reading the file during email analysis.
STOPWORDS = load_stopwords()


# URL path and query keywords that may indicate credential-related
# activity. These are investigation indicators, not proof of phishing.
CREDENTIAL_URL_KEYWORDS = [
    "login",
    "log-in",
    "signin",
    "sign-in",
    "password",
    "credential",
    "verification",
    "verify",
    "account-verification",
    "reset-password",
    "auth",
]


# Load and validate the keyword intelligence database once.
# This keeps keyword definitions separate from analyzer logic.
KEYWORD_DATABASE = load_keyword_database()



# Load all enabled indicators with their complete metadata.
# get_indicators() also adds the category and registered source details.
ALL_KEYWORD_INDICATORS = get_indicators(
    database=KEYWORD_DATABASE
)


# Group the full indicator records by category.
# This preserves descriptions, signal strengths, tags, and attribution.
KEYWORD_INDICATORS = {
    category: [
        indicator
        for indicator in ALL_KEYWORD_INDICATORS
        if indicator["category"] == category
    ]
    for category in KEYWORD_DATABASE["categories"]
}


# Keep the original list-of-strings structure for keyword matching.
# Existing code using KEYWORD_CATEGORIES will continue to work.
KEYWORD_CATEGORIES = {
    category: [
        indicator["phrase"]
        for indicator in indicators
    ]
    for category, indicators in KEYWORD_INDICATORS.items()
}



# Preserve the original category constants for compatibility
# with existing code and tests that may import them.

URGENCY_KEYWORDS = KEYWORD_CATEGORIES["urgency"]

CREDENTIAL_KEYWORDS = KEYWORD_CATEGORIES["credential_requests"]

IMPERSONATION_KEYWORDS = KEYWORD_CATEGORIES["impersonation"]

BRAND_KEYWORDS = KEYWORD_CATEGORIES["brand_mentions"]

FINANCIAL_KEYWORDS = KEYWORD_CATEGORIES["financial_indicators"]

DOCUMENT_GOVERNMENT_KEYWORDS = KEYWORD_CATEGORIES[
    "document_government_indicators"
]

ACCOUNT_SECURITY_KEYWORDS = KEYWORD_CATEGORIES[
    "account_security_indicators"
]


# ============================================================
# TEXT ANALYSIS
# ============================================================

def normalize_text(text: str) -> str:
    """
    Normalize text before checking it.

    Lowercasing makes detection case-insensitive.
    Replacing repeated whitespace makes phrase matching
    more reliable.

    Args:
        text: Original text.

    Returns:
        Normalized lowercase text.
    """

    # Return an empty string for invalid input.
    if not isinstance(text, str):
        return ""

    # Convert the text to lowercase.
    text = text.lower()

    # Replace multiple whitespace characters with one space.
    text = re.sub(r"\s+", " ", text)

    # Remove leading and trailing whitespace.
    return text.strip()



def detect_keywords(text: str, keywords: list[str]) -> list[str]:
    """
    Detect keyword phrases while ignoring common English stopwords.

    Matching is case-insensitive and punctuation-independent.
    Meaningful words must appear consecutively and in order
    after stopword filtering.

    Multiword indicators must retain at least two meaningful
    words after filtering. This prevents phrases such as
    'i am in a meeting' from becoming a match for just 'meeting'.

    Single-word indicators remain supported when explicitly
    configured in the keyword database.

    Args:
        text: Email text to analyze.
        keywords: List of keyword phrases to search for.

    Returns:
        A list containing the matched original keyword phrases.
    """

    # Convert the email text into lowercase word tokens.
    # Punctuation is excluded from the matching process.
    text_words = re.findall(
        r"[a-z0-9]+",
        normalize_text(text)
    )

    # Remove common stopwords while preserving negations.
    filtered_text_words = [
        word
        for word in text_words
        if word not in STOPWORDS
    ]

    # Store matched indicators using their original spelling.
    matches = []

    # Check each configured keyword phrase.
    for keyword in keywords:

        # Normalize the keyword and extract its word tokens.
        keyword_words = re.findall(
            r"[a-z0-9]+",
            normalize_text(keyword)
        )

        # Ignore empty or invalid keywords.
        if not keyword_words:
            continue

        # Remove stopwords from the configured keyword.
        filtered_keyword_words = [
            word
            for word in keyword_words
            if word not in STOPWORDS
        ]

        # Ignore keywords containing only stopwords.
        if not filtered_keyword_words:
            continue

        # A multiword indicator must retain at least two
        # meaningful words after stopword filtering.
        #
        # This prevents a long phrase from becoming an overly
        # broad single-word indicator.
        if (
            len(keyword_words) > 1
            and len(filtered_keyword_words) < 2
        ):
            continue

        # Determine the number of meaningful words to match.
        keyword_length = len(filtered_keyword_words)

        # Check every possible consecutive sequence in the email.
        for index in range(
            len(filtered_text_words) - keyword_length + 1
        ):

            # Extract a sequence with the same length as the keyword.
            text_sequence = filtered_text_words[
                index:index + keyword_length
            ]

            # Compare the meaningful words in the same order.
            if text_sequence == filtered_keyword_words:

                # Store the original indicator phrase.
                matches.append(keyword)

                # Avoid adding the same indicator more than once.
                break

    return matches



DISCLAIMER = re.compile(
    r"\b(?:will never|would never|never|will not|won't|do not|don't)\s+"
    r"(?:ask|request)\b(?:(?!\bbut\b)[^.!?,;\n])*", re.IGNORECASE)



def analyze_text_content(text: str) -> dict:
    """
    Analyze email text against every category in the
    centralized phishing keyword database.

    Each category returns:
        - detected: Whether any matching keyword was found.
        - matches: The matched keyword phrases.
        - count: Number of matched keywords.
        - evidence: Metadata for every matched indicator.

    These findings are indicators for further investigation,
    not a standalone phishing verdict.
    """
    
    # "We will never ask for your password" is a warning, not a request.
    if isinstance(text, str):
        text = DISCLAIMER.sub(" ", text)

    # Normalize the email text before analyzing it.
    normalized_text = normalize_text(text)

    # Store the analysis results for all categories.
    results = {}

    # Analyze the email against every configured category.
    for category, keywords in KEYWORD_CATEGORIES.items():

        # Find matching keyword phrases.
        matches = detect_keywords(
            normalized_text,
            keywords
        )

        # Retrieve the full metadata for each matched phrase.
        # This connects the detection result to its intelligence record.
        evidence = [
            dict(indicator)
            for indicator in KEYWORD_INDICATORS[category]
            if indicator["phrase"] in matches
        ]

        # Store the results using a consistent structure.
        results[category] = {
            "detected": bool(matches),
            "matches": matches,
            "count": len(matches),
            "evidence": evidence,
        }

    return results


# ============================================================
# HTML ANALYSIS
# ============================================================

def extract_url_hostname(url: str) -> str | None:
    """
    Extract a hostname from a valid HTTP or HTTPS URL.

    Supports:
        - URLs with HTTP/HTTPS schemes.
        - URLs without a scheme, such as www.example.com.
        - Protocol-relative URLs, such as //example.com/login.

    Returns None for ordinary text, relative paths,
    unsupported schemes, and invalid hostnames.

    Args:
        url: URL or URL-like string.

    Returns:
        Lowercase hostname or None if extraction fails.
    """

    # Reject invalid, empty, or non-string values.
    if not isinstance(url, str) or not url.strip():
        return None

    # Remove surrounding whitespace.
    url = url.strip()

    # Ordinary visible text containing spaces cannot be a URL.
    if any(character.isspace() for character in url):
        return None

    # Parse the URL.
    parsed = urlparse(url)

    # Handle URLs without an explicit scheme.
    if not parsed.scheme:
        if url.startswith("//"):
            parsed = urlparse(url)
        else:
            parsed = urlparse("//" + url)

    # Only allow HTTP and HTTPS schemes.
    if (
        parsed.scheme
        and parsed.scheme.lower() not in ("http", "https")
    ):
        return None

    # Extract the hostname.
    hostname = parsed.hostname

    if not hostname:
        return None

    # Reject invalid port values.
    try:
        parsed.port
    except ValueError:
        return None

    # Reject host-like words that are not recognizable domain names.
    if "." not in hostname and hostname.lower() != "localhost":
        return None

    return hostname.lower().rstrip(".")


def analyze_html_content(html: str) -> dict:
    """
    Analyze HTML email content and identify suspicious elements.

    Checks for:
        - HTML forms.
        - Password input fields.
        - Hidden elements.
        - Embedded iframes.
        - Form submission destinations.
        - Links and visible-text/destination hostname mismatches.
        - Credential-related link text and destinations.

    The function only parses HTML. It does not execute scripts,
    submit forms, or visit any URLs.

    Args:
        html: HTML email body.

    Returns:
        A dictionary containing HTML analysis evidence.
        The output structure remains consistent even when
        the HTML input is empty or invalid.
    """

    # Handle missing or invalid HTML input.
    if not isinstance(html, str) or not html.strip():
        return {
            "html_present": False,
            "forms": {
                "detected": False,
                "count": 0,
                "actions": [],
            },
            "password_fields": {
                "detected": False,
                "count": 0,
            },
            "hidden_elements": {
                "detected": False,
                "count": 0,
            },
            "iframes": {
                "detected": False,
                "count": 0,
            },
            "links": {
                "detected": False,
                "count": 0,
                "mismatches_detected": False,
                "mismatch_count": 0,
                "items": [],
                "mismatches": [],
            },
        }

    # Parse HTML without executing any scripts.
    soup = BeautifulSoup(html, "html.parser")

    # Find all HTML forms.
    forms = soup.find_all("form")

    # Find password input fields.
    password_fields = soup.find_all(
        "input",
        attrs={
            "type": lambda value: (
                value and value.lower() == "password"
            )
        }
    )

    # Identify elements hidden using common HTML techniques.
    hidden_elements = soup.find_all(
        lambda tag: (
            tag.has_attr("hidden")
            or (
                tag.has_attr("type")
                and tag.name == "input"
                and str(tag.get("type", "")).lower() == "hidden"
            )
            or (
                tag.has_attr("style")
                and any(
                    rule in str(
                        tag.get("style", "")
                    ).lower().replace(" ", "")
                    for rule in [
                        "display:none",
                        "visibility:hidden",
                    ]
                )
            )
        )
    )

    # Find embedded frames.
    iframes = soup.find_all("iframe")

    # Find all HTML anchor elements containing links.
    anchors = soup.find_all("a", href=True)

    # Store extracted links and possible mismatches.
    extracted_links = []
    mismatched_links = []

    # Analyze each anchor element.
    for anchor in anchors:

        # Extract the actual destination.
        href = anchor.get("href", "").strip()

        # Ignore empty destinations.
        if not href:
            continue

        # Extract the text displayed to the email recipient.
        visible_text = anchor.get_text(" ", strip=True)

        # Detect credential-related language in the visible link text.
        text_matches = detect_keywords(
            visible_text,
            CREDENTIAL_KEYWORDS
        )

        # Parse the destination to inspect its path and query.
        parsed_destination = urlparse(href)

        # Combine the path and query for keyword analysis.
        destination_text = (
            parsed_destination.path
            + " "
            + parsed_destination.query
        )

        # Detect login and credential-related URL patterns.
        destination_matches = detect_keywords(
            destination_text,
            CREDENTIAL_URL_KEYWORDS
        )

        # Determine whether this link is related to credential activity.
        credential_related = bool(
            text_matches or destination_matches
        )

        # Store the link information.
        link_info = {
            "href": href,
            "visible_text": visible_text,
            "is_mismatch": False,

            # Record credential-related indicators separately.
            "credential_related": {
                "detected": credential_related,
                "text_matches": text_matches,
                "destination_matches": destination_matches,
            },
        }

        # Extract the hostname from the actual destination.
        actual_hostname = extract_url_hostname(href)

        # Check whether the visible text looks like a URL.
        visible_hostname = extract_url_hostname(visible_text)

        # Compare hostnames when both are valid.
        if (
            actual_hostname
            and visible_hostname
            and actual_hostname != visible_hostname
        ):
            link_info["is_mismatch"] = True

            # Keep mismatched links separately for easier analysis.
            mismatched_links.append(link_info)

        # Store every extracted link.
        extracted_links.append(link_info)

    # Collect form action destinations as evidence.
    form_actions = []

    for form in forms:

        # Read the form's action attribute.
        action = form.get("action", "").strip()

        # Keep non-empty destinations without duplicates.
        if action and action not in form_actions:
            form_actions.append(action)

    # Return the HTML analysis results.
    return {
        "html_present": True,
        "forms": {
            "detected": bool(forms),
            "count": len(forms),
            "actions": form_actions,
        },
        "password_fields": {
            "detected": bool(password_fields),
            "count": len(password_fields),
        },
        "hidden_elements": {
            "detected": bool(hidden_elements),
            "count": len(hidden_elements),
        },
        "iframes": {
            "detected": bool(iframes),
            "count": len(iframes),
        },
        "links": {
            "detected": bool(extracted_links),
            "count": len(extracted_links),
            "mismatches_detected": bool(mismatched_links),
            "mismatch_count": len(mismatched_links),
            "items": extracted_links,
            "mismatches": mismatched_links,
        },
    }
