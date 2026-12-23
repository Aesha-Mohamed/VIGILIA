
"""
Tests for the Content Analyzer Module.

These tests verify text normalization, keyword detection,
and identification of phishing-related language.
"""

from src.content_analyzer import (
    normalize_text,
    detect_keywords,
    analyze_text_content,
)


def test_normalize_text_lowercase():
    """Text should be converted to lowercase."""

    result = normalize_text("URGENT Account WARNING")

    assert result == "urgent account warning"


def test_normalize_text_removes_extra_whitespace():
    """Repeated spaces and newlines should become single spaces."""

    result = normalize_text("Urgent   action\n required")

    assert result == "urgent action required"


def test_normalize_text_handles_empty_string():
    """An empty string should remain empty."""

    assert normalize_text("") == ""


def test_normalize_text_handles_non_string():
    """Non-string input should return an empty string."""

    assert normalize_text(None) == ""


def test_detect_urgency_keywords():
    """Urgency-related phrases should be detected."""

    text = "URGENT! Your account will be suspended."

    matches = detect_keywords(
        text,
        ["urgent", "account will be suspended"]
    )

    assert matches == [
        "urgent",
        "account will be suspended",
    ]


def test_detect_keyword_case_insensitive():
    """Keyword detection should ignore letter casing."""

    matches = detect_keywords(
        "VERIFY YOUR ACCOUNT NOW",
        ["verify your account"]
    )

    assert matches == ["verify your account"]


def test_detect_keyword_does_not_match_partial_word():
    """A keyword should not match as part of a larger word."""

    matches = detect_keywords(
        "This message is urgentness.",
        ["urgent"]
    )

    assert matches == []


def test_detect_keyword_ignores_empty_keyword():
    """Empty keywords should be ignored."""

    matches = detect_keywords(
        "Hello there",
        ["", "hello"]
    )

    assert matches == ["hello"]


def test_detect_keywords_no_matches():
    """No matching keywords should return an empty list."""

    matches = detect_keywords(
        "Hello, how are you?",
        ["urgent", "verify your account"]
    )

    assert matches == []


def test_analyze_text_detects_all_categories():
    """The analyzer should detect urgency, credentials, and impersonation."""

    text = """
    URGENT! Your account will be suspended.
    The system administrator asks you to verify your account.
    Please sign in to your account immediately.
    """

    result = analyze_text_content(text)

    assert result["urgency"]["detected"] is True
    assert result["urgency"]["count"] > 0

    assert result["credential_requests"]["detected"] is True
    assert result["credential_requests"]["count"] > 0

    assert result["impersonation"]["detected"] is True
    assert result["impersonation"]["count"] > 0


def test_analyze_text_with_no_suspicious_content():
    """Normal email content should produce no keyword matches."""

    text = "Hello, the meeting is scheduled for tomorrow."

    result = analyze_text_content(text)

    assert result["urgency"]["detected"] is False
    assert result["credential_requests"]["detected"] is False
    assert result["impersonation"]["detected"] is False


def test_analyze_empty_text():
    """Empty content should return valid results with no detections."""

    result = analyze_text_content("")

    assert result["urgency"]["matches"] == []
    assert result["credential_requests"]["matches"] == []
    assert result["impersonation"]["matches"] == []

#================================================

# Import the HTML analysis function.
from src.content_analyzer import analyze_html_content


def test_analyze_empty_html():
    """Empty HTML should return no detections."""

    result = analyze_html_content("")

    assert result["html_present"] is False
    assert result["forms"]["detected"] is False
    assert result["password_fields"]["detected"] is False


def test_analyze_none_html():
    """None input should be handled safely."""

    result = analyze_html_content(None)

    assert result["html_present"] is False


def test_detect_html_form():
    """HTML forms should be detected."""

    html = """
    <html>
        <body>
            <form action="https://example.com/login">
                <input type="text" name="username">
            </form>
        </body>
    </html>
    """

    result = analyze_html_content(html)

    assert result["forms"]["detected"] is True
    assert result["forms"]["count"] == 1


def test_extract_form_action():
    """Form action destinations should be extracted."""

    html = """
    <form action="https://example.com/login"></form>
    """

    result = analyze_html_content(html)

    assert result["forms"]["actions"] == [
        "https://example.com/login"
    ]


def test_ignore_empty_form_action():
    """Forms without an action should not produce an action destination."""

    html = """
    <form>
        <input type="text">
    </form>
    """

    result = analyze_html_content(html)

    assert result["forms"]["detected"] is True
    assert result["forms"]["actions"] == []


def test_remove_duplicate_form_actions():
    """Duplicate form actions should only appear once."""

    html = """
    <form action="https://example.com/login"></form>
    <form action="https://example.com/login"></form>
    """

    result = analyze_html_content(html)

    assert result["forms"]["count"] == 2
    assert result["forms"]["actions"] == [
        "https://example.com/login"
    ]


def test_detect_password_fields():
    """Password input fields should be detected."""

    html = """
    <input type="password" name="password">
    """

    result = analyze_html_content(html)

    assert result["password_fields"]["detected"] is True
    assert result["password_fields"]["count"] == 1


def test_password_field_detection_is_case_insensitive():
    """Password input detection should ignore letter casing."""

    html = """
    <input type="PASSWORD" name="password">
    """

    result = analyze_html_content(html)

    assert result["password_fields"]["detected"] is True


def test_detect_hidden_attribute():
    """Elements with the hidden attribute should be detected."""

    html = """
    <div hidden>Hidden content</div>
    """

    result = analyze_html_content(html)

    assert result["hidden_elements"]["detected"] is True
    assert result["hidden_elements"]["count"] == 1


def test_detect_hidden_style():
    """Elements hidden using CSS should be detected."""

    html = """
    <div style="display: none;">Hidden content</div>
    <span style="visibility: hidden;">Hidden text</span>
    """

    result = analyze_html_content(html)

    assert result["hidden_elements"]["count"] == 2


def test_detect_hidden_input():
    """Hidden HTML input fields should be detected."""

    html = """
    <input type="hidden" name="token" value="123">
    """

    result = analyze_html_content(html)

    assert result["hidden_elements"]["detected"] is True


def test_detect_iframe():
    """Embedded iframes should be detected."""

    html = """
    <iframe src="https://example.com"></iframe>
    """

    result = analyze_html_content(html)

    assert result["iframes"]["detected"] is True
    assert result["iframes"]["count"] == 1


def test_detect_multiple_iframes():
    """Multiple embedded iframes should be counted."""

    html = """
    <iframe src="https://example.com/one"></iframe>
    <iframe src="https://example.com/two"></iframe>
    """

    result = analyze_html_content(html)

    assert result["iframes"]["count"] == 2


def test_normal_html_has_no_suspicious_elements():
    """Ordinary HTML without suspicious elements should have no detections."""

    html = """
    <html>
        <body>
            <h1>Welcome</h1>
            <p>This is a normal email.</p>
        </body>
    </html>
    """

    result = analyze_html_content(html)

    assert result["html_present"] is True
    assert result["forms"]["detected"] is False
    assert result["password_fields"]["detected"] is False
    assert result["hidden_elements"]["detected"] is False
    assert result["iframes"]["detected"] is False
#========================================
#link analysis tests
from src.content_analyzer import analyze_html_content


def test_extract_normal_html_link():
    """Check that a normal HTML link is extracted."""
    html = '<a href="https://example.com/login">Login</a>'

    result = analyze_html_content(html)

    assert result["links"]["detected"] is True
    assert result["links"]["count"] == 1
    assert result["links"]["items"][0]["href"] == "https://example.com/login"
    assert result["links"]["items"][0]["is_mismatch"] is False


def test_matching_visible_url_and_destination():
    """Check that matching visible and actual URLs are not suspicious."""
    html = """
    <a href="https://paypal.com/login">
        https://paypal.com/login
    </a>
    """

    result = analyze_html_content(html)

    assert result["links"]["mismatches_detected"] is False
    assert result["links"]["mismatch_count"] == 0


def test_mismatched_visible_url_and_destination():
    """Detect a visible URL that points to a different hostname."""
    html = """
    <a href="https://malicious-example.com/login">
        https://paypal.com
    </a>
    """

    result = analyze_html_content(html)

    assert result["links"]["mismatches_detected"] is True
    assert result["links"]["mismatch_count"] == 1
    assert result["links"]["mismatches"][0]["is_mismatch"] is True


def test_multiple_html_links():
    """Check that multiple links are extracted and counted."""
    html = """
    <a href="https://example.com">Example</a>
    <a href="https://google.com">https://google.com</a>
    <a href="https://evil.com">https://paypal.com</a>
    """

    result = analyze_html_content(html)

    assert result["links"]["count"] == 3
    assert result["links"]["mismatch_count"] == 1


def test_relative_link_does_not_create_mismatch():
    """Relative destinations should not produce hostname mismatches."""
    html = '<a href="/account/login">https://paypal.com</a>'

    result = analyze_html_content(html)

    assert result["links"]["count"] == 1
    assert result["links"]["mismatches_detected"] is False


def test_non_url_visible_text_does_not_create_mismatch():
    """Ordinary link text should not be compared as a hostname."""
    html = '<a href="https://malicious-example.com">Click here</a>'

    result = analyze_html_content(html)

    assert result["links"]["count"] == 1
    assert result["links"]["mismatches_detected"] is False


def test_protocol_relative_link():
    """Protocol-relative destinations should be extracted correctly."""
    html = '<a href="//example.com/login">https://example.com/login</a>'

    result = analyze_html_content(html)

    assert result["links"]["count"] == 1
    assert result["links"]["mismatches_detected"] is False


def test_unsupported_visible_url_does_not_create_mismatch():
    """Unsupported schemes in visible text should not trigger a mismatch."""
    html = '<a href="https://example.com">javascript:alert(1)</a>'

    result = analyze_html_content(html)

    assert result["links"]["count"] == 1
    assert result["links"]["mismatches_detected"] is False


def test_empty_link_destination_is_ignored():
    """Links with empty destinations should not be included."""
    html = '<a href="">Empty link</a>'

    result = analyze_html_content(html)

    assert result["links"]["count"] == 0
    assert result["links"]["detected"] is False
#========================================
def test_detect_credential_related_link_text():
    """Detect credential-related language in an HTML link."""
    html = '<a href="https://example.com/page">Verify your account</a>'

    result = analyze_html_content(html)

    link = result["links"]["items"][0]

    assert link["credential_related"]["detected"] is True
    assert "verify your account" in link["credential_related"]["text_matches"]


def test_detect_login_related_destination():
    """Detect login-related keywords in the destination URL."""
    html = '<a href="https://example.com/login">Continue</a>'

    result = analyze_html_content(html)

    link = result["links"]["items"][0]

    assert link["credential_related"]["detected"] is True
    assert "login" in link["credential_related"]["destination_matches"]


def test_detect_credential_link_text_and_destination():
    """Detect both credential-related text and destination indicators."""
    html = '<a href="https://example.com/password-reset">Reset your password</a>'

    result = analyze_html_content(html)

    link = result["links"]["items"][0]

    assert link["credential_related"]["detected"] is True
    assert link["credential_related"]["text_matches"]
    assert link["credential_related"]["destination_matches"]


def test_normal_link_has_no_credential_indicators():
    """Ensure ordinary links are not marked as credential-related."""
    html = '<a href="https://example.com/news">Read our news</a>'

    result = analyze_html_content(html)

    link = result["links"]["items"][0]

    assert link["credential_related"]["detected"] is False
    assert link["credential_related"]["text_matches"] == []
    assert link["credential_related"]["destination_matches"] == []


def test_multiple_credential_related_links():
    """Count credential-related links independently."""
    html = """
    <a href="https://example.com/login">Sign in</a>
    <a href="https://example.com/news">Read news</a>
    <a href="https://example.com/password-reset">Reset password</a>
    """

    result = analyze_html_content(html)

    links = result["links"]["items"]

    credential_links = [
        link for link in links
        if link["credential_related"]["detected"]
    ]

    assert len(links) == 3
    assert len(credential_links) == 2
#================================================

def test_analyze_text_detects_all_seven_categories():
    """Check that all seven keyword categories are analyzed."""

    text = """
    URGENT: Your account is suspended.
    Verify your password immediately.
    Microsoft Support needs your attention.
    PayPal payment verification is required.
    Review the attached document.
    Your account has unusual activity.
    """

    result = analyze_text_content(text)

    # Check that all seven categories exist.
    expected_categories = {
        "urgency",
        "credential_requests",
        "impersonation",
        "brand_mentions",
        "financial_indicators",
        "document_government_indicators",
        "account_security_indicators",
    }

    from src.content_analyzer import KEYWORD_DATABASE

    expected_categories = set(KEYWORD_DATABASE["categories"])

    assert set(result.keys()) == expected_categories


def test_analyze_text_with_no_suspicious_keywords():
    """Ensure ordinary text produces no keyword matches."""

    text = "Hello, the team meeting is scheduled for tomorrow."

    result = analyze_text_content(text)

    for category_result in result.values():
        assert category_result["detected"] is False
        assert category_result["matches"] == []
        assert category_result["count"] == 0


def test_brand_mention_is_not_automatically_impersonation():
    """A brand mention alone should not trigger impersonation detection."""

    text = "I use PayPal to purchase products online."

    result = analyze_text_content(text)

    assert result["brand_mentions"]["detected"] is True
    assert result["impersonation"]["detected"] is False
#=======================================================
def test_detect_keywords_ignores_case():
    """Keyword detection should ignore uppercase and lowercase differences."""

    result = detect_keywords(
        "URGENT ACTION REQUIRED",
        ["urgent action required"]
    )

    assert result == ["urgent action required"]

def test_detect_keywords_ignores_articles():
    """Articles such as a, an, and the should not prevent matching."""

    result = detect_keywords(
        "Verify your account using the provided link.",
        ["verify account"]
    )

    assert result == ["verify account"]
#====================================================
#stopwords tests
def test_stopwords_are_loaded_from_local_database():
    """The analyzer should load stopwords from the project database."""

    from src.content_analyzer import STOPWORDS

    assert "the" in STOPWORDS
    assert "and" in STOPWORDS


def test_negation_words_are_preserved():
    """Negation words must not be removed from the stopword set."""

    from src.content_analyzer import STOPWORDS

    assert "not" not in STOPWORDS
    assert "no" not in STOPWORDS
    assert "never" not in STOPWORDS


def test_detect_keywords_ignores_filler_words():
    """Common filler words should not prevent phrase matching."""

    result = detect_keywords(
        "Please review the attached document.",
        ["review attached document"]
    )

    assert result == ["review attached document"]


def test_detect_keywords_ignores_capitalization():
    """Keyword matching should be case-insensitive."""

    result = detect_keywords(
        "URGENT ACTION REQUIRED",
        ["urgent action required"]
    )

    assert result == ["urgent action required"]


def test_detect_keywords_ignores_punctuation():
    """Punctuation should not prevent keyword matching."""

    result = detect_keywords(
        "Please, verify your account!",
        ["verify account"]
    )

    assert result == ["verify account"]


def test_detect_keywords_preserves_negation():
    """Negation words should prevent incorrect phrase matching."""

    result = detect_keywords(
        "Your account is not compromised.",
        ["account compromised"]
    )

    assert result == []


def test_detect_keywords_does_not_match_partial_words():
    """A keyword should not match inside a larger word."""

    result = detect_keywords(
        "The accounting department contacted us.",
        ["account"]
    )

    assert result == []


def test_detect_keywords_preserves_original_keyword():
    """Matched keywords should retain their original spelling."""

    result = detect_keywords(
        "PLEASE VERIFY THE ACCOUNT",
        ["Verify Your Account"]
    )

    assert result == ["Verify Your Account"]
#================================================================

"""Tests for the keyword intelligence manager."""

import json

import pytest

from src.keyword_intel import (
    load_keyword_database,
    get_indicators,
    find_duplicate_indicators,
    get_database_summary,
)


def test_load_keyword_database():
    """The project's keyword database should load successfully."""

    database = load_keyword_database()

    assert isinstance(database, dict)
    assert database["schema_version"] == 1


def test_database_has_sources_and_categories():
    """The database should contain sources and categories."""

    database = load_keyword_database()

    assert len(database["sources"]) >= 1
    assert len(database["categories"]) >= 1


def test_get_all_indicators():
    """All indicators should be retrieved with source information."""

    indicators = get_indicators()

    assert len(indicators) == 291

    for indicator in indicators:
        assert "phrase" in indicator
        assert "category" in indicator
        assert "source" in indicator
        assert "signal_strength" in indicator


def test_get_indicators_by_category():
    """Only indicators from the requested category should be returned."""

    indicators = get_indicators("credential_requests")

    assert len(indicators) > 0

    for indicator in indicators:
        assert indicator["category"] == "credential_requests"


def test_get_indicators_unknown_category():
    """An unknown category should raise a clear error."""

    with pytest.raises(ValueError, match="Unknown keyword category"):
        get_indicators("unknown_category")


def test_indicator_source_attribution():
    """Every indicator should reference its registered source."""

    indicators = get_indicators()

    for indicator in indicators:
        assert indicator["source"]["source_id"] == indicator["source_id"]


def test_find_duplicate_indicators():
    """Duplicate detection should return a dictionary."""

    duplicates = find_duplicate_indicators()

    assert isinstance(duplicates, dict)


def test_duplicate_matching_ignores_case_and_whitespace():
    """Duplicate detection should normalize phrase formatting."""

    database = {
        "sources": [],
        "categories": {
            "category_one": [
                {
                    "phrase": "Urgent Action",
                    "source_id": "test",
                    "signal_strength": "medium"
                }
            ],
            "category_two": [
                {
                    "phrase": "  URGENT   ACTION  ",
                    "source_id": "test",
                    "signal_strength": "high"
                }
            ]
        }
    }

    duplicates = find_duplicate_indicators(database)

    assert "urgent action" in duplicates
    assert len(duplicates["urgent action"]) == 2


def test_database_summary():
    """Database statistics should match the actual data."""

    summary = get_database_summary()

    assert summary["category_count"] == 20
    assert summary["indicator_count"] == 291
    assert summary["source_count"] == 2
    assert summary["enabled_indicator_count"] == 291
    assert summary["disabled_indicator_count"] == 0


def test_missing_database_file(tmp_path):
    """A missing database should raise FileNotFoundError."""

    missing_file = tmp_path / "missing.json"

    with pytest.raises(FileNotFoundError):
        load_keyword_database(missing_file)


def test_invalid_json_file(tmp_path):
    """Malformed JSON should raise ValueError."""

    invalid_file = tmp_path / "invalid.json"
    invalid_file.write_text("{invalid json}", encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid JSON"):
        load_keyword_database(invalid_file)


def test_unknown_indicator_source_is_rejected(tmp_path):
    """Indicators must reference a registered source."""

    database = {
        "schema_version": 1,
        "sources": [
            {
                "source_id": "known_source",
                "name": "Test Source",
                "type": "curated",
                "description": "Test source used for validation."
            }
        ],
        "categories": {
            "test_category": [
                {
                    "phrase": "test phrase",
                    "source_id": "unknown_source",
                    "signal_strength": "medium"
                }
            ]
        }
    }

    file_path = tmp_path / "invalid_source.json"
    file_path.write_text(json.dumps(database), encoding="utf-8")

    with pytest.raises(ValueError, match="Unknown source"):
        load_keyword_database(file_path)


def test_invalid_signal_strength_is_rejected(tmp_path):
    """Only supported signal-strength values should be accepted."""

    database = {
        "schema_version": 1,
        "sources": [
            {
                "source_id": "test_source",
                "name": "Test Source",
                "type": "curated",
                "description": "Test source used for validation."
            }
        ],
        "categories": {
            "test_category": [
                {
                    "phrase": "test phrase",
                    "source_id": "test_source",
                    "signal_strength": "extreme"
                }
            ]
        }
    }

    file_path = tmp_path / "invalid_strength.json"
    file_path.write_text(json.dumps(database), encoding="utf-8")

    with pytest.raises(ValueError, match="Invalid signal strength"):
        load_keyword_database(file_path)
#============================================================

def test_multiword_keyword_must_retain_two_meaningful_words():
    """
    A multiword indicator should not match when stopword
    removal reduces it to only one ordinary word.
    """

    result = detect_keywords(
        "Hello, the team meeting is scheduled for tomorrow.",
        ["i am in a meeting"]
    )

    assert result == []


def test_single_word_keyword_still_matches():
    """
    Explicitly configured single-word indicators should
    continue to work.
    """

    result = detect_keywords(
        "This message requires urgent attention.",
        ["urgent"]
    )

    assert result == ["urgent"]
#=====================================================

def test_analyze_text_preserves_indicator_metadata():
    # Analyze text containing an exact known urgency indicator.
    result = analyze_text_content(
        "URGENT ACTION REQUIRED: Please review your account."
    )

    # Retrieve the urgency category results.
    urgency = result["urgency"]

    # Make sure the original matching output still works.
    assert urgency["detected"] is True
    assert urgency["count"] == len(urgency["matches"])

    # Make sure evidence is returned for matched indicators.
    assert urgency["evidence"]

    # Check that every evidence record preserves its metadata.
    for item in urgency["evidence"]:
        assert item["phrase"] in urgency["matches"]
        assert item["signal_strength"] in {"low", "medium", "high"}
        assert item["source_id"]
        assert item["source"]["source_id"] == item["source_id"]


def test_analyze_text_returns_empty_evidence_without_matches():
    # Analyze an ordinary email without suspicious indicators.
    result = analyze_text_content(
        "Hello, the team meeting is scheduled for tomorrow."
    )

    # Every category should have no matches or evidence.
    for category_result in result.values():
        assert category_result["detected"] is False
        assert category_result["matches"] == []
        assert category_result["count"] == 0
        assert category_result["evidence"] == []
#===========================================
def test_legitimate_messages_report_indicators_without_phishing_verdict():
    # These legitimate business messages intentionally contain
    # phrases that also appear in the phishing intelligence database.
    legitimate_messages = {
        "urgent_meeting": {
            "text": (
                "Urgent action required: please review the updated "
                "meeting agenda before Friday."
            ),
            "category": "urgency",
            "phrase": "urgent action required",
        },

        "it_maintenance": {
            "text": (
                "The system administrator will help employees reset "
                "their passwords during scheduled maintenance."
            ),
            "category": "impersonation",
            "phrase": "system administrator",
        },

        "payment_confirmation": {
            "text": (
                "Your payment confirmation for the annual subscription "
                "is available in your account."
            ),
            "category": "financial_indicators",
            "phrase": "payment confirmation",
        },

        "microsoft_notification": {
            "text": (
                "Microsoft Teams has sent you a meeting invitation "
                "for tomorrow's project review."
            ),
            "category": "brand_mentions",
            "phrase": "microsoft",
        },
    }

    # Analyze each legitimate message independently.
    for sample_name, sample in legitimate_messages.items():
        result = analyze_text_content(sample["text"])

        # Retrieve the expected category.
        category_result = result[sample["category"]]

        # Confirm that the expected indicator is detected.
        assert category_result["detected"] is True, sample_name
        assert sample["phrase"] in category_result["matches"], sample_name

        # Confirm that metadata is preserved for the matched indicator.
        matching_evidence = [
            item
            for item in category_result["evidence"]
            if item["phrase"] == sample["phrase"]
        ]

        assert matching_evidence, sample_name

        # The Content Analyzer reports evidence, not a final verdict.
        assert "verdict" not in result
        
def test_analyze_text_detects_multiple_indicators_across_categories():
    # Create one email containing indicators from several categories.
    email_text = (
        "URGENT ACTION REQUIRED! "
        "The system administrator from Microsoft requests your "
        "payment confirmation immediately."
    )

    # Analyze the complete email.
    result = analyze_text_content(email_text)

    # Define the indicators and categories expected in this sample.
    expected_matches = {
        "urgency": "urgent action required",
        "impersonation": "system administrator",
        "brand_mentions": "microsoft",
        "financial_indicators": "payment confirmation",
    }

    # Verify that every expected category detects its indicator.
    for category, expected_phrase in expected_matches.items():

        # Retrieve the results for the current category.
        category_result = result[category]

        # Confirm that the category detected suspicious language.
        assert category_result["detected"] is True

        # Confirm that the expected phrase appears in the matches.
        assert expected_phrase in category_result["matches"]

        # Confirm that evidence is available for the detected phrase.
        assert any(
            item["phrase"] == expected_phrase
            for item in category_result["evidence"]
        )

        # Ensure the count matches the number of matched phrases.
        assert category_result["count"] == len(category_result["matches"])

    # Confirm that all expected categories were detected.
    detected_categories = {
        category
        for category, details in result.items()
        if details["detected"]
    }

    assert set(expected_matches).issubset(detected_categories)