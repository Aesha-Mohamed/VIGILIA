# Import the function we want to test.
from src.url_analyzer import analyze_domain_age, extract_registered_domain, normalize_url
import socket


def test_normalize_uppercase_scheme_and_domain():
    """The scheme and hostname should be lowercase."""

    result = normalize_url("HTTPS://Example.COM/login")

    assert result == "https://example.com/login"


def test_normalize_removes_whitespace():
    """Whitespace around the URL should be removed."""

    result = normalize_url("  https://example.com/login  ")

    assert result == "https://example.com/login"


def test_normalize_removes_default_https_port():
    """The default HTTPS port (443) should be removed."""

    result = normalize_url("https://example.com:443/login")

    assert result == "https://example.com/login"


def test_normalize_removes_default_http_port():
    """The default HTTP port (80) should be removed."""

    result = normalize_url("http://example.com:80/login")

    assert result == "http://example.com/login"


def test_normalize_decodes_html_entities():
    """HTML entities should be decoded before URL parsing."""

    result = normalize_url("https://example.com/page?a=1&amp;b=2")

    assert result == "https://example.com/page?a=1&b=2"


def test_normalize_preserves_path_query_and_fragment():
    """Important URL components should not be discarded."""

    result = normalize_url(
        "https://example.com/login?next=home#section"
    )

    assert result == "https://example.com/login?next=home#section"


def test_normalize_rejects_empty_url():
    """An empty URL should return None."""

    assert normalize_url("") is None


def test_normalize_rejects_unsupported_scheme():
    """Non-HTTP protocols should be rejected."""

    assert normalize_url("ftp://example.com/file") is None


def test_normalize_rejects_missing_hostname():
    """A URL without a hostname should be rejected."""

    assert normalize_url("https:///login") is None


def test_normalize_rejects_invalid_port():
    """An invalid port should return None."""

    assert normalize_url("https://example.com:99999") is None


def test_normalize_rejects_non_string_input():
    """Non-string input should be rejected."""

    assert normalize_url(None) is None
#=======================================================

# Import the URL decoding function.
from src.url_analyzer import decode_url


def test_decode_percent_encoded_characters():
    """Encoded characters should be decoded."""

    result = decode_url("https://example.com/%6C%6F%67%69%6E")

    assert result == "https://example.com/login"


def test_decode_encoded_slash():
    """An encoded slash should be decoded."""

    result = decode_url("https://example.com/account%2Flogin")

    assert result == "https://example.com/account/login"


def test_decode_preserves_normal_characters():
    """Normal URL characters should remain unchanged."""

    result = decode_url("https://example.com/login")

    assert result == "https://example.com/login"


def test_decode_empty_input():
    """Empty input should return None."""

    assert decode_url("") is None


def test_decode_non_string_input():
    """Non-string input should return None."""

    assert decode_url(None) is None
#=======================================================

# Import the feature extraction function.
from src.url_analyzer import extract_url_features


def test_extract_basic_url_features():
    """Basic URL characteristics should be extracted."""

    result = extract_url_features(
        "https://example.com/login"
    )

    assert result["url_length"] == len(
        "https://example.com/login"
    )
    assert result["hostname_length"] == len("example.com")
    assert result["path_length"] == len("/login")
    assert result["uses_https"] is True


def test_detect_ip_address():
    """An IP address used as a hostname should be detected."""

    result = extract_url_features("http://192.168.1.10/login")

    assert result["has_ip_address"] is True


def test_count_subdomains():
    """Subdomains should be counted."""

    result = extract_url_features(
        "https://mail.login.example.com"
    )

    assert result["num_subdomains"] == 2


def test_detect_suspicious_keywords():
    """Suspicious keywords should be identified."""

    result = extract_url_features(
        "https://example.com/account/verify"
    )

    assert result["has_suspicious_keywords"] is True
    assert "account" in result["suspicious_keywords_found"]
    assert "verify" in result["suspicious_keywords_found"]


def test_count_query_parameters():
    """Query parameters should be counted."""

    result = extract_url_features(
        "https://example.com/login?user=test&id=10"
    )

    assert result["num_query_parameters"] == 2


def test_detect_encoded_characters():
    """Percent-encoded characters should be counted."""

    result = extract_url_features(
        "https://example.com/%61ccount"
    )

    assert result["num_encoded_characters"] == 1


def test_detect_punycode():
    """Punycode hostnames should be detected."""

    result = extract_url_features(
        "https://xn--e1afmkfd.example/login"
    )

    assert result["has_punycode"] is True


def test_detect_at_symbol():
    """An at symbol anywhere in the URL should be detected."""

    result = extract_url_features(
        "https://example.com@malicious.test/login"
    )

    assert result["has_at_symbol"] is True


def test_detect_non_default_port():
    """A non-default port should be detected."""

    result = extract_url_features(
        "https://example.com:8080/login"
    )

    assert result["has_port"] is True


def test_reject_invalid_url():
    """URLs without a hostname should return None."""

    assert extract_url_features("https:///login") is None


def test_reject_non_string_input():
    """Non-string input should return None."""

    assert extract_url_features(None) is None
#=======================================================

# Import the suspicious URL pattern detector.
from src.url_analyzer import detect_suspicious_url_patterns


def test_detect_known_url_shortener():
    """Known URL shortening services should be detected."""

    result = detect_suspicious_url_patterns(
        "https://bit.ly/abc123"
    )

    assert result["is_shortened_url"] is True


def test_normal_domain_is_not_shortened():
    """A normal hostname should not be classified as a shortener."""

    result = detect_suspicious_url_patterns(
        "https://example.com/login"
    )

    assert result["is_shortened_url"] is False


def test_detect_excessive_subdomains():
    """More than three estimated subdomains should be flagged."""

    result = detect_suspicious_url_patterns(
        "https://a.b.c.d.example.com/login"
    )

    assert result["has_excessive_subdomains"] is True
    assert result["num_subdomains"] == 4


def test_normal_subdomains_are_not_excessive():
    """A small number of subdomains should not be flagged."""

    result = detect_suspicious_url_patterns(
        "https://mail.example.com/login"
    )

    assert result["has_excessive_subdomains"] is False


def test_detect_at_symbol_pattern():
    """The at symbol should be detected."""

    result = detect_suspicious_url_patterns(
        "https://example.com@malicious.test/login"
    )

    assert result["has_at_symbol"] is True


def test_detect_encoded_characters_pattern():
    """Percent encoding should be detected."""

    result = detect_suspicious_url_patterns(
        "https://example.com/%61ccount"
    )

    assert result["has_encoded_characters"] is True


def test_reject_invalid_pattern_input():
    """Invalid input should return None."""

    assert detect_suspicious_url_patterns(None) is None
#=======================================================

# Import the redirect analysis function.
from src.url_analyzer import analyze_redirect_chain


def test_analyze_url_without_redirects():
    """A URL without redirects should have a redirect count of zero."""

    result = analyze_redirect_chain(
        "https://example.com/login",
        []
    )

    assert result["has_redirects"] is False
    assert result["redirect_count"] == 0
    assert result["final_url"] == "https://example.com/login"


def test_analyze_single_redirect():
    """A single redirect should be identified."""

    result = analyze_redirect_chain(
        "https://short.example/abc",
        ["https://destination.example/login"]
    )

    assert result["has_redirects"] is True
    assert result["redirect_count"] == 1
    assert result["final_url"] == "https://destination.example/login"


def test_analyze_multiple_redirects():
    """Multiple redirects should be counted in order."""

    result = analyze_redirect_chain(
        "https://short.example/abc",
        [
            "https://redirect.example/page",
            "https://destination.example/login"
        ]
    )

    assert result["redirect_count"] == 2
    assert len(result["redirect_chain"]) == 3


def test_detect_hostname_changes():
    """Changes between hostnames should be recorded."""

    result = analyze_redirect_chain(
        "https://first.example/start",
        ["https://second.example/login"]
    )

    assert result["has_hostname_change"] is True
    assert result["hostname_changes"] == [
        {
            "from": "first.example",
            "to": "second.example"
        }
    ]


def test_same_hostname_redirect():
    """A redirect on the same hostname should not be a hostname change."""

    result = analyze_redirect_chain(
        "https://example.com/old",
        ["https://example.com/new"]
    )

    assert result["has_hostname_change"] is False
    assert result["hostname_changes"] == []


def test_detect_https_downgrade():
    """An HTTPS-to-HTTP transition should be detected."""

    result = analyze_redirect_chain(
        "https://example.com/start",
        ["http://destination.example/login"]
    )

    assert result["https_downgrade"] is True


def test_reject_invalid_initial_url():
    """An invalid initial URL should be rejected."""

    result = analyze_redirect_chain(
        "ftp://example.com/file",
        []
    )

    assert result is None


def test_reject_invalid_redirect_destination():
    """An invalid redirect destination should be rejected."""

    result = analyze_redirect_chain(
        "https://example.com/start",
        ["ftp://destination.example/file"]
    )

    assert result is None


def test_reject_invalid_redirect_list():
    """The redirect destinations must be supplied as a list."""

    result = analyze_redirect_chain(
        "https://example.com/start",
        "https://destination.example/login"
    )

    assert result is None
#=======================================================

# Import the destination safety validator.
from src.url_analyzer import is_safe_public_url


def test_reject_private_ipv4_address():
    """Private IPv4 destinations must be rejected."""

    assert is_safe_public_url("http://192.168.1.10") is False


def test_reject_loopback_address():
    """Loopback destinations must be rejected."""

    assert is_safe_public_url("http://127.0.0.1") is False


def test_reject_localhost():
    """Localhost must not be inspected."""

    assert is_safe_public_url("http://localhost") is False


def test_reject_unsupported_scheme():
    """Only HTTP and HTTPS are permitted."""

    assert is_safe_public_url("ftp://example.com") is False


def test_reject_embedded_credentials():
    """URLs containing embedded credentials must be rejected."""

    assert is_safe_public_url(
        "https://user:password@example.com"
    ) is False


def test_reject_non_standard_port():
    """Non-standard destination ports must be rejected."""

    assert is_safe_public_url(
        "https://example.com:8080"
    ) is False


def test_reject_empty_input():
    """Empty input must be rejected."""

    assert is_safe_public_url("") is False


def test_reject_invalid_input():
    """Non-string input must be rejected."""

    assert is_safe_public_url(None) is False


def test_accept_public_url(monkeypatch):
    """A hostname resolving to a public IP should pass the check."""

    # Simulate DNS resolution without making a real DNS request.
    fake_address_info = [
        (
            socket.AF_INET,
            socket.SOCK_STREAM,
            6,
            "",
            ("8.8.8.8", 443)
        )
    ]

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *args, **kwargs: fake_address_info
    )

    assert is_safe_public_url("https://example.com") is True
#=======================================================
# Used to simulate HTTP responses and sessions.
from unittest.mock import Mock

# Reuse the requests module loaded by the application module so HTTP mocks
# do not require a separate import in this test file.
import src.url_analyzer as url_analyzer
requests = url_analyzer.requests

# Import the automatic redirect discovery function.
from src.url_analyzer import discover_redirects


def setup_mock_session(monkeypatch, responses):
    """Replace the HTTP session with a sequence of fake responses."""

    # Create a fake session.
    fake_session = Mock()

    # Return the supplied responses in order.
    fake_session.get.side_effect = responses

    # Replace requests.Session with our fake session.
    monkeypatch.setattr(
        requests,
        "Session",
        lambda: fake_session
    )

    return fake_session


def make_mock_response(status_code, location=None):
    """Create a fake HTTP response."""

    response = Mock()
    response.status_code = status_code
    response.headers = {}

    if location is not None:
        response.headers["Location"] = location

    return response


def mock_public_url_validation(monkeypatch):
    """Simulate successful public URL validation."""

    monkeypatch.setattr(
        "src.url_analyzer.is_safe_public_url",
        lambda url: True
    )


def test_discover_no_redirects(monkeypatch):
    """A normal HTTP response should end discovery."""

    mock_public_url_validation(monkeypatch)

    response = make_mock_response(200)
    fake_session = setup_mock_session(monkeypatch, [response])

    result = discover_redirects("https://example.com")

    assert result["discovery_completed"] is True
    assert result["redirect_count"] == 0
    assert result["final_url"] == "https://example.com"
    fake_session.close.assert_called_once()


def test_discover_single_redirect(monkeypatch):
    """A single redirect should be discovered."""

    mock_public_url_validation(monkeypatch)

    responses = [
        make_mock_response(
            302,
            "https://destination.example/login"
        ),
        make_mock_response(200)
    ]

    setup_mock_session(monkeypatch, responses)

    result = discover_redirects("https://short.example/start")

    assert result["redirect_count"] == 1
    assert result["final_url"] == "https://destination.example/login"
    assert result["discovery_completed"] is True


def test_discover_relative_redirect(monkeypatch):
    """Relative Location headers should be resolved correctly."""

    mock_public_url_validation(monkeypatch)

    responses = [
        make_mock_response(302, "/login"),
        make_mock_response(200)
    ]

    setup_mock_session(monkeypatch, responses)

    result = discover_redirects("https://example.com/start")

    assert result["final_url"] == "https://example.com/login"


def test_discover_multiple_redirects(monkeypatch):
    """Multiple redirects should be discovered in order."""

    mock_public_url_validation(monkeypatch)

    responses = [
        make_mock_response(301, "https://second.example/page"),
        make_mock_response(302, "https://third.example/login"),
        make_mock_response(200)
    ]

    setup_mock_session(monkeypatch, responses)

    result = discover_redirects("https://first.example/start")

    assert result["redirect_count"] == 2
    assert len(result["redirect_chain"]) == 3
    assert result["discovery_completed"] is True


def test_reject_unsafe_redirect_destination(monkeypatch):
    """An unsafe redirect destination must not be requested."""

    def validate_url(url):
        return url == "https://example.com/start"

    monkeypatch.setattr(
        "src.url_analyzer.is_safe_public_url",
        validate_url
    )

    response = make_mock_response(
        302,
        "http://127.0.0.1/admin"
    )

    fake_session = setup_mock_session(monkeypatch, [response])

    result = discover_redirects("https://example.com/start")

    assert result["redirect_count"] == 0
    assert result["discovery_completed"] is False
    assert "safety validation" in result["error"]
    assert fake_session.get.call_count == 1


def test_detect_redirect_loop(monkeypatch):
    """A redirect back to an already visited URL must stop discovery."""

    mock_public_url_validation(monkeypatch)

    response = make_mock_response(
        302,
        "https://example.com/start"
    )

    fake_session = setup_mock_session(monkeypatch, [response])

    result = discover_redirects("https://example.com/start")

    assert result["redirect_count"] == 0
    assert result["discovery_completed"] is False
    assert "loop" in result["error"]
    assert fake_session.get.call_count == 1


def test_stop_at_maximum_redirect_limit(monkeypatch):
    """Discovery must stop when the redirect limit is reached."""

    mock_public_url_validation(monkeypatch)

    responses = [
        make_mock_response(302, "https://second.example/page"),
        make_mock_response(302, "https://third.example/page")
    ]

    fake_session = setup_mock_session(monkeypatch, responses)

    result = discover_redirects(
        "https://first.example/start",
        max_redirects=1
    )

    assert result["redirect_count"] == 1
    assert result["discovery_completed"] is False
    assert "limit" in result["error"]
    assert fake_session.get.call_count == 1


def test_handle_http_request_failure(monkeypatch):
    """HTTP request failures should be reported safely."""

    mock_public_url_validation(monkeypatch)

    fake_session = setup_mock_session(
        monkeypatch,
        [requests.Timeout()]
    )

    result = discover_redirects("https://example.com/start")

    assert result["discovery_completed"] is False
    assert "Timeout" in result["error"]
    fake_session.close.assert_called_once()


def test_reject_invalid_redirect_limit():
    """Invalid redirect limits should be rejected."""

    assert discover_redirects(
        "https://example.com",
        max_redirects=-1
    ) is None


def test_response_is_closed(monkeypatch):
    """HTTP responses should be closed after inspection."""

    mock_public_url_validation(monkeypatch)

    response = make_mock_response(200)

    setup_mock_session(monkeypatch, [response])

    discover_redirects("https://example.com")

    response.close.assert_called_once()
#=======================================================
# Used to create fixed dates for predictable domain-age tests.
from datetime import datetime, timezone

# Import the URL Analyzer module so we can mock its RDAP requests.
import src.url_analyzer as url_analyzer

class MockRDAPResponse:
    """Simulate an RDAP HTTP response without internet access."""

    def __init__(self, data):
        self.data = data
        self.closed = False

    def raise_for_status(self):
        """Simulate a successful HTTP response."""
        pass

    def json(self):
        """Return the simulated RDAP JSON data."""
        return self.data

    def close(self):
        """Record that the response was closed."""
        self.closed = True


def mock_rdap_data(creation_date):
    """Build a minimal RDAP response containing a registration event."""

    return {
        "events": [
            {
                "eventAction": "registration",
                "eventDate": creation_date
            }
        ]
    }
    
def test_extract_registered_domain():
    """Extract the registered domain from a normal URL."""

    result = extract_registered_domain(
        "https://login.google.com/account"
    )

    assert result == "google.com"


def test_extract_registered_domain_with_country_suffix():
    """Handle multi-part public suffixes such as co.uk."""

    result = extract_registered_domain(
        "https://mail.company.co.uk/login"
    )

    assert result == "company.co.uk"


def test_extract_registered_domain_rejects_ip():
    """An IP address must not be treated as a registered domain."""

    result = extract_registered_domain(
        "https://192.168.1.1/login"
    )

    assert result is None


def test_extract_registered_domain_rejects_invalid_url():
    """Reject URLs without a recognized registered domain."""

    assert extract_registered_domain("https://localhost") is None
    assert extract_registered_domain("invalid-url") is None
    assert extract_registered_domain("") is None
    
#=======================================================
def test_domain_age_very_new(monkeypatch):
    """Domains younger than 30 days should have high risk."""

    reference_date = datetime(
        2026, 12, 18, 10, 0, tzinfo=timezone.utc
    )

    fake_response = MockRDAPResponse(
        mock_rdap_data("2026-12-03T10:00:00Z")
    )

    monkeypatch.setattr(
        url_analyzer.requests,
        "get",
        lambda *args, **kwargs: fake_response
    )

    result = analyze_domain_age(
        "https://example.com",
        reference_date=reference_date
    )

    assert result["age_days"] == 15
    assert result["age_category"] == "very_new"
    assert result["risk_level"] == "high"
    assert result["status"] == "success"
    assert fake_response.closed is True


def test_domain_age_new(monkeypatch):
    """Domains aged 30–89 days should have medium risk."""

    fake_response = MockRDAPResponse(
        mock_rdap_data("2026-11-03T00:00:00Z")
    )

    monkeypatch.setattr(
        url_analyzer.requests,
        "get",
        lambda *args, **kwargs: fake_response
    )

    result = analyze_domain_age(
        "https://example.com",
        reference_date=datetime(
            2026, 12, 18, tzinfo=timezone.utc
        )
    )

    assert result["age_days"] == 45
    assert result["age_category"] == "new"
    assert result["risk_level"] == "medium"


def test_domain_age_recent(monkeypatch):
    """Domains aged 90–364 days should be informational."""

    fake_response = MockRDAPResponse(
        mock_rdap_data("2026-06-21T00:00:00Z")
    )

    monkeypatch.setattr(
        url_analyzer.requests,
        "get",
        lambda *args, **kwargs: fake_response
    )

    result = analyze_domain_age(
        "https://example.com",
        reference_date=datetime(
            2026, 12, 18, tzinfo=timezone.utc
        )
    )

    assert result["age_days"] == 180
    assert result["age_category"] == "recent"
    assert result["risk_level"] == "informational"


def test_domain_age_established(monkeypatch):
    """Domains aged at least 365 days should be established."""

    fake_response = MockRDAPResponse(
        mock_rdap_data("2025-11-13T00:00:00Z")
    )

    monkeypatch.setattr(
        url_analyzer.requests,
        "get",
        lambda *args, **kwargs: fake_response
    )

    result = analyze_domain_age(
        "https://example.com",
        reference_date=datetime(
            2026, 12, 18, tzinfo=timezone.utc
        )
    )

    assert result["age_days"] == 400
    assert result["age_category"] == "established"
    assert result["risk_level"] == "low"
    
def test_domain_age_missing_creation_date(monkeypatch):
    """Missing creation dates must produce an unknown result."""

    fake_response = MockRDAPResponse({"events": []})

    monkeypatch.setattr(
        url_analyzer.requests,
        "get",
        lambda *args, **kwargs: fake_response
    )

    result = analyze_domain_age(
        "https://example.com"
    )

    assert result["status"] == "unknown"
    assert result["age_days"] is None
    assert result["risk_level"] == "unknown"


def test_domain_age_network_error(monkeypatch):
    """Handle RDAP connection failures gracefully."""

    def simulate_network_error(*args, **kwargs):
        raise url_analyzer.requests.Timeout()

    monkeypatch.setattr(
        url_analyzer.requests,
        "get",
        simulate_network_error
    )

    result = analyze_domain_age(
        "https://example.com"
    )

    assert result["status"] == "unavailable"
    assert result["age_days"] is None
    assert result["risk_level"] == "unknown"


def test_domain_age_future_creation_date(monkeypatch):
    """Reject registration dates that are in the future."""

    fake_response = MockRDAPResponse(
        mock_rdap_data("2027-01-01T00:00:00Z")
    )

    monkeypatch.setattr(
        url_analyzer.requests,
        "get",
        lambda *args, **kwargs: fake_response
    )

    result = analyze_domain_age(
        "https://example.com",
        reference_date = datetime(
            2026, 12, 18, 10, 0, tzinfo=timezone.utc
        )
    )

    assert result["status"] == "unknown"
    assert result["age_days"] is None
#=======================================================

# ---------------------------------------------------------
# Lookalike Domain Detection Tests
# ---------------------------------------------------------

def test_detect_google_lookalike():
    """Detect a domain using zero instead of the letter 'o'."""

    result = url_analyzer.detect_lookalike_domain(
        "https://g00gle.com"
    )

    assert result["is_lookalike"] is True
    assert result["matched_brand"] == "Google"
    assert result["trusted_domain"] == "google.com"
    assert result["similarity"] == 1.0


def test_detect_paypal_lookalike():
    """Detect a domain using one instead of the letter 'l'."""

    result = url_analyzer.detect_lookalike_domain(
        "https://paypa1.com"
    )

    assert result["is_lookalike"] is True
    assert result["matched_brand"] == "PayPal"


def test_detect_microsoft_lookalike():
    """Detect the 'rn' substitution used to imitate the letter 'm'."""

    result = url_analyzer.detect_lookalike_domain(
        "https://rnicrosoft.com"
    )

    assert result["is_lookalike"] is True
    assert result["matched_brand"] == "Microsoft"


def test_legitimate_google_domain_is_not_lookalike():
    """An exact trusted domain must not be flagged."""

    result = url_analyzer.detect_lookalike_domain(
        "https://google.com"
    )

    assert result["is_lookalike"] is False
    assert result["reason"] == "exact_trusted_domain"


def test_legitimate_paypal_domain_is_not_lookalike():
    """An exact PayPal domain must not be flagged."""

    result = url_analyzer.detect_lookalike_domain(
        "https://paypal.com"
    )

    assert result["is_lookalike"] is False


def test_unrelated_domain_is_not_lookalike():
    """An unrelated domain should not match a trusted brand."""

    result = url_analyzer.detect_lookalike_domain(
        "https://mycompany.com"
    )

    assert result["is_lookalike"] is False


def test_google_subdomain_is_not_lookalike():
    """A legitimate subdomain of Google should not be flagged."""

    result = url_analyzer.detect_lookalike_domain(
        "https://mail.google.com"
    )

    assert result["is_lookalike"] is False


def test_google_brand_inside_another_domain_is_detected():
    """A brand name inside another registered domain is not trusted."""

    result = url_analyzer.detect_lookalike_domain(
        "https://google.com.evil.net"
    )

    assert result["is_lookalike"] is False


def test_invalid_url_returns_none():
    """Invalid URLs should return None."""

    result = url_analyzer.detect_lookalike_domain(
        "not-a-valid-url"
    )

    assert result is None


def test_invalid_similarity_threshold_returns_none():
    """Thresholds outside the valid range should be rejected."""

    result = url_analyzer.detect_lookalike_domain(
        "https://g00gle.com",
        similarity_threshold=1.5
    )

    assert result is None
#=======================================================

# ---------------------------------------------------------
# Damerau-Levenshtein Similarity Tests
# ---------------------------------------------------------

def test_similarity_identical_domains():
    """Identical domain labels should have a similarity of 1."""

    assert url_analyzer.calculate_domain_similarity(
        "google", "google"
    ) == 1.0


def test_similarity_detects_character_insertion():
    """An additional character should reduce similarity."""

    result = url_analyzer.calculate_domain_similarity(
        "gooogle", "google"
    )

    assert result < 1.0
    assert result > 0.8


def test_similarity_detects_character_deletion():
    """A missing character should reduce similarity."""

    result = url_analyzer.calculate_domain_similarity(
        "gogle", "google"
    )

    assert result < 1.0


def test_similarity_detects_character_substitution():
    """A replaced character should reduce similarity."""

    result = url_analyzer.calculate_domain_similarity(
        "gppgle", "google"
    )

    assert result < 1.0


def test_similarity_detects_adjacent_transposition():
    """Swapped adjacent characters should count as one edit."""

    result = url_analyzer.calculate_domain_similarity(
        "googel", "google"
    )

    assert result == 0.8333


def test_similarity_handles_empty_strings():
    """Empty strings should not cause division by zero."""

    assert url_analyzer.calculate_domain_similarity("", "") == 1.0
    assert url_analyzer.calculate_domain_similarity("google", "") == 0.0
#=======================================================

# ---------------------------------------------------------
# Configurable Trusted Domain Tests
# ---------------------------------------------------------

def test_custom_trusted_domain_is_detected():
    """The detector should recognize domains from a custom list."""

    custom_domains = {
        "ExampleBank": "examplebank.com"
    }

    result = url_analyzer.detect_lookalike_domain(
        "https://examp1ebank.com",
        trusted_domains=custom_domains
    )

    assert result["is_lookalike"] is True
    assert result["matched_brand"] == "ExampleBank"
    assert result["trusted_domain"] == "examplebank.com"


def test_custom_trusted_domain_exact_match():
    """An exact custom trusted domain should not be flagged."""

    result = url_analyzer.detect_lookalike_domain(
        "https://examplebank.com",
        trusted_domains={"ExampleBank": "examplebank.com"}
    )

    assert result["is_lookalike"] is False
    assert result["reason"] == "exact_trusted_domain"


def test_default_trusted_domains_are_preserved():
    """The default list should still detect known brands."""

    result = url_analyzer.detect_lookalike_domain(
        "https://g00gle.com"
    )

    assert result["is_lookalike"] is True
    assert result["matched_brand"] == "Google"


def test_empty_custom_trusted_domains_are_rejected():
    """An empty custom list should be rejected."""

    result = url_analyzer.detect_lookalike_domain(
        "https://g00gle.com",
        trusted_domains={}
    )

    assert result is None


def test_invalid_custom_trusted_domain_is_rejected():
    """Malformed trusted-domain entries should be rejected."""

    result = url_analyzer.detect_lookalike_domain(
        "https://g00gle.com",
        trusted_domains={"Google": "not a valid domain"}
    )

    assert result is None
#=======================================================

# ---------------------------------------------------------
# Unicode Homograph Detection Tests
# ---------------------------------------------------------

def test_normalize_cyrillic_a():
    """Cyrillic 'а' should normalize to Latin 'a'."""

    result = url_analyzer.normalize_domain_for_comparison("pаypal")

    assert result == "paypal"


def test_normalize_cyrillic_o():
    """Cyrillic 'о' should normalize to Latin 'o'."""

    result = url_analyzer.normalize_domain_for_comparison("gооgle")

    assert result == "google"


def test_normalize_greek_characters():
    """Common Greek confusables should normalize to Latin characters."""

    result = url_analyzer.normalize_domain_for_comparison("αmαzοn")

    assert result == "amazon"


def test_detect_cyrillic_paypal_lookalike():
    """A domain using Cyrillic 'а' should match PayPal."""

    result = url_analyzer.detect_lookalike_domain(
        "https://pаypal.com"
    )

    assert result["is_lookalike"] is True
    assert result["matched_brand"] == "PayPal"
    assert result["trusted_domain"] == "paypal.com"


def test_detect_cyrillic_google_lookalike():
    """A domain using Cyrillic 'о' should match Google."""

    result = url_analyzer.detect_lookalike_domain(
        "https://gооgle.com"
    )

    assert result["is_lookalike"] is True
    assert result["matched_brand"] == "Google"


def test_unicode_normalization_preserves_normal_domains():
    """Normal Latin domain names should remain unchanged."""

    result = url_analyzer.normalize_domain_for_comparison("google")

    assert result == "google"
#=======================================================

def test_root_path_has_zero_path_length():
    from src.url_analyzer import extract_url_features

    without_slash = extract_url_features("https://example.com")
    with_slash = extract_url_features("https://example.com/")

    assert without_slash["path_length"] == 0
    assert with_slash["path_length"] == 0


def test_non_root_path_length_is_preserved():
    from src.url_analyzer import extract_url_features

    result = extract_url_features("https://example.com/login")

    assert result["path_length"] == len("/login")