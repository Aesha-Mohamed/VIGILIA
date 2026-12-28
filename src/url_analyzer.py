# Import tools for parsing and rebuilding URLs.
from urllib.parse import urlsplit, urlunsplit

# Import HTML entity decoding.
import html


def normalize_url(url: str) -> str | None:
    """
    Normalize a URL into a consistent format.

    This function does not visit or connect to the URL.
    It only processes the URL as text.

    Returns:
        A normalized URL string, or None if the URL is invalid.
    """

    # Make sure the input is a string.
    if not isinstance(url, str):
        return None

    # Remove whitespace around the URL.
    url = url.strip()

    # Reject empty input.
    if not url:
        return None

    # Decode HTML entities such as &amp; into &.
    url = html.unescape(url)

    try:
        # Split the URL into scheme, domain, path, query, and fragment.
        parsed = urlsplit(url)

        # Only allow HTTP and HTTPS URLs.
        scheme = parsed.scheme.lower()

        if scheme not in ("http", "https"):
            return None

        # A URL must contain a hostname.
        hostname = parsed.hostname

        if not hostname:
            return None

        # Convert the hostname to lowercase.
        hostname = hostname.lower()

        # Read the port, if one exists.
        port = parsed.port

        # Remove the default port for the corresponding scheme.
        if (scheme == "http" and port == 80) or (
            scheme == "https" and port == 443
        ):
            port = None

        # Rebuild the network location.
        # Preserve user information if it exists; it may be suspicious.
        netloc = parsed.netloc

        if parsed.username is not None or parsed.password is not None:
            user_info = netloc.rsplit("@", 1)[0] + "@"
        else:
            user_info = ""

        # Add brackets back around IPv6 addresses when necessary.
        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"

        # Rebuild the port if it is not the default port.
        if port is not None:
            hostname = f"{hostname}:{port}"

        netloc = user_info + hostname

        # Rebuild the normalized URL.
        normalized = urlunsplit((
            scheme,
            netloc,
            parsed.path,
            parsed.query,
            parsed.fragment
        ))

        return normalized

    except ValueError:
        # Invalid ports or malformed URL components can raise ValueError.
        return None
#=======================================================
#URL Decoding
# Import URL decoding functionality.
from urllib.parse import unquote

def decode_url(url: str) -> str | None:
    """
    Decode percent-encoded characters in a URL.

    Example:
        %61 becomes a
        %2F becomes /

    This function only decodes the URL string.
    It does not visit or connect to the URL.
    """

    # Validate the input.
    if not isinstance(url, str):
        return None

    # Remove surrounding whitespace.
    url = url.strip()

    # Reject empty input.
    if not url:
        return None

    # Decode percent-encoded characters.
    decoded = unquote(url)

    return decoded
#=======================================================
#Lexical analysis:inspect URL length, domain structure, special characters, suspicious keywords, IP-based URLs, and other features
'''
examine:
- URL length.
- Number of dots and hyphens.
- Number of subdomains.
- Suspicious words such as login, verify, and password.
- Whether the URL uses HTTPS.
- Whether it contains an IP address instead of a domain name.
- Whether it contains an @ symbol.
- Whether it uses encoded characters.
'''
# Used to identify whether a hostname is an IP address.
import ipaddress

# Used for counting encoded characters.
import re

# Used to parse URL query parameters.
from urllib.parse import parse_qsl

def extract_url_features(url: str) -> dict | None:
    """
    Extract lexical features from a URL.

    These features describe the URL's structure.
    They do not independently determine whether a URL is malicious.

    Returns:
        A dictionary containing URL features, or None for invalid input.
    """

    # Make sure the input is a valid string.
    if not isinstance(url, str) or not url.strip():
        return None

    try:
        # Parse the URL into its individual components.
        parsed = urlsplit(url.strip())

        # Extract the hostname.
        hostname = parsed.hostname

        # Reject URLs without a hostname.
        if not hostname:
            return None

        # Convert the hostname to lowercase for consistent analysis.
        hostname = hostname.lower()

        # Check whether the hostname is an IPv4 or IPv6 address.
        try:
            ipaddress.ip_address(hostname)
            has_ip_address = True
        except ValueError:
            has_ip_address = False

        # Count hostname labels separated by dots.
        hostname_parts = hostname.split(".")

        # Estimate the number of subdomains.
        # This is a simple estimate, not a public-suffix-aware calculation.
        if has_ip_address:
            num_subdomains = 0
        else:
            num_subdomains = max(0, len(hostname_parts) - 2)

        # Define words that commonly appear in phishing URLs.
        suspicious_keywords = [
            "login",
            "verify",
            "verification",
            "account",
            "password",
            "secure",
            "update",
            "banking",
            "signin",
            "confirm",
        ]

        # Search for suspicious keywords in the complete URL.
        url_lower = url.lower()

        # Store the suspicious keywords that were found.
        found_keywords = [
            keyword
            for keyword in suspicious_keywords
            if keyword in url_lower
        ]

        # Count the query parameters.
        query_parameters = parse_qsl(
            parsed.query,
            keep_blank_values=True
        )

        # Count percent-encoded sequences such as %20 or %2F.
        encoded_characters = re.findall(
            r"%[0-9a-fA-F]{2}",
            url
        )

        # Check whether the URL contains a valid port.
        port = parsed.port

        # Treat an empty path and a root-only "/" path identically.
        # A root slash does not represent a meaningful path segment.
        path_length = 0 if parsed.path in ("", "/") else len(parsed.path)

        # Build the feature dictionary.
        features = {
            # General URL information.
            "url_length": len(url),
            "hostname_length": len(hostname),
            "path_length": path_length,
            "query_length": len(parsed.query),

            # Character counts.
            "num_dots": url.count("."),
            "num_hyphens": url.count("-"),
            "num_underscores": url.count("_"),
            "num_digits": sum(char.isdigit() for char in url),

            # Domain characteristics.
            "num_subdomains": num_subdomains,
            "has_ip_address": has_ip_address,
            "has_punycode": "xn--" in hostname,

            # URL structure indicators.
            "has_at_symbol": "@" in url,
            "has_port": port is not None,
            "has_fragment": bool(parsed.fragment),
            "uses_https": parsed.scheme.lower() == "https",

            # Encoded characters and query parameters.
            "num_encoded_characters": len(encoded_characters),
            "num_query_parameters": len(query_parameters),

            # Suspicious keyword indicators.
            "has_suspicious_keywords": bool(found_keywords),
            "suspicious_keywords_found": found_keywords,
        }

        return features

    except ValueError:
        # Handle malformed URL components, such as invalid ports.
        return None
#=====================================================
#suspicious URL pattern detection
'''
1. URL shortening services — such as bit.ly and tinyurl.com.
2. Excessive subdomains — for example, login.account.verify.example.com.
3. Suspicious hostname structure — such as a hostname containing @ or a misleading domain arrangement.
4. URL obfuscation — such as encoded characters and unusual hostname formats.
'''

def detect_suspicious_url_patterns(url: str) -> dict | None:
    """
    Detect suspicious URL patterns.

    This function identifies potential warning signs.
    It does not decide whether the URL is phishing.
    """

    # Validate the input.
    if not isinstance(url, str) or not url.strip():
        return None

    try:
        # Parse the URL.
        parsed = urlsplit(url.strip())

        # Extract the hostname.
        hostname = parsed.hostname

        if not hostname:
            return None

        # Normalize the hostname for comparison.
        hostname = hostname.lower()

        # Common URL shortening services.
        # This list can be expanded later.
        url_shorteners = {
            "bit.ly",
            "tinyurl.com",
            "t.co",
            "ow.ly",
            "is.gd",
            "buff.ly",
            "rebrand.ly",
            "cutt.ly",
        }

        # Check whether the hostname is a known shortening service.
        is_shortened = hostname in url_shorteners

        # Count hostname labels.
        hostname_parts = hostname.split(".")

        # Estimate the number of subdomains.
        num_subdomains = max(0, len(hostname_parts) - 2)

        # Flag URLs with more than three estimated subdomains.
        has_excessive_subdomains = num_subdomains > 3

        # Detect an @ symbol in the URL.
        # It can make the actual destination less obvious.
        has_at_symbol = "@" in url

        # Detect percent-encoded characters.
        has_encoded_characters = bool(
            re.search(r"%[0-9a-fA-F]{2}", url)
        )

        # Return the detected patterns.
        return {
            "is_shortened_url": is_shortened,
            "has_excessive_subdomains": has_excessive_subdomains,
            "num_subdomains": num_subdomains,
            "has_at_symbol": has_at_symbol,
            "has_encoded_characters": has_encoded_characters,
        }

    except ValueError:
        return None
#=====================================================
#Redirect Analysis
'''
We want to identify:
- Whether the URL redirects.
- How many redirects occur.
- The final destination.
- Whether the redirect chain contains suspicious destinations.
'''
'''
We'll give the function:
- The original URL.
- A list of URLs observed in subsequent redirects, in order.
'''
def analyze_redirect_chain(
    initial_url: str,
    redirect_urls: list
) -> dict | None:
    """
    Analyze an observed URL redirect chain.

    The function does not make HTTP requests.
    It only analyzes URLs supplied by the caller.

    Args:
        initial_url: The original URL.
        redirect_urls: Subsequent redirect destinations in order.

    Returns:
        A dictionary describing the redirect chain,
        or None if the input contains invalid URLs.
    """

    # Validate the initial URL.
    normalized_initial = normalize_url(initial_url)

    if normalized_initial is None:
        return None

    # Validate the redirect list.
    if not isinstance(redirect_urls, list):
        return None

    # Start the chain with the original URL.
    redirect_chain = [normalized_initial]

    # Normalize every observed redirect destination.
    for redirect_url in redirect_urls:

        normalized_redirect = normalize_url(redirect_url)

        # Reject the chain if any destination is invalid.
        if normalized_redirect is None:
            return None

        redirect_chain.append(normalized_redirect)

    # The number of redirects is the number of destinations
    # after the original URL.
    redirect_count = len(redirect_chain) - 1

    # Extract the hostname from every URL.
    hostnames = [
        urlsplit(url).hostname.lower()
        for url in redirect_chain
    ]

    # Identify changes in hostname between consecutive URLs.
    hostname_changes = []

    for index in range(1, len(hostnames)):

        previous_hostname = hostnames[index - 1]
        current_hostname = hostnames[index]

        if previous_hostname != current_hostname:
            hostname_changes.append({
                "from": previous_hostname,
                "to": current_hostname
            })

    # Check whether HTTPS was downgraded to HTTP
    # at any point in the redirect chain.
    https_downgrade = False

    for index in range(1, len(redirect_chain)):

        previous_scheme = urlsplit(
            redirect_chain[index - 1]
        ).scheme

        current_scheme = urlsplit(
            redirect_chain[index]
        ).scheme

        if previous_scheme == "https" and current_scheme == "http":
            https_downgrade = True

    # Return the redirect analysis results.
    return {
        "has_redirects": redirect_count > 0,
        "redirect_count": redirect_count,
        "redirect_chain": redirect_chain,
        "final_url": redirect_chain[-1],
        "hostname_changes": hostname_changes,
        "has_hostname_change": bool(hostname_changes),
        "https_downgrade": https_downgrade,
    }
#=====================================================
'''
validate destinations, reject private or non-public IP addresses, limit redirect hops, use timeouts, 
and avoid downloading response bodies.
'''
# Used to check whether an IP address is publicly routable.
import ipaddress
# Used to resolve domain names into IP addresses.
import socket
# Used to combine relative redirect locations with their base URL.
from urllib.parse import urljoin

def is_safe_public_url(url: str) -> bool:
    """
    Check whether a URL is suitable for public HTTP inspection.

    Rejects:
    - Invalid URLs.
    - Non-HTTP/HTTPS schemes.
    - URLs containing embedded credentials.
    - Non-standard ports.
    - Private, loopback, link-local, and other non-public IP addresses.

    This is a preliminary safety check, not a complete SSRF defense.
    """

    # Validate the input type.
    if not isinstance(url, str) or not url.strip():
        return False

    try:
        # Parse the URL.
        parsed = urlsplit(url.strip())

        # Only allow HTTP and HTTPS.
        if parsed.scheme.lower() not in ("http", "https"):
            return False

        # Reject URLs without a hostname.
        hostname = parsed.hostname

        if not hostname:
            return False

        # Reject embedded usernames or passwords.
        if parsed.username is not None or parsed.password is not None:
            return False

        # Read the port safely.
        port = parsed.port

        # Only allow standard HTTP and HTTPS ports.
        if parsed.scheme.lower() == "http":
            if port not in (None, 80):
                return False
            port = 80
        else:
            if port not in (None, 443):
                return False
            port = 443

        # Resolve the hostname into IP addresses.
        resolved_addresses = socket.getaddrinfo(
            hostname,
            port,
            type=socket.SOCK_STREAM
        )

        # Reject hostnames that do not resolve.
        if not resolved_addresses:
            return False

        # Inspect every resolved IP address.
        for address_info in resolved_addresses:

            ip_address = ipaddress.ip_address(
                address_info[4][0]
            )

            # Reject the URL if any address is not globally routable.
            if not ip_address.is_global:
                return False

        return True

    except (ValueError, OSError, socket.gaierror):
        # Reject malformed URLs and DNS resolution failures.
        return False
#=====================================================
#Implementing automatic redirect discovery
'''
1. Validate the initial URL.
2. Send one HTTP request without automatically following redirects.
3. Inspect the HTTP status and Location header.
4. Resolve relative redirect destinations.
5. Validate each new destination before following it.
6. Stop at the final destination, an error, a redirect limit, or a redirect loop.
'''
# HTTP library used for controlled redirect inspection.
# Load requests lazily so this module remains usable when HTTP discovery is unavailable.
import importlib

try:
    requests = importlib.import_module("requests")
except ImportError:
    requests = None


def discover_redirects(
    initial_url: str,
    max_redirects: int = 5,
    timeout: tuple = (5, 10)
) -> dict | None:
    """
    Automatically discover HTTP redirects.

    Security measures:
    - Validate every destination before requesting it.
    - Disable automatic redirect following.
    - Limit the maximum number of redirects.
    - Detect redirect loops.
    - Use connection and read timeouts.
    - Do not download response bodies.
    - Disable environment-configured proxies.

    Important:
        This function requires an isolated environment and
        network-level outbound restrictions for untrusted URLs.
        DNS validation alone does not prevent DNS rebinding.
    """

    # Validate the redirect limit.
    if not isinstance(max_redirects, int) or isinstance(max_redirects, bool):
        return None

    if max_redirects < 0:
        return None

    # Validate the initial URL.
    current_url = normalize_url(initial_url)

    if current_url is None:
        return None

    # Store every URL discovered in the redirect chain.
    redirect_urls = []

    # Track previously visited URLs to detect redirect loops.
    visited_urls = {current_url}

    # Store the final HTTP status code.
    last_status_code = None

    # Store an error message if inspection cannot continue.
    error = None

    # Indicate whether discovery reached a non-redirect response.
    completed = False

    # Create a temporary HTTP session.
    session = requests.Session()

    # Do not inherit proxy settings from environment variables.
    session.trust_env = False

    try:
        # Inspect the current URL one redirect at a time.
        for _ in range(max_redirects):

            # Validate the destination before making a request.
            if not is_safe_public_url(current_url):
                error = "URL failed public destination validation."
                break

            try:
                # Send a GET request without following redirects.
                # stream=True prevents downloading the response body.
                response = session.get(
                    current_url,
                    allow_redirects=False,
                    timeout=timeout,
                    stream=True,
                    verify=True
                )

            except requests.RequestException as exc:
                # Record the request failure without exposing
                # potentially sensitive exception details.
                error = f"HTTP request failed: {type(exc).__name__}"
                break

            try:
                # Record the HTTP response status.
                last_status_code = response.status_code

                # These are the standard HTTP redirect status codes.
                redirect_status_codes = {
                    301, 302, 303, 307, 308
                }

                # A non-redirect response means discovery is complete.
                if last_status_code not in redirect_status_codes:
                    completed = True
                    break

                # Read the redirect destination from the Location header.
                location = response.headers.get("Location")

                # A redirect response without Location is incomplete.
                if not location:
                    error = "Redirect response has no Location header."
                    break

                # Resolve relative destinations against the current URL.
                next_url = urljoin(current_url, location)

                # Normalize the discovered destination.
                next_url = normalize_url(next_url)

                if next_url is None:
                    error = "Invalid redirect destination."
                    break

                # Validate the destination before following it.
                if not is_safe_public_url(next_url):
                    error = "Redirect destination failed safety validation."
                    break

                # Detect a URL that has already appeared in the chain.
                if next_url in visited_urls:
                    error = "Redirect loop detected."
                    break

                # Store the newly discovered redirect.
                redirect_urls.append(next_url)
                visited_urls.add(next_url)

                # Continue inspection from the new destination.
                current_url = next_url

            finally:
                # Release the response connection without reading its body.
                response.close()

        else:
            # The loop ended because the redirect limit was reached.
            error = "Maximum redirect limit reached."

    finally:
        # Always close the HTTP session.
        session.close()

    # Analyze the redirect chain using our existing function.
    analysis = analyze_redirect_chain(
        initial_url,
        redirect_urls
    )

    if analysis is None:
        return None

    # Add information about the automatic discovery process.
    analysis["discovery_completed"] = completed
    analysis["last_status_code"] = last_status_code
    analysis["error"] = error

    return analysis
#=====================================================
#Domain age analysis
'''
1. Extract the registered domain.
2. Query domain registration information (RDAP, preferably, with WHOIS as a fallback if needed).
3. Retrieve the domain creation date when available.
4. Calculate its age in days.
5. Classify the result.
'''
'''
Less than 30 days=>	High-risk indicator
30–90 days=>	Suspicious indicator
90–365 days=>	Context-dependent
More than 1 year=>	Older domain
'''
# Used to parse domain registration dates.
from datetime import datetime, timezone

# Import optional domain extraction support without exposing a missing-package import diagnostic.
from importlib import import_module

try:
    tldextract = import_module("tldextract")
except ImportError:
    tldextract = None

# Use the bundled Public Suffix List snapshot.
# An empty suffix_list_urls prevents network downloads for suffix data.
DOMAIN_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=()
)

def extract_registered_domain(url: str) -> str | None:
    """
    Extract the registered domain from a URL.

    Examples:
        https://login.google.com -> google.com
        https://mail.company.co.uk -> company.co.uk

    IP addresses and invalid hostnames are rejected.

    Returns:
        The registered domain, or None if it cannot be extracted.
    """

    # Validate the input.
    if not isinstance(url, str) or not url.strip():
        return None

    try:
        # Parse the URL to obtain its hostname.
        parsed = urlsplit(url.strip())

        # Only accept HTTP and HTTPS URLs.
        if parsed.scheme.lower() not in ("http", "https"):
            return None

        hostname = parsed.hostname

        if not hostname:
            return None

        # Remove the trailing dot and normalize the hostname.
        hostname = hostname.rstrip(".").lower()

        # Reject IP addresses because they have no registered domain.
        try:
            ipaddress.ip_address(hostname)
            return None
        except ValueError:
            pass

        # Extract the registered domain using the Public Suffix List.
        extracted = DOMAIN_EXTRACTOR(hostname)

        # Reject hostnames without a recognized public suffix.
        registered_domain = extracted.top_domain_under_public_suffix

        if not registered_domain:
            return None

        return registered_domain.lower()

    except ValueError:
        # Handle malformed URL components.
        return None
    
    

def analyze_domain_age(
    url: str,
    timeout: tuple = (5, 10),
    reference_date: datetime | None = None
) -> dict | None:
    """
    Retrieve domain registration information using RDAP
    and calculate the domain's age.

    Args:
        url: The URL whose registered domain will be analyzed.
        timeout: HTTP connection and read timeouts.
        reference_date: Optional date used for deterministic testing.

    Returns:
        A dictionary containing domain age and registration evidence.

    Important:
        Domain age is a risk indicator, not proof of phishing.
        Missing registration information is reported as unknown.
    """

    # Extract the registered domain first.
    domain = extract_registered_domain(url)

    # Reject URLs from which a registered domain cannot be extracted.
    if domain is None:
        return None

    # Check whether the HTTP library is available.
    if requests is None:
        return {
            "domain": domain,
            "creation_date": None,
            "age_days": None,
            "age_category": "unknown",
            "risk_level": "unknown",
            "status": "unavailable",
            "source": "RDAP",
            "error": "Requests library is unavailable."
        }

    # Use the current UTC date unless a reference date is supplied.
    if reference_date is None:
        reference_date = datetime.now(timezone.utc)

    # Ensure the reference date has timezone information.
    elif reference_date.tzinfo is None:
        reference_date = reference_date.replace(
            tzinfo=timezone.utc
        )

    # Normalize the reference date to UTC.
    reference_date = reference_date.astimezone(timezone.utc)

    # Build the RDAP lookup URL.
    rdap_url = f"https://rdap.org/domain/{domain}"

    try:
        # Request registration information from the RDAP service.
        response = requests.get(
            rdap_url,
            timeout=timeout,
            headers={"Accept": "application/rdap+json"}
        )

        try:
            # Raise an exception for unsuccessful HTTP responses.
            response.raise_for_status()

            # Convert the response into a Python dictionary.
            rdap_data = response.json()

        finally:
            # Release the HTTP response resources.
            response.close()

        # Read registration events from the RDAP response.
        events = rdap_data.get("events", [])

        # Store valid registration dates.
        creation_dates = []

        for event in events:

            # Read the event type and date.
            event_action = event.get("eventAction", "").lower()
            event_date = event.get("eventDate")

            # Look for the domain's original registration event.
            if event_action not in ("registration", "registered"):
                continue

            if not event_date:
                continue

            try:
                # Parse the ISO 8601 date returned by RDAP.
                parsed_date = datetime.fromisoformat(
                    event_date.replace("Z", "+00:00")
                )

                # Normalize the date to UTC.
                if parsed_date.tzinfo is None:
                    parsed_date = parsed_date.replace(
                        tzinfo=timezone.utc
                    )
                else:
                    parsed_date = parsed_date.astimezone(
                        timezone.utc
                    )

                creation_dates.append(parsed_date)

            except (ValueError, TypeError):
                # Ignore malformed registration dates.
                continue

        # If no registration date is available, return unknown.
        if not creation_dates:
            return {
                "domain": domain,
                "creation_date": None,
                "age_days": None,
                "age_category": "unknown",
                "risk_level": "unknown",
                "status": "unknown",
                "source": "RDAP",
                "error": "Registration date is unavailable."
            }

        # Use the earliest valid registration date.
        creation_date = min(creation_dates)

        # Reject impossible future registration dates.
        if creation_date > reference_date:
            return {
                "domain": domain,
                "creation_date": creation_date.isoformat(),
                "age_days": None,
                "age_category": "unknown",
                "risk_level": "unknown",
                "status": "unknown",
                "source": "RDAP",
                "error": "Registration date is in the future."
            }

        # Calculate the domain's age in complete days.
        age_days = (reference_date - creation_date).days

        # Classify the domain based on its age.
        if age_days < 30:
            age_category = "very_new"
            risk_level = "high"

        elif age_days < 90:
            age_category = "new"
            risk_level = "medium"

        elif age_days < 365:
            age_category = "recent"
            risk_level = "informational"

        else:
            age_category = "established"
            risk_level = "low"

        # Return the registration evidence and analysis.
        return {
            "domain": domain,
            "creation_date": creation_date.isoformat(),
            "age_days": age_days,
            "age_category": age_category,
            "risk_level": risk_level,
            "status": "success",
            "source": "RDAP",
            "error": None
        }

    except requests.RequestException:
        # Handle network errors, timeouts, and unsuccessful requests.
        return {
            "domain": domain,
            "creation_date": None,
            "age_days": None,
            "age_category": "unknown",
            "risk_level": "unknown",
            "status": "unavailable",
            "source": "RDAP",
            "error": "RDAP request failed."
        }

    except (ValueError, TypeError, AttributeError):
        # Handle invalid JSON or unexpected RDAP response structures.
        return {
            "domain": domain,
            "creation_date": None,
            "age_days": None,
            "age_category": "unknown",
            "risk_level": "unknown",
            "status": "unavailable",
            "source": "RDAP",
            "error": "Invalid RDAP response."
        }
#=====================================================
#lookalike domain detection (ex: google: g00gle)
'''
- Detect misleading spelling variations.
- Identify character substitutions, such as paypa1 instead of paypal.
- Detect suspicious use of brand names in domains.
'''

# Known legitimate domains used as references for lookalike detection.
# This list can be expanded as the project develops.
TRUSTED_DOMAINS = {
    "Google": "google.com",
    "Microsoft": "microsoft.com",
    "PayPal": "paypal.com",
    "Amazon": "amazon.com",
    "Facebook": "facebook.com",
    "Apple": "apple.com",
    "Netflix": "netflix.com",
    "Yahoo": "yahoo.com",
}



def calculate_domain_similarity(domain_a: str, domain_b: str) -> float:
    """
    Calculate domain similarity using Damerau-Levenshtein distance.

    This algorithm detects insertions, deletions, substitutions,
    and adjacent character transpositions.

    Returns a score between 0.0 and 1.0.
    """

    # Convert both domain labels to lowercase.
    domain_a = domain_a.lower()
    domain_b = domain_b.lower()

    # Handle empty strings to avoid division by zero.
    if not domain_a and not domain_b:
        return 1.0

    if not domain_a or not domain_b:
        return 0.0

    # Get the lengths of both strings.
    len_a = len(domain_a)
    len_b = len(domain_b)

    # Create a matrix to store edit distances.
    distance_matrix = [
        [0] * (len_b + 1)
        for _ in range(len_a + 1)
    ]

    # Initialize the first column.
    for i in range(len_a + 1):
        distance_matrix[i][0] = i

    # Initialize the first row.
    for j in range(len_b + 1):
        distance_matrix[0][j] = j

    # Calculate the minimum edit distance.
    for i in range(1, len_a + 1):
        for j in range(1, len_b + 1):

            # No substitution is needed when characters match.
            if domain_a[i - 1] == domain_b[j - 1]:
                substitution_cost = 0
            else:
                substitution_cost = 1

            # Calculate insertion, deletion, and substitution costs.
            distance = min(
                distance_matrix[i - 1][j] + 1,
                distance_matrix[i][j - 1] + 1,
                distance_matrix[i - 1][j - 1] + substitution_cost
            )

            # Detect an adjacent character transposition.
            if (
                i > 1
                and j > 1
                and domain_a[i - 1] == domain_b[j - 2]
                and domain_a[i - 2] == domain_b[j - 1]
            ):
                distance = min(
                    distance,
                    distance_matrix[i - 2][j - 2] + 1
                )

            # Store the minimum distance for this position.
            distance_matrix[i][j] = distance

    # Retrieve the final edit distance.
    edit_distance = distance_matrix[len_a][len_b]

    # Convert edit distance into a similarity score.
    maximum_length = max(len_a, len_b)

    similarity = 1 - (edit_distance / maximum_length)

    return round(similarity, 4)




def normalize_domain_for_comparison(domain: str) -> str:
    """Normalize common digit and Unicode homoglyph substitutions."""

    import unicodedata

    # Apply Unicode compatibility normalization first.
    normalized = unicodedata.normalize("NFKC", domain.lower())

    # Decode Punycode labels into their Unicode representation.
    if normalized.startswith("xn--"):
        try:
            normalized = normalized.encode("ascii").decode("idna")
        except UnicodeError:
            pass

    # Map common Cyrillic and Greek characters to visually similar Latin letters.
    homoglyph_map = {
        # Cyrillic characters.
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "і": "i",
        "ј": "j",
        "һ": "h",

        # Greek characters.
        "α": "a",
        "ε": "e",
        "ι": "i",
        "ο": "o",
        "ρ": "p",
        "χ": "x",
    }

    # Apply the homoglyph substitutions.
    normalized = normalized.translate(
        str.maketrans(homoglyph_map)
    )

    # Normalize common digit substitutions.
    normalized = normalized.translate(
        str.maketrans({
            "0": "o",
            "1": "l",
            "3": "e",
            "5": "s",
            "7": "t",
        })
    )

    # Detect the common "rn" combination that imitates "m".
    normalized = normalized.replace("rn", "m")

    return normalized



def detect_lookalike_domain(
    url: str,
    similarity_threshold: float = 0.80,
    trusted_domains: dict[str, str] | None = None
) -> dict | None:
    """
    Detect domains that closely imitate known legitimate domains.

    The function compares the registered domain against our trusted-domain
    list and checks for common character substitutions.

    Returns None for invalid URLs or domains that cannot be analyzed.
    """

    # Validate the similarity threshold.
    if (
        not isinstance(similarity_threshold, (int, float))
        or isinstance(similarity_threshold, bool)
        or not 0.0 <= similarity_threshold <= 1.0
    ):
        return None
    
        # Use the supplied trusted-domain list when available.
    # Otherwise, use the project's default trusted-domain list.
    if trusted_domains is None:
        trusted_domains = TRUSTED_DOMAINS

    # Reject an empty or incorrectly formatted trusted-domain list.
    if not isinstance(trusted_domains, dict) or not trusted_domains:
        return None

    # Validate every brand name and domain entry.
    for brand, domain in trusted_domains.items():
        if (
            not isinstance(brand, str)
            or not brand.strip()
            or not isinstance(domain, str)
            or extract_registered_domain(f"https://{domain}") != domain.lower()
        ):
            return None

    # Extract the registered domain, such as "example.com".
    registered_domain = extract_registered_domain(url)

    if registered_domain is None:
        return None

    # Extract the registered domain label, such as "google" from "google.com".
    extracted = DOMAIN_EXTRACTOR(registered_domain)
    domain_label = extracted.domain.lower()

    # Normalize the suspicious domain label.
    normalized_label = normalize_domain_for_comparison(domain_label)

    # Compare the domain against every trusted domain.
    best_match = None
    highest_similarity = 0.0
    best_raw_similarity = 0.0

    # Compare the suspicious domain against the selected trusted-domain list.
    for brand, trusted_domain in trusted_domains.items():

        # Extract the trusted domain label.
        trusted_extracted = DOMAIN_EXTRACTOR(trusted_domain)
        trusted_label = trusted_extracted.domain.lower()

        # Exact legitimate domains should not be flagged.
        if registered_domain == trusted_domain:
            return {
                "is_lookalike": False,
                "domain": registered_domain,
                "matched_brand": None,
                "trusted_domain": None,
                "similarity": 1.0,
                "raw_similarity": 1.0,
                "reason": "exact_trusted_domain",
            }

        # Calculate similarity before and after normalization.
        raw_similarity = calculate_domain_similarity(
            domain_label,
            trusted_label
        )

        normalized_similarity = calculate_domain_similarity(
            normalized_label,
            trusted_label
        )

        # Keep the stronger similarity score.
        similarity = max(raw_similarity, normalized_similarity)

        if similarity > highest_similarity:
            highest_similarity = similarity
            best_raw_similarity = raw_similarity
            best_match = (brand, trusted_domain)

    # Return the strongest match and whether it crossed the threshold.
    if best_match is None:
        return {
            "is_lookalike": False,
            "domain": registered_domain,
            "matched_brand": None,
            "trusted_domain": None,
            "similarity": 0.0,
            "raw_similarity": 0.0,
            "reason": "no_trusted_domain_match",
        }

    brand, trusted_domain = best_match

    is_lookalike = highest_similarity >= similarity_threshold

    return {
        "is_lookalike": is_lookalike,
        "domain": registered_domain,
        "matched_brand": brand if is_lookalike else None,
        "trusted_domain": trusted_domain if is_lookalike else None,
        "similarity": round(highest_similarity, 4),
        "raw_similarity": round(best_raw_similarity, 4),
        "reason": (
            "similar_to_trusted_domain"
            if is_lookalike
            else "below_similarity_threshold"
        ),
    }
#=====================================================




