# Import Path to handle file paths safely across operating systems.
from pathlib import Path
import hashlib
from src.attachment_analyzer import inspect_attachment

# Import the email parsing tools from Python's standard library.
from email import policy
from email.parser import BytesParser

# Import regular expressions for identifying URLs in text.
import re

# Import HTMLParser to inspect HTML elements and their attributes.
from html.parser import HTMLParser

# Import unescape to decode HTML entities in URLs.
from html import unescape


def extract_email_body(email_message) -> dict:
    """
    Extract plain-text and HTML content from an email.

    Attachments are skipped because they will be handled
    separately in a later stage.
    """

    # Prepare separate variables for both body formats.
    plain_text = []
    html_content = []

    # Walk through the email and all its MIME parts.
    for part in email_message.walk():

        # Skip multipart containers because they hold other parts.
        if part.is_multipart():
            continue

        # Retrieve the attachment filename, if available.
        filename = part.get_filename()

        # Retrieve the content disposition.
        disposition = part.get_content_disposition()

        # Skip attachment parts so they are not treated as email content.
        if disposition == "attachment" or filename:
            continue

        # Identify the type of the current email part.
        content_type = part.get_content_type()

        # We only need plain-text and HTML content.
        if content_type not in ["text/plain", "text/html"]:
            continue

        # Try to decode the current part using its declared encoding.
        try:
            content = part.get_content()

        # Handle unsupported or invalid character encodings.
        except (LookupError, UnicodeDecodeError, KeyError):
            # Retrieve the raw decoded payload as bytes.
            payload = part.get_payload(decode=True)

            # Skip the part if no payload is available.
            if payload is None:
                continue

            # Get the declared character encoding.
            charset = part.get_content_charset() or "utf-8"

            # Decode the bytes while replacing invalid characters.
            content = payload.decode(charset, errors="replace")

        # Store plain-text content separately.
        if content_type == "text/plain":
            plain_text.append(content)

        # Store HTML content separately.
        elif content_type == "text/html":
            html_content.append(content)

    # Return both formats as separate strings.
    return {
        "plain_text": "\n".join(plain_text),
        "html": "\n".join(html_content),
    }
#===========================


class HTMLLinkExtractor(HTMLParser):
    """
    Extract URLs from href attributes inside HTML links.
    """

    def __init__(self):
        # Initialize the built-in HTML parser.
        super().__init__()

        # Store all extracted link destinations.
        self.links = []

    def handle_starttag(self, tag, attrs):
        # Process only anchor elements.
        if tag.lower() == "a":

            # Convert the attributes into a dictionary.
            attributes = dict(attrs)

            # Extract the href attribute if it exists.
            href = attributes.get("href")

            # Save non-empty link destinations.
            if href:
                self.links.append(href)


def extract_urls_from_text(text):
    """
    Extract HTTP and HTTPS URLs from a text string.
    """

    # Define a regular expression that matches HTTP and HTTPS URLs.
    url_pattern = r"https?://[^\s<>\"']+"

    # Find all matching URLs in the provided text.
    matches = re.findall(url_pattern, text, flags=re.IGNORECASE)

    # Store cleaned URLs.
    cleaned_urls = []

    # Process every extracted URL.
    for url in matches:

        # Remove common punctuation that may follow a URL in a sentence.
        url = url.rstrip(".,;:!?)]}")

        # Decode HTML entities if present.
        url = unescape(url)

        # Keep only non-empty URLs.
        if url:
            cleaned_urls.append(url)

    # Return the extracted URLs.
    return cleaned_urls


def extract_urls(body):
    """
    Extract URLs from plain-text and HTML email bodies.

    URLs are collected from visible text and HTML href attributes.
    Duplicate URLs are removed while preserving their original order.
    """

    # Create a list to store all discovered URLs.
    extracted_urls = []

    # Extract URLs directly written in the plain-text body.
    plain_text_urls = extract_urls_from_text(body.get("plain_text", ""))

    # Add the plain-text URLs to the main collection.
    extracted_urls.extend(plain_text_urls)

    # Retrieve the HTML email body.
    html_content = body.get("html", "")

    # Extract URLs that appear directly in the HTML source.
    html_text_urls = extract_urls_from_text(html_content)

    # Add these URLs to the collection.
    extracted_urls.extend(html_text_urls)

    # Create an HTML parser to inspect anchor elements.
    html_parser = HTMLLinkExtractor()

    # Parse the HTML content.
    html_parser.feed(html_content)

    # Process URLs found inside href attributes.
    for link in html_parser.links:

        # Decode HTML entities in the link destination.
        link = unescape(link)

        # Remove surrounding whitespace.
        link = link.strip()

        # Add HTTP and HTTPS links only.
        if link.lower().startswith(("http://", "https://")):

            # Remove common trailing punctuation.
            link = link.rstrip(".,;:!?)]}")

            # Store non-empty URLs.
            if link:
                extracted_urls.append(link)

    # Remove duplicate URLs while preserving their order.
    unique_urls = list(dict.fromkeys(extracted_urls))

    # Return the final URL list.
    return unique_urls
#===========================

def _get_file_extension(filename: str | None) -> str:
    """Return the lowercase extension of an attachment filename."""
    if not isinstance(filename, str) or not filename:
        return ""

    return Path(filename).suffix.lower()


def _detect_file_signature(payload: bytes | None) -> str | None:
    """
    Identify a small set of common file signatures.

    This is a static byte-prefix check, not full file validation.
    """
    if not isinstance(payload, bytes) or not payload:
        return None

    signatures = [
        (b"%PDF-", "pdf"),
        (b"\x89PNG\r\n\x1a\n", "png"),
        (b"\xff\xd8\xff", "jpeg"),
        (b"GIF87a", "gif"),
        (b"GIF89a", "gif"),
        (b"PK\x03\x04", "zip"),
        (b"PK\x05\x06", "zip"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
        (b"{\\rtf", "rtf"),
        (b"MZ", "pe"),
        (b"\x7fELF", "elf"),
        (b"\x1f\x8b", "gzip"),
    ]

    for signature, file_type in signatures:
        if payload.startswith(signature):
            return file_type

    return None


def _get_signature_extension_mismatch(
    extension: str,
    detected_type: str | None,
) -> bool:
    """Check whether a recognized signature conflicts with its extension."""
    if not extension or not detected_type:
        return False

    expected_extensions = {
        "pdf": {".pdf"},
        "png": {".png"},
        "jpeg": {".jpg", ".jpeg"},
        "gif": {".gif"},
        "zip": {".zip", ".docx", ".xlsx", ".pptx", ".jar"},
        "ole": {".doc", ".xls", ".ppt", ".msg"},
        "rtf": {".rtf"},
        "pe": {".exe", ".dll", ".scr", ".cpl"},
        "elf": {".elf", ".so"},
        "gzip": {".gz", ".tgz"},
    }

    allowed = expected_extensions.get(detected_type)

    # Unknown signature types are not treated as mismatches.
    if allowed is None:
        return False

    return extension not in allowed




def extract_attachments(email_message) -> list:
    """
    Extract attachment metadata using the dedicated attachment analyzer.

    Attachment bytes are inspected in memory and are not included
    in the returned metadata.
    """
    attachments = []

    for part in email_message.walk():
        filename = part.get_filename()
        disposition = part.get_content_disposition()

        if disposition == "attachment" or filename:
            payload = part.get_payload(decode=True)

            attachment_info = inspect_attachment(
                filename=filename,
                content_type=part.get_content_type(),
                payload=payload,
            )

            attachments.append(attachment_info)

    return attachments


#============================
def parse_email_bytes(raw_email: bytes) -> dict:
    """
    Parse raw email bytes and extract basic email headers.

    Args:
        raw_email: The original email message as bytes.

    Returns:
        A dictionary containing the extracted email information.
    """

    # Make sure the input is provided as bytes.
    if not isinstance(raw_email, bytes):
        raise TypeError("Email content must be provided as bytes.")

    # Parse the raw email using the modern default email policy.
    # This handles standard email formatting and encoded headers.
    email_message = BytesParser(policy=policy.default).parsebytes(raw_email)

    # Extract the main email headers.
    # Missing headers will return None instead of causing an error.
    headers = {
        "from": email_message.get("From"),
        "to": email_message.get("To"),
        "cc": email_message.get("Cc"),
        "subject": email_message.get("Subject"),
        "date": email_message.get("Date"),
        "reply_to": email_message.get("Reply-To"),
        "return_path": email_message.get("Return-Path"),
        "message_id": email_message.get("Message-ID"),
        "received": [str(v) for v in email_message.get_all("Received", [])],
    }
    
    # Extract the plain-text and HTML email bodies.
    body = extract_email_body(email_message)
    
    # Extract URLs from the email body.
    urls = extract_urls(body)
    
    # Extract metadata about the email attachments.
    attachments = extract_attachments(email_message)

    # Extract authentication-related headers.
    # Some emails may contain multiple authentication results.
    authentication = {
        "authentication_results": email_message.get_all(
            "Authentication-Results", []
        ),
        "received_spf": email_message.get_all("Received-SPF", []),
        "dkim_signatures": email_message.get_all("DKIM-Signature", []),
    }

    # Return the extracted information in a structured dictionary.
    return {
        "headers": headers,
        "authentication": authentication,
        "body": body,
        "urls": urls,
        "attachments": attachments,
    }


def parse_eml(file_path: str | Path) -> dict:
    """
    Read an EML file and extract its email information.

    Args:
        file_path: The location of the EML file.

    Returns:
        A dictionary containing the extracted email information.
    """

    # Convert the supplied path into a Path object.
    eml_path = Path(file_path)

    # Read the original email file as bytes.
    # Reading as bytes preserves the original email encoding.
    raw_email = eml_path.read_bytes()

    # Pass the email content to the main parsing function.
    return parse_email_bytes(raw_email)
