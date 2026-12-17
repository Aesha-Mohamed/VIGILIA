# Import pytest for testing and exception handling.
import pytest

# Import the email parser functions we want to test.
from src.email_parser import parse_email_bytes, parse_eml


def test_parse_basic_email_headers():
    # Create a sample email with common headers.
    raw_email = (
        b"From: sender@example.com\r\n"
        b"To: receiver@example.com\r\n"
        b"Subject: Security Notification\r\n"
        b"Date: Thu, 17 Dec 2026 10:00:00 +0000\r\n"
        b"Reply-To: different@example.com\r\n"
        b"\r\n"
        b"This is a test email."
    )

    # Parse the sample email.
    result = parse_email_bytes(raw_email)

    # Verify that the sender was extracted correctly.
    assert result["headers"]["from"] == "sender@example.com"

    # Verify that the recipient was extracted correctly.
    assert result["headers"]["to"] == "receiver@example.com"

    # Verify that the subject was extracted correctly.
    assert result["headers"]["subject"] == "Security Notification"

    # Verify that the Reply-To header was extracted.
    assert result["headers"]["reply_to"] == "different@example.com"


def test_parse_missing_headers():
    # Create an email that contains only a subject.
    raw_email = (
        b"Subject: Simple Email\r\n"
        b"\r\n"
        b"Hello."
    )

    # Parse the email.
    result = parse_email_bytes(raw_email)

    # Verify that the subject exists.
    assert result["headers"]["subject"] == "Simple Email"

    # Verify that missing headers are represented by None.
    assert result["headers"]["from"] is None
    assert result["headers"]["to"] is None
    assert result["headers"]["reply_to"] is None


def test_parse_authentication_headers():
    # Create an email containing authentication-related headers.
    raw_email = (
        b"From: sender@example.com\r\n"
        b"Authentication-Results: mx.example.com; spf=pass\r\n"
        b"Received-SPF: pass\r\n"
        b"DKIM-Signature: v=1; a=rsa-sha256\r\n"
        b"\r\n"
        b"Test message."
    )

    # Parse the email.
    result = parse_email_bytes(raw_email)

    # Verify that authentication results were extracted.
    assert len(result["authentication"]["authentication_results"]) == 1

    # Verify that SPF information was extracted.
    assert len(result["authentication"]["received_spf"]) == 1

    # Verify that the DKIM signature was extracted.
    assert len(result["authentication"]["dkim_signatures"]) == 1


def test_parse_eml_file(tmp_path):
    # Create a temporary EML file for testing.
    eml_file = tmp_path / "sample.eml"

    # Write a sample email into the temporary file.
    eml_file.write_bytes(
        b"From: sender@example.com\r\n"
        b"To: receiver@example.com\r\n"
        b"Subject: File Parsing Test\r\n"
        b"\r\n"
        b"Test message."
    )

    # Read and parse the temporary EML file.
    result = parse_eml(eml_file)

    # Verify that the email file was parsed correctly.
    assert result["headers"]["subject"] == "File Parsing Test"


def test_reject_non_bytes_input():
    # Verify that invalid input types raise a TypeError.
    with pytest.raises(TypeError):
        parse_email_bytes("This is not bytes.")


def test_missing_eml_file():
    # Define a file path that does not exist.
    missing_file = "non_existing_email.eml"

    # Verify that attempting to read it raises FileNotFoundError.
    with pytest.raises(FileNotFoundError):
        parse_eml(missing_file)

#===========================

def test_extract_plain_text_body():
    # Create an email containing a plain-text body.
    raw_email = (
        b"From: sender@example.com\r\n"
        b"Subject: Plain Text Test\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Please verify your account immediately."
    )

    # Parse the email.
    result = parse_email_bytes(raw_email)

    # Verify that the plain-text content was extracted.
    assert result["body"]["plain_text"] == (
        "Please verify your account immediately."
    )

    # Verify that no HTML content exists.
    assert result["body"]["html"] == ""


def test_extract_html_body():
    # Create an email containing HTML content.
    raw_email = (
        b"From: sender@example.com\r\n"
        b"Subject: HTML Test\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b"<html><body><h1>Verify Your Account</h1></body></html>"
    )

    # Parse the email.
    result = parse_email_bytes(raw_email)

    # Verify that the HTML content was extracted.
    assert "<h1>Verify Your Account</h1>" in result["body"]["html"]

    # Verify that no plain-text content exists.
    assert result["body"]["plain_text"] == ""


def test_extract_multipart_body():
    # Create an email containing both plain-text and HTML versions.
    raw_email = (
        b"From: sender@example.com\r\n"
        b"Subject: Multipart Test\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: multipart/alternative; boundary=boundary123\r\n"
        b"\r\n"
        b"--boundary123\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Please verify your account.\r\n"
        b"--boundary123\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b"<html><body>Verify your account</body></html>\r\n"
        b"--boundary123--\r\n"
    )

    # Parse the email.
    result = parse_email_bytes(raw_email)

    # Verify that the plain-text version was extracted.
    assert "Please verify your account." in result["body"]["plain_text"]

    # Verify that the HTML version was extracted.
    assert "Verify your account" in result["body"]["html"]


def test_body_extraction_skips_attachments():
    # Create an email containing text and a text-file attachment.
    raw_email = (
        b"From: sender@example.com\r\n"
        b"Subject: Attachment Test\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=mixed123\r\n"
        b"\r\n"
        b"--mixed123\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"This is the actual email body.\r\n"
        b"--mixed123\r\n"
        b"Content-Type: text/plain; name=notes.txt\r\n"
        b"Content-Disposition: attachment; filename=notes.txt\r\n"
        b"Content-Transfer-Encoding: base64\r\n"
        b"\r\n"
        b"VGhpcyBpcyBhbiBhdHRhY2htZW50Lg==\r\n"
        b"--mixed123--\r\n"
    )

    # Parse the email.
    result = parse_email_bytes(raw_email)

    # Verify that the actual email body was extracted.
    assert "This is the actual email body." in result["body"]["plain_text"]

    # Verify that attachment contents were not treated as the email body.
    assert "This is an attachment." not in result["body"]["plain_text"]
#==========================


def test_extract_urls_from_plain_text():
    # Create an email containing two URLs in its plain-text body.
    raw_email = (
        b"From: sender@example.com\r\n"
        b"Subject: URL Test\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Visit https://example.com/login and "
        b"http://suspicious.example.org/verify"
    )

    # Parse the email.
    result = parse_email_bytes(raw_email)

    # Verify that both URLs were extracted.
    assert "https://example.com/login" in result["urls"]
    assert "http://suspicious.example.org/verify" in result["urls"]

    # Verify that exactly two URLs were found.
    assert len(result["urls"]) == 2


def test_extract_urls_from_html_href():
    # Create an HTML email with a hidden destination URL.
    raw_email = (
        b"From: sender@example.com\r\n"
        b"Subject: HTML URL Test\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b'<html><body><a href="https://example.com/login">'
        b"Click here</a></body></html>"
    )

    # Parse the email.
    result = parse_email_bytes(raw_email)

    # Verify that the actual href destination was extracted.
    assert "https://example.com/login" in result["urls"]


def test_extract_urls_from_html_visible_text():
    # Create an HTML email containing a visible URL.
    raw_email = (
        b"From: sender@example.com\r\n"
        b"Subject: Visible URL Test\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b"<html><body>"
        b"Visit https://example.com/security"
        b"</body></html>"
    )

    # Parse the email.
    result = parse_email_bytes(raw_email)

    # Verify that the visible URL was extracted.
    assert "https://example.com/security" in result["urls"]


def test_remove_duplicate_urls():
    # Create an email containing the same URL in multiple locations.
    raw_email = (
        b"From: sender@example.com\r\n"
        b"Subject: Duplicate URL Test\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: multipart/alternative; boundary=url123\r\n"
        b"\r\n"
        b"--url123\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Visit https://example.com/login\r\n"
        b"--url123\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b"\r\n"
        b'<a href="https://example.com/login">Login</a>\r\n'
        b"--url123--\r\n"
    )

    # Parse the email.
    result = parse_email_bytes(raw_email)

    # Verify that the URL appears only once.
    assert result["urls"].count("https://example.com/login") == 1


def test_email_without_urls():
    # Create an email that contains no URLs.
    raw_email = (
        b"From: sender@example.com\r\n"
        b"Subject: No URL Test\r\n"
        b"\r\n"
        b"This email does not contain any links."
    )

    # Parse the email.
    result = parse_email_bytes(raw_email)

    # Verify that the URL list is empty.
    assert result["urls"] == []
#==========================


def test_extract_single_attachment():
    # Create an email containing a PDF attachment.
    raw_email = (
        b"From: sender@example.com\r\n"
        b"Subject: Invoice Email\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=attach123\r\n"
        b"\r\n"
        b"--attach123\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Please find the invoice attached.\r\n"
        b"--attach123\r\n"
        b"Content-Type: application/pdf; name=invoice.pdf\r\n"
        b"Content-Disposition: attachment; filename=invoice.pdf\r\n"
        b"Content-Transfer-Encoding: base64\r\n"
        b"\r\n"
        b"JVBERi0xLjQ=\r\n"
        b"--attach123--\r\n"
    )

    # Parse the email.
    result = parse_email_bytes(raw_email)

    # Verify that exactly one attachment was found.
    assert len(result["attachments"]) == 1

    # Retrieve the attachment metadata.
    attachment = result["attachments"][0]

    # Verify the attachment filename.
    assert attachment["filename"] == "invoice.pdf"

    # Verify the attachment content type.
    assert attachment["content_type"] == "application/pdf"

    # Verify the decoded attachment size.
    assert attachment["size"] == 8


def test_extract_multiple_attachments():
    # Create an email containing two attachments.
    raw_email = (
        b"From: sender@example.com\r\n"
        b"Subject: Multiple Attachments\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=multi123\r\n"
        b"\r\n"
        b"--multi123\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Please review the attached files.\r\n"
        b"--multi123\r\n"
        b"Content-Type: text/plain; name=notes.txt\r\n"
        b"Content-Disposition: attachment; filename=notes.txt\r\n"
        b"Content-Transfer-Encoding: base64\r\n"
        b"\r\n"
        b"SGVsbG8=\r\n"
        b"--multi123\r\n"
        b"Content-Type: application/pdf; name=report.pdf\r\n"
        b"Content-Disposition: attachment; filename=report.pdf\r\n"
        b"Content-Transfer-Encoding: base64\r\n"
        b"\r\n"
        b"JVBERi0=\r\n"
        b"--multi123--\r\n"
    )

    # Parse the email.
    result = parse_email_bytes(raw_email)

    # Verify that both attachments were found.
    assert len(result["attachments"]) == 2

    # Verify the filenames.
    filenames = [
        attachment["filename"]
        for attachment in result["attachments"]
    ]

    assert "notes.txt" in filenames
    assert "report.pdf" in filenames


def test_email_without_attachments():
    # Create a simple email without any attachments.
    raw_email = (
        b"From: sender@example.com\r\n"
        b"Subject: No Attachment\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"This email has no attachments."
    )

    # Parse the email.
    result = parse_email_bytes(raw_email)

    # Verify that the attachment list is empty.
    assert result["attachments"] == []
