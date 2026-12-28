
import hashlib
from pathlib import Path


# Extensions commonly associated with executable or script files.
DANGEROUS_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".com", ".bat", ".cmd",
    ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
    ".hta", ".msi", ".cpl", ".jar",
}

# Document and image extensions that may be used deceptively.
DECEPTIVE_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx",
    ".ppt", ".pptx", ".txt", ".jpg", ".jpeg", ".png",
}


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

    if allowed is None:
        return False

    return extension not in allowed


def inspect_attachment(
    filename: str | None,
    content_type: str | None,
    payload: bytes | None,
) -> dict:
    """
    Perform limited static inspection of one attachment.

    Attachment bytes are inspected in memory only.
    They are not saved, executed, or returned.
    """
    if not isinstance(payload, bytes):
        payload = b""

    extension = _get_file_extension(filename)
    detected_type = _detect_file_signature(payload)

    return {
        "filename": filename,
        "content_type": content_type,
        "size": len(payload),
        "extension": extension,
        "sha256": hashlib.sha256(payload).hexdigest(),
        "detected_type": detected_type,
        "signature_mismatch": _get_signature_extension_mismatch(
            extension,
            detected_type,
        ),
    }


def analyze_attachment_signals(parsed_email: dict) -> dict:
    """
    Analyze extracted attachment metadata and return detection signals.

    This function identifies suspicious characteristics but does not
    assign risk points or make a phishing verdict.
    """
    attachments = parsed_email.get("attachments", [])

    if not isinstance(attachments, list):
        attachments = []

    analyzed_attachments = []

    for attachment in attachments:
        if not isinstance(attachment, dict):
            continue

        filename = attachment.get("filename")

        if not isinstance(filename, str):
            filename = ""

        extension = attachment.get("extension")

        if not isinstance(extension, str):
            extension = _get_file_extension(filename)
        else:
            extension = extension.lower()

        filename_parts = filename.lower().rsplit(".", 2)

        double_extension = (
            len(filename_parts) == 3
            and f".{filename_parts[-2]}" in DECEPTIVE_EXTENSIONS
            and f".{filename_parts[-1]}" in DANGEROUS_EXTENSIONS
        )

        dangerous_extension = extension in DANGEROUS_EXTENSIONS

        analyzed_attachments.append({
            "filename": filename or None,
            "content_type": attachment.get("content_type"),
            "size": attachment.get("size"),
            "extension": extension or None,
            "sha256": attachment.get("sha256"),
            "detected_type": attachment.get("detected_type"),
            "signature_mismatch": (
                attachment.get("signature_mismatch") is True
            ),
            "dangerous_extension": dangerous_extension,
            "double_extension": double_extension,
        })

    return {
        "total": len(analyzed_attachments),
        "attachments": analyzed_attachments,
    }