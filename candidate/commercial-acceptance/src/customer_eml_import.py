"""Offline, standard-library-only parser for owner-exported .eml files.

Parsed headers and bodies are untrusted observations, never proof of mailbox
ownership, sender authentication, consent, or permission to contact.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime
from typing import Any


IMPORT_STATE = "OWNER_IMPORTED_UNVERIFIED"
PARSER_VERSION = "abh-eml-import-v1"
DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_BODY_CHARS = 64 * 1024
REVIEW_SENSITIVE_HEADERS = frozenset({
    "from", "reply-to", "to", "cc", "subject", "date", "message-id",
    "in-reply-to", "references", "authentication-results",
})


class EmlImportError(ValueError):
    """Raised when an exported message cannot be safely bounded for parsing."""


def _header_values(message: Any, name: str) -> list[str]:
    values = message.get_all(name, [])
    return [str(value) for value in values if value is not None]


def _duplicate_review_headers(message: Any) -> list[str]:
    counts: dict[str, int] = {}
    for name, _value in message.raw_items():
        normalized = name.lower()
        if normalized in REVIEW_SENSITIVE_HEADERS:
            counts[normalized] = counts.get(normalized, 0) + 1
    return sorted(name for name, count in counts.items() if count > 1)


def _addresses(message: Any, name: str) -> list[dict[str, str]]:
    parsed = getaddresses(_header_values(message, name))
    return [
        {"name": display_name, "address": address}
        for display_name, address in parsed
        if address
    ]


def _plain_text_body(message: Any, *, max_chars: int) -> str:
    chunks: list[str] = []
    remaining = max_chars
    pending = [message]

    # Iterative traversal avoids adding Python call-stack depth for nested MIME.
    while pending and remaining > 0:
        part = pending.pop()
        # Never descend into an attached message or an attachment container:
        # otherwise its nested text/plain body could leak into the message body.
        if (part.get_content_disposition() == "attachment" or part.get_filename()
                or part.get_content_type().lower() == "message/rfc822"):
            continue
        if part.is_multipart():
            pending.extend(reversed(list(part.iter_parts())))
            continue
        if part.get_content_type().lower() != "text/plain":
            continue
        try:
            content = part.get_content()
            if not isinstance(content, str):
                payload = part.get_payload(decode=True) or b""
                charset = part.get_content_charset() or "utf-8"
                content = payload.decode(charset, errors="replace")
        except (LookupError, UnicodeError, AttributeError):
            payload = part.get_payload(decode=True) or b""
            content = payload.decode("utf-8", errors="replace")
        if content:
            selected = content[:remaining]
            chunks.append(selected)
            remaining -= len(selected)

    return "\n".join(chunks)



def _review_warnings(message: Any, from_addresses: list[dict[str, str]]) -> list[str]:
    warnings: set[str] = set()
    message_ids = _header_values(message, "Message-ID")
    if (len(message_ids) != 1 or not message_ids[0].strip()
            or not message_ids[0].strip().startswith("<")
            or not message_ids[0].strip().endswith(">")
            or "@" not in message_ids[0]):
        warnings.add("message_id_missing_or_malformed")

    from_headers = _header_values(message, "From")
    if len(from_headers) != 1 or len(from_addresses) != 1:
        warnings.add("from_missing_or_ambiguous")

    date_headers = _header_values(message, "Date")
    if len(date_headers) != 1:
        warnings.add("date_missing_or_ambiguous")
    else:
        try:
            parsed_date = parsedate_to_datetime(date_headers[0])
        except (TypeError, ValueError, OverflowError):
            parsed_date = None
        if parsed_date is None or parsed_date.tzinfo is None or parsed_date.utcoffset() is None:
            warnings.add("date_missing_or_invalid")

    if _duplicate_review_headers(message):
        warnings.add("duplicate_sensitive_headers")
    return sorted(warnings)

def parse_eml_bytes(
    raw: bytes,
    *,
    imported_at: datetime | None = None,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_body_chars: int = DEFAULT_MAX_BODY_CHARS,
) -> dict[str, Any]:
    """Parse a bounded .eml byte string into an explicitly unverified record.

    This function performs no file I/O, network I/O, Gmail access, attachment
    extraction, trust promotion, consent inference, or outbound action.
    """
    if not isinstance(raw, bytes) or not raw:
        raise EmlImportError("eml_bytes_required")
    if (not isinstance(max_file_bytes, int) or isinstance(max_file_bytes, bool)
            or max_file_bytes < 1 or max_file_bytes > DEFAULT_MAX_FILE_BYTES):
        raise EmlImportError("max_file_bytes_invalid")
    if (not isinstance(max_body_chars, int) or isinstance(max_body_chars, bool)
            or max_body_chars < 0 or max_body_chars > DEFAULT_MAX_BODY_CHARS):
        raise EmlImportError("max_body_chars_invalid")
    if len(raw) > max_file_bytes:
        raise EmlImportError("eml_file_too_large")
    if imported_at is None:
        imported_at = datetime.now(timezone.utc)
    if (not isinstance(imported_at, datetime) or imported_at.tzinfo is None
            or imported_at.utcoffset() is None):
        raise EmlImportError("imported_at_must_be_timezone_aware")

    try:
        message = BytesParser(policy=policy.default).parsebytes(raw)
    except (TypeError, ValueError, UnicodeError) as exc:
        raise EmlImportError("eml_parse_failed") from exc

    from_addresses = _addresses(message, "From")
    return {
        "import_state": IMPORT_STATE,
        "parser_version": PARSER_VERSION,
        "source_file_sha256": hashlib.sha256(raw).hexdigest(),
        "source_file_bytes": len(raw),
        "imported_at": imported_at.astimezone(timezone.utc).isoformat(),
        "message_id": str(message.get("Message-ID", ""))[:998],
        "in_reply_to": str(message.get("In-Reply-To", ""))[:998],
        "references": str(message.get("References", ""))[:4096],
        "date_header": str(message.get("Date", ""))[:998],
        "subject": str(message.get("Subject", ""))[:998],
        "from": from_addresses,
        "reply_to": _addresses(message, "Reply-To"),
        "to": _addresses(message, "To"),
        "cc": _addresses(message, "Cc"),
        "duplicate_review_headers": _duplicate_review_headers(message),
        "review_warnings": _review_warnings(message, from_addresses),
        "body_text": _plain_text_body(message, max_chars=max_body_chars),
        "authentication_headers_unverified": _header_values(message, "Authentication-Results"),
        "trust_status": "UNVERIFIED_REQUIRES_OWNER_REVIEW",
    }
