"""Authenticated, idempotent producer for the private ABH Gmail draft queue.

This module only enqueues a CREATE_DRAFT command. It never reads a mailbox,
creates a Gmail draft directly, sends a message, logs content, or retries
automatically after an ambiguous transport outcome.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Mapping

from .gmail_draft_approval import GmailDraftApprovalError, verify_approval_envelope
from urllib.parse import urlsplit, urlunsplit

from .outbound_guard import OutboundBlocked, ensure_outbound_safe


VERSION = 1
ENQUEUE_DOMAIN = b"ABH-GMAIL-ENQUEUE-V1\n"
ENQUEUE_ISSUER = "abh-enqueue-producer"
ENQUEUE_AUDIENCE = "abh-command-queue"
ENQUEUE_CLIENT_ID = "abh-command-producer"
MAX_TTL_MS = 120_000
MAX_REQUEST_BYTES = 24 * 1024
MAX_RESPONSE_BYTES = 4 * 1024
MAX_DRAFT_BODY_BYTES = 16 * 1024
_ID = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_RECIPIENT = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+=?^`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)


class GmailProducerError(RuntimeError):
    """Sanitized producer error; never includes secret or draft content."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class GmailEnqueueReceipt:
    kind: str
    command_id: str
    idempotency_key: str
    action: str = "CREATE_DRAFT"


Transport = Callable[[str, bytes, Mapping[str, str], float], tuple[int, bytes]]


def _validate_json(value: object, *, depth: int = 0) -> None:
    if depth > 12:
        raise GmailProducerError("json_depth_invalid")
    if value is None or isinstance(value, (str, bool)):
        return
    if isinstance(value, int) and not isinstance(value, bool):
        if abs(value) > 9_007_199_254_740_991:
            raise GmailProducerError("json_integer_out_of_range")
        return
    if isinstance(value, list):
        for item in value:
            _validate_json(item, depth=depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or key in {"__proto__", "constructor", "prototype"}:
                raise GmailProducerError("json_key_invalid")
            _validate_json(item, depth=depth + 1)
        return
    # Floats and custom objects are rejected so Python and Worker canonical JSON
    # cannot disagree about number formatting or object serialization.
    raise GmailProducerError("json_value_invalid")


def _canonical_json(value: object) -> bytes:
    _validate_json(value)
    try:
        return json.dumps(
            value, sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeError):
        raise GmailProducerError("json_encoding_invalid") from None


def _valid_id(value: object) -> bool:
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def _command_id(idempotency_key: str) -> str:
    digest = hashlib.sha256(b"abh-gmail-command-v1:" + idempotency_key.encode("ascii")).hexdigest()
    return digest[:32]


def _enqueue_url(endpoint: str) -> str:
    if not isinstance(endpoint, str) or not endpoint.strip():
        raise GmailProducerError("endpoint_invalid")
    try:
        parts = urlsplit(endpoint.strip())
        if (parts.scheme != "https" or not parts.hostname or parts.username or parts.password
                or parts.query or parts.fragment or parts.path not in {"", "/", "/internal/bridge/enqueue"}):
            raise GmailProducerError("endpoint_invalid")
        return urlunsplit(("https", parts.netloc, "/internal/bridge/enqueue", "", ""))
    except ValueError:
        raise GmailProducerError("endpoint_invalid") from None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        # A signed request body must never be forwarded to a redirect target.
        return None


def _urlopen_transport(
    url: str, body: bytes, headers: Mapping[str, str], timeout: float,
) -> tuple[int, bytes]:
    request = urllib.request.Request(url, data=body, headers=dict(headers), method="POST")
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            return int(response.status), response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as error:
        return int(error.code), error.read(MAX_RESPONSE_BYTES + 1)
    except (urllib.error.URLError, TimeoutError, OSError):
        raise GmailProducerError("transport_unavailable") from None


class GmailCommandProducer:
    """Enqueue approved Gmail drafts through the private HMAC Worker endpoint."""

    def __init__(
        self,
        endpoint: str,
        secret: str,
        *,
        approval_key: str,
        transport: Transport | None = None,
        timeout: float = 8.0,
        now_ms: Callable[[], int] | None = None,
    ) -> None:
        self._endpoint = _enqueue_url(endpoint)
        if not isinstance(secret, str) or len(secret.encode("utf-8")) < 32:
            raise GmailProducerError("secret_invalid")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.1 <= timeout <= 30:
            raise GmailProducerError("timeout_invalid")
        if transport is not None and not callable(transport):
            raise GmailProducerError("transport_invalid")
        if now_ms is not None and not callable(now_ms):
            raise GmailProducerError("clock_invalid")
        if not isinstance(approval_key, str) or len(approval_key.encode("utf-8")) < 32:
            raise GmailProducerError("approval_key_invalid")
        self._secret = secret.encode("utf-8")
        self._approval_key = approval_key
        self._transport = transport or _urlopen_transport
        self._timeout = float(timeout)
        self._now_ms = now_ms or (lambda: time.time_ns() // 1_000_000)

    @classmethod
    def from_environment(
        cls,
        *,
        transport: Transport | None = None,
        now_ms: Callable[[], int] | None = None,
    ) -> "GmailCommandProducer":
        endpoint = os.environ.get("ABH_GMAIL_BRIDGE_URL", "")
        secret = os.environ.get("ABH_GMAIL_ENQUEUE_SECRET", "")
        approval_key = os.environ.get("ABH_GMAIL_DRAFT_APPROVAL_HMAC_KEY", "")
        if not endpoint or not secret:
            raise GmailProducerError("producer_not_configured")
        if not approval_key:
            raise GmailProducerError("approval_verifier_not_configured")
        return cls(endpoint, secret, approval_key=approval_key, transport=transport, now_ms=now_ms)

    @staticmethod
    def _validate_draft(recipient: str, subject: str, body: str) -> None:
        if not isinstance(recipient, str) or len(recipient) > 254 or not _RECIPIENT.fullmatch(recipient):
            raise GmailProducerError("recipient_invalid")
        if not isinstance(subject, str) or not subject.strip():
            raise GmailProducerError("subject_invalid")
        if not isinstance(body, str):
            raise GmailProducerError("body_invalid")
        try:
            subject_units = len(subject.encode("utf-16-le")) // 2
            body_bytes = len(body.encode("utf-8"))
        except UnicodeEncodeError:
            raise GmailProducerError("draft_text_invalid") from None
        if subject_units > 200 or re.search(r"[\r\n\x00-\x1f\x7f]", subject):
            raise GmailProducerError("subject_invalid")
        if body_bytes > MAX_DRAFT_BODY_BYTES or "\x00" in body:
            raise GmailProducerError("body_invalid")
        try:
            ensure_outbound_safe(subject + "\n" + body, channel="gmail_draft")
        except OutboundBlocked:
            raise GmailProducerError("outbound_content_blocked") from None

    def enqueue_draft(
        self,
        *,
        draft_id: str,
        recipient: str,
        subject: str,
        body: str,
        owner_approval: Mapping[str, object],
    ) -> GmailEnqueueReceipt:
        """Queue one exact draft only when a persisted, signed owner approval verifies.

        The approval ID is also the queue idempotency key. Retrying the same
        approval is safe; changing any bound draft/contact field is rejected.
        """
        if not isinstance(draft_id, str) or not draft_id or len(draft_id) > 256:
            raise GmailProducerError("draft_id_invalid")
        self._validate_draft(recipient, subject, body)
        if not isinstance(owner_approval, Mapping):
            raise GmailProducerError("approval_envelope_schema_invalid")
        try:
            now_value = self._now_ms()
            if isinstance(now_value, bool) or not isinstance(now_value, int) or now_value < 0:
                raise GmailProducerError("clock_invalid")
            approved = verify_approval_envelope(
                dict(owner_approval),
                key=self._approval_key,
                draft_id=draft_id,
                recipient=recipient,
                subject=subject,
                body=body,
                now=datetime.fromtimestamp(now_value / 1000, tz=timezone.utc),
            )
        except GmailDraftApprovalError as exc:
            raise GmailProducerError(str(exc)) from None
        except (OverflowError, OSError, ValueError):
            raise GmailProducerError("clock_invalid") from None
        idempotency_key = approved["approval_id"]
        if not _valid_id(idempotency_key):
            raise GmailProducerError("approval_id_invalid")
        issued_at_ms = now_value
        command_id = _command_id(idempotency_key)
        owner_envelope = dict(owner_approval)
        _validate_json(owner_envelope)
        unsigned = {
            "v": VERSION,
            "type": "ENQUEUE",
            "issuer": ENQUEUE_ISSUER,
            "audience": ENQUEUE_AUDIENCE,
            "clientId": ENQUEUE_CLIENT_ID,
            "commandId": _command_id(idempotency_key),
            "idempotencyKey": idempotency_key,
            "action": "CREATE_DRAFT",
            "draftId": draft_id,
            "ownerApproval": owner_envelope,
            "payload": {"to": recipient, "subject": subject, "body": body},
            "issuedAtMs": issued_at_ms,
            "expiresAtMs": issued_at_ms + MAX_TTL_MS,
        }
        signature = base64.urlsafe_b64encode(
            hmac.new(self._secret, ENQUEUE_DOMAIN + _canonical_json(unsigned), hashlib.sha256).digest()
        ).decode("ascii").rstrip("=")
        envelope = {**unsigned, "signature": signature}
        request_body = json.dumps(
            envelope, separators=(",", ":"), ensure_ascii=False, allow_nan=False,
        ).encode("utf-8")
        if len(request_body) > MAX_REQUEST_BYTES:
            raise GmailProducerError("request_too_large")

        try:
            status, response_body = self._transport(
                self._endpoint,
                request_body,
                {"Content-Type": "application/json", "Accept": "application/json"},
                self._timeout,
            )
        except GmailProducerError:
            raise
        except Exception:
            raise GmailProducerError("transport_unavailable") from None
        if (not isinstance(status, int) or isinstance(status, bool) or not isinstance(response_body, bytes)):
            raise GmailProducerError("transport_response_invalid")
        if len(response_body) > MAX_RESPONSE_BYTES:
            raise GmailProducerError("response_too_large")
        if status == 409:
            raise GmailProducerError("idempotency_conflict")
        if status < 200 or status >= 300:
            raise GmailProducerError("remote_unavailable" if status >= 500 else "remote_rejected")
        try:
            result = json.loads(response_body)
        except (TypeError, ValueError, UnicodeError):
            raise GmailProducerError("response_invalid") from None
        if (not isinstance(result, dict) or set(result) != {"kind", "commandId"}
                or result.get("kind") not in {"accepted", "duplicate"}
                or result.get("commandId") != command_id):
            raise GmailProducerError("response_invalid")
        return GmailEnqueueReceipt(
            kind=result["kind"],
            command_id=command_id,
            idempotency_key=idempotency_key,
        )
