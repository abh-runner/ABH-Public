"""Per-draft owner approval for Gmail draft creation.

The owner signs one exact commercial-offer draft, recipient and subject offline.
The signed row is persisted in D1; the runtime re-verifies it before enqueue.
This approval authorizes CREATE_DRAFT only, never SEND.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import sys
from datetime import datetime, timedelta, timezone
from typing import Any

APPROVAL_VERSION = 1
APPROVAL_DOMAIN = b"ABH-GMAIL-DRAFT-APPROVAL-V1\n"
MAX_LIFETIME = timedelta(hours=24)
MIN_KEY_BYTES = 32
PAYLOAD_FIELDS = frozenset({
    "version", "draft_id", "source_content_hash", "recipient", "subject",
    "body_sha256", "approved_by", "approved_at", "expires_at",
})
_ENVELOPE_FIELDS = frozenset({"approvalId", "approval", "signature"})
_EMAIL = re.compile(r"^[^\s@<>]{1,128}@[^\s@<>.]+(?:\.[^\s@<>.]+)+$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX32 = re.compile(r"^[0-9a-f]{32}$")


class GmailDraftApprovalError(ValueError):
    """Stable fail-closed reason for an invalid or unusable owner approval."""


def canonical(value: Any) -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError, RecursionError):
        raise GmailDraftApprovalError("approval_payload_not_canonicalizable") from None


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def load_key(raw: Any) -> bytes:
    if not isinstance(raw, str) or len(raw.encode("utf-8")) < MIN_KEY_BYTES:
        raise GmailDraftApprovalError("approval_key_missing_or_weak")
    return raw.encode("utf-8")


def _aware(value: Any, field: str) -> datetime:
    if not isinstance(value, str):
        raise GmailDraftApprovalError(f"{field}_invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise GmailDraftApprovalError(f"{field}_invalid") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise GmailDraftApprovalError(f"{field}_timezone_required")
    return parsed.astimezone(timezone.utc)


def _draft_from_row(row: Any) -> dict[str, Any]:
    if not isinstance(row, dict):
        raise GmailDraftApprovalError("commercial_draft_row_invalid")
    raw = row.get("draft_json")
    try:
        draft = json.loads(raw) if isinstance(raw, str) else raw
    except (ValueError, TypeError, RecursionError):
        raise GmailDraftApprovalError("commercial_draft_json_invalid") from None
    if not isinstance(draft, dict):
        raise GmailDraftApprovalError("commercial_draft_json_invalid")
    content_hash = row.get("content_hash")
    if not isinstance(content_hash, str) or not _HEX64.fullmatch(content_hash):
        raise GmailDraftApprovalError("commercial_draft_hash_invalid")
    if draft.get("content_hash") != content_hash:
        raise GmailDraftApprovalError("commercial_draft_hash_mismatch")
    base = dict(draft)
    base.pop("content_hash", None)
    if sha256_hex(canonical(base)) != content_hash:
        raise GmailDraftApprovalError("commercial_draft_hash_mismatch")
    draft_id = row.get("draft_id")
    if not isinstance(draft_id, str) or draft_id != f"{draft.get('lead_id')}:{content_hash}":
        raise GmailDraftApprovalError("commercial_draft_id_mismatch")
    body = draft.get("outreach_message_draft")
    if not isinstance(body, str) or not 40 <= len(body) <= 10_000:
        raise GmailDraftApprovalError("commercial_draft_body_invalid")
    return draft


def _validate_contact(recipient: Any, subject: Any, approved_by: Any) -> tuple[str, str, str]:
    if not isinstance(recipient, str) or not _EMAIL.fullmatch(recipient.strip()) or len(recipient) > 254:
        raise GmailDraftApprovalError("approval_recipient_invalid")
    if not isinstance(subject, str) or not subject.strip() or len(subject) > 200 or any(ord(ch) < 32 for ch in subject):
        raise GmailDraftApprovalError("approval_subject_invalid")
    if not isinstance(approved_by, str) or not approved_by.strip() or len(approved_by) > 200:
        raise GmailDraftApprovalError("approval_owner_invalid")
    return recipient.strip(), subject.strip(), approved_by.strip()


def build_payload(*, draft_row: dict[str, Any], recipient: str, subject: str,
                  approved_by: str, approved_at: datetime, ttl: timedelta) -> dict[str, Any]:
    if draft_row.get("status") not in {"DRAFT_NEEDS_OWNER_REVIEW", "APPROVED_FOR_CONTACT"}:
        raise GmailDraftApprovalError("commercial_draft_not_awaiting_owner_review")
    draft = _draft_from_row(draft_row)
    recipient, subject, approved_by = _validate_contact(recipient, subject, approved_by)
    if not isinstance(approved_at, datetime) or approved_at.tzinfo is None or approved_at.utcoffset() is None:
        raise GmailDraftApprovalError("approved_at_timezone_required")
    if not isinstance(ttl, timedelta) or ttl <= timedelta(0) or ttl > MAX_LIFETIME:
        raise GmailDraftApprovalError("approval_lifetime_invalid")
    start = approved_at.astimezone(timezone.utc)
    return {
        "version": APPROVAL_VERSION,
        "draft_id": draft_row["draft_id"],
        "source_content_hash": draft_row["content_hash"],
        "recipient": recipient,
        "subject": subject,
        "body_sha256": sha256_hex(draft["outreach_message_draft"]),
        "approved_by": approved_by,
        "approved_at": start.isoformat(),
        "expires_at": (start + ttl).isoformat(),
    }


def sign_payload(payload: dict[str, Any], key: Any) -> str:
    return hmac.new(load_key(key), APPROVAL_DOMAIN + canonical(payload).encode("utf-8"), hashlib.sha256).hexdigest()


def build_approval_row(*, draft_row: dict[str, Any], recipient: str, subject: str,
                       approved_by: str, approved_at: datetime, ttl: timedelta, key: Any) -> dict[str, str]:
    """Owner-only helper: signs one exact draft/contact pair. Automated agents must never call it."""
    payload = build_payload(draft_row=draft_row, recipient=recipient, subject=subject,
                            approved_by=approved_by, approved_at=approved_at, ttl=ttl)
    approval_json = canonical(payload)
    signature = sign_payload(payload, key)
    approval_id = sha256_hex(approval_json + ":" + signature)[:32]
    return {
        "approval_id": approval_id,
        "draft_id": payload["draft_id"],
        "source_content_hash": payload["source_content_hash"],
        "approval_json": approval_json,
        "signature": signature,
        "approved_by": payload["approved_by"],
        "approved_at": payload["approved_at"],
        "expires_at": payload["expires_at"],
        "created_at": payload["approved_at"],
    }


def approval_envelope(row: dict[str, Any]) -> dict[str, Any]:
    """Return the compact signed envelope consumed by the producer and Worker."""
    try:
        payload = json.loads(row["approval_json"])
    except (KeyError, TypeError, ValueError, RecursionError):
        raise GmailDraftApprovalError("approval_record_invalid") from None
    return {"approvalId": row.get("approval_id"), "approval": payload, "signature": row.get("signature")}


def validate_approval_envelope(envelope: Any, *, draft_id: str, recipient: str,
                              subject: str, body: str, now: datetime | None = None) -> dict[str, Any]:
    """Validate structure and binding without possessing the owner HMAC key.

    The trusted Worker performs cryptographic verification. The ABH runtime
    intentionally receives no owner signing/verifier secret.
    """
    if not isinstance(envelope, dict) or set(envelope) != _ENVELOPE_FIELDS:
        raise GmailDraftApprovalError("approval_envelope_schema_invalid")
    payload = envelope.get("approval")
    signature = envelope.get("signature")
    approval_id = envelope.get("approvalId")
    if not isinstance(payload, dict) or set(payload) != PAYLOAD_FIELDS or payload.get("version") != APPROVAL_VERSION:
        raise GmailDraftApprovalError("approval_schema_invalid")
    if not isinstance(signature, str) or not re.fullmatch(r"[0-9a-f]{64}", signature):
        raise GmailDraftApprovalError("approval_signature_invalid")
    expected_id = sha256_hex(canonical(payload) + ":" + signature)[:32]
    if not isinstance(approval_id, str) or not _HEX32.fullmatch(approval_id) or not hmac.compare_digest(approval_id, expected_id):
        raise GmailDraftApprovalError("approval_id_mismatch")
    if payload.get("draft_id") != draft_id:
        raise GmailDraftApprovalError("approval_draft_id_mismatch")
    normalized_recipient, normalized_subject, _ = _validate_contact(
        payload.get("recipient"), payload.get("subject"), payload.get("approved_by"),
    )
    if normalized_recipient != recipient or normalized_subject != subject:
        raise GmailDraftApprovalError("approval_contact_binding_mismatch")
    if not isinstance(body, str) or payload.get("body_sha256") != sha256_hex(body):
        raise GmailDraftApprovalError("approval_body_binding_mismatch")
    if not isinstance(payload.get("source_content_hash"), str) or not _HEX64.fullmatch(payload["source_content_hash"]):
        raise GmailDraftApprovalError("approval_source_hash_invalid")
    approved_at = _aware(payload.get("approved_at"), "approved_at")
    expires_at = _aware(payload.get("expires_at"), "expires_at")
    if expires_at <= approved_at or expires_at - approved_at > MAX_LIFETIME:
        raise GmailDraftApprovalError("approval_lifetime_invalid")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise GmailDraftApprovalError("now_timezone_required")
    current = current.astimezone(timezone.utc)
    if approved_at > current:
        raise GmailDraftApprovalError("approval_not_yet_valid")
    if expires_at <= current:
        raise GmailDraftApprovalError("approval_expired")
    return {
        "approval_id": approval_id,
        "draft_id": draft_id,
        "source_content_hash": payload["source_content_hash"],
        "recipient": recipient,
        "subject": subject,
        "approved_by": payload["approved_by"],
        "approved_at": payload["approved_at"],
        "expires_at": payload["expires_at"],
    }


def verify_approval_envelope(envelope: Any, *, key: Any, draft_id: str, recipient: str,
                             subject: str, body: str, now: datetime | None = None) -> dict[str, Any]:
    """Owner-side helper that additionally verifies the HMAC signature."""
    result = validate_approval_envelope(
        envelope, draft_id=draft_id, recipient=recipient, subject=subject, body=body, now=now,
    )
    payload = envelope["approval"]
    if not hmac.compare_digest(sign_payload(payload, key), envelope["signature"]):
        raise GmailDraftApprovalError("approval_signature_invalid")
    return result

def verify_approval_row(row: Any, *, draft_row: Any,
                        now: datetime | None = None, revoked: bool = False) -> dict[str, Any]:
    if revoked:
        raise GmailDraftApprovalError("approval_revoked")
    if not isinstance(row, dict) or not isinstance(draft_row, dict):
        raise GmailDraftApprovalError("approval_record_invalid")
    if draft_row.get("status") != "APPROVED_FOR_CONTACT":
        raise GmailDraftApprovalError("commercial_draft_not_owner_approved")
    draft = _draft_from_row(draft_row)
    envelope = approval_envelope(row)
    result = validate_approval_envelope(
        envelope, draft_id=str(draft_row.get("draft_id", "")),
        recipient=str(envelope.get("approval", {}).get("recipient", "")),
        subject=str(envelope.get("approval", {}).get("subject", "")),
        body=draft["outreach_message_draft"], now=now,
    )
    payload = envelope["approval"]
    if row.get("approval_id") != result["approval_id"]:
        raise GmailDraftApprovalError("approval_row_id_mismatch")
    if row.get("draft_id") != payload.get("draft_id") or row.get("source_content_hash") != payload.get("source_content_hash"):
        raise GmailDraftApprovalError("approval_row_binding_mismatch")
    if row.get("approved_by") != payload.get("approved_by") or row.get("approved_at") != payload.get("approved_at") or row.get("expires_at") != payload.get("expires_at"):
        raise GmailDraftApprovalError("approval_row_metadata_mismatch")
    if draft_row.get("content_hash") != payload.get("source_content_hash"):
        raise GmailDraftApprovalError("approval_source_binding_mismatch")
    return result


def _sql(value: str) -> str:
    if not isinstance(value, str):
        raise GmailDraftApprovalError("sql_value_invalid")
    return "'" + value.replace("'", "''") + "'"


def approval_insert_sql(row: dict[str, str]) -> str:
    columns = ("approval_id", "draft_id", "source_content_hash", "approval_json", "signature",
               "approved_by", "approved_at", "expires_at", "created_at")
    if not isinstance(row, dict) or any(not isinstance(row.get(key), str) for key in columns):
        raise GmailDraftApprovalError("approval_row_invalid")
    return ("INSERT INTO abh_gmail_draft_approvals (" + ",".join(columns) + ") VALUES ("
            + ",".join(_sql(row[key]) for key in columns) + ");")


def approval_revocation_sql(*, approval_id: str, revoked_by: str, reason: str,
                            revoked_at: datetime | None = None) -> str:
    if (not isinstance(approval_id, str) or not _HEX32.fullmatch(approval_id)
            or not isinstance(revoked_by, str) or not revoked_by.strip()
            or not isinstance(reason, str) or not reason.strip()):
        raise GmailDraftApprovalError("revocation_fields_invalid")
    observed = revoked_at or datetime.now(timezone.utc)
    if not isinstance(observed, datetime) or observed.tzinfo is None or observed.utcoffset() is None:
        raise GmailDraftApprovalError("revocation_time_invalid")
    stamp = observed.astimezone(timezone.utc).isoformat()
    revocation_id = sha256_hex(approval_id + ":" + revoked_by + ":" + stamp)[:32]
    return ("INSERT INTO abh_gmail_draft_approval_revocations "
            "(revocation_id,approval_id,revoked_by,reason,created_at) VALUES ("
            + ",".join(_sql(value) for value in (revocation_id, approval_id, revoked_by.strip(), reason.strip(), stamp))
            + ");")


def _cli(argv: list[str]) -> int:  # pragma: no cover - owner-run signer; never called by ABH automation
    import argparse
    import os
    parser = argparse.ArgumentParser(description="OWNER-ONLY: sign one Gmail draft approval and print D1 SQL.")
    parser.add_argument("--draft-row-json-file", required=True, help="D1 row export with draft_id/content_hash/draft_json/status")
    parser.add_argument("--recipient", required=True)
    parser.add_argument("--subject", required=True)
    parser.add_argument("--approved-by", required=True)
    parser.add_argument("--ttl-hours", type=float, default=6.0)
    args = parser.parse_args(argv)
    with open(args.draft_row_json_file, encoding="utf-8") as handle:
        draft_row = json.load(handle)
    if not isinstance(draft_row, dict):
        raise SystemExit("draft row must be a JSON object")
    row = build_approval_row(
        draft_row=draft_row, recipient=args.recipient, subject=args.subject,
        approved_by=args.approved_by, approved_at=datetime.now(timezone.utc),
        ttl=timedelta(hours=args.ttl_hours),
        key=os.environ.get("ABH_GMAIL_DRAFT_APPROVAL_HMAC_KEY"),
    )
    print("# approval_id: " + row["approval_id"])
    print(approval_insert_sql(row))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_cli(sys.argv[1:]))
