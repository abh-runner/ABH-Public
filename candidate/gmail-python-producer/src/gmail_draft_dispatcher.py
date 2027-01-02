"""D1-backed, owner-approved Gmail draft dispatch.

Only an exact, unexpired, unrevoked approval row can reach the enqueue producer.
The D1 approval row is append-only; retries reuse its approval ID as the queue
idempotency key. This module never sends mail or creates a Gmail draft directly.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any

from autonomous_bounty_hunter.gmail_command_producer import GmailCommandProducer, GmailProducerError
from autonomous_bounty_hunter.gmail_draft_approval import (
    GmailDraftApprovalError,
    approval_envelope,
    verify_approval_row,
)


class GmailDraftDispatchError(RuntimeError):
    """Stable, sanitized failure from the owner-approved dispatch boundary."""


async def dispatch_approved_gmail_draft(
    database: Any,
    approval_id: str,
    *,
    producer: GmailCommandProducer | None = None,
    approval_key: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Load and verify one persisted owner approval, then idempotently enqueue it.

    The owner HMAC key is used only for verification in the trusted runtime. The
    producer receives the signed envelope and the Worker independently verifies
    it before the Durable Object accepts CREATE_DRAFT.
    """
    if not isinstance(approval_id, str) or len(approval_id) != 32 or any(ch not in "0123456789abcdef" for ch in approval_id):
        raise GmailDraftDispatchError("approval_id_invalid")
    key = approval_key if approval_key is not None else os.environ.get("ABH_GMAIL_DRAFT_APPROVAL_HMAC_KEY")
    if not isinstance(key, str) or len(key.encode("utf-8")) < 32:
        raise GmailDraftDispatchError("approval_verifier_not_configured")
    observed = now or datetime.now(timezone.utc)
    if observed.tzinfo is None or observed.utcoffset() is None:
        raise GmailDraftDispatchError("dispatch_clock_invalid")
    observed = observed.astimezone(timezone.utc)

    approval_row = await database.prepare(
        """SELECT approval_id,draft_id,source_content_hash,approval_json,signature,
                  approved_by,approved_at,expires_at,created_at
           FROM abh_gmail_draft_approvals WHERE approval_id=? LIMIT 1"""
    ).bind(approval_id).first()
    if not isinstance(approval_row, dict):
        raise GmailDraftDispatchError("approval_not_found")

    draft_row = await database.prepare(
        """SELECT draft_id,content_hash,draft_json,status
           FROM abh_commercial_offer_drafts WHERE draft_id=? LIMIT 1"""
    ).bind(approval_row.get("draft_id")).first()
    if not isinstance(draft_row, dict):
        raise GmailDraftDispatchError("commercial_draft_not_found")

    revoked_row = await database.prepare(
        "SELECT revocation_id FROM abh_gmail_draft_approval_revocations WHERE approval_id=? LIMIT 1"
    ).bind(approval_id).first()
    revoked = isinstance(revoked_row, dict)

    try:
        verified = verify_approval_row(
            approval_row, draft_row=draft_row, key=key, now=observed, revoked=revoked,
        )
        draft = json.loads(draft_row["draft_json"])
        envelope = approval_envelope(approval_row)
    except (GmailDraftApprovalError, ValueError, TypeError, KeyError, RecursionError) as exc:
        raise GmailDraftDispatchError(str(exc)[:100] or "approval_invalid") from None

    if verified["approval_id"] != approval_id:
        raise GmailDraftDispatchError("approval_id_binding_mismatch")
    if producer is None:
        try:
            producer = GmailCommandProducer.from_environment()
        except GmailProducerError as exc:
            raise GmailDraftDispatchError(str(exc)[:100]) from None

    try:
        receipt = producer.enqueue_draft(
            draft_id=verified["draft_id"],
            recipient=verified["recipient"],
            subject=verified["subject"],
            body=draft["outreach_message_draft"],
            owner_approval=envelope,
        )
    except GmailProducerError as exc:
        code = str(exc)[:100] or "enqueue_failed"
        if code in {"transport_unavailable", "remote_unavailable", "timeout"}:
            return {
                "status": "ENQUEUE_OUTCOME_UNKNOWN",
                "reason": code,
                "approval_id": approval_id,
                "draft_id": verified["draft_id"],
                "retry_with_same_approval_id": True,
                "gmail_action": False,
                "external_actions": True,
            }
        return {
            "status": "BLOCKED",
            "reason": code,
            "approval_id": approval_id,
            "draft_id": verified["draft_id"],
            "retry_with_same_approval_id": False,
            "gmail_action": False,
            "external_actions": False,
        }

    return {
        "status": "QUEUED" if receipt.kind == "accepted" else "DUPLICATE",
        "approval_id": approval_id,
        "draft_id": verified["draft_id"],
        "command_id": receipt.command_id,
        "gmail_action": False,
        "external_actions": True,
    }
