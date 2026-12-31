"""Durable, fail-closed customer communication reservations (no transport)."""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import datetime, timezone
from typing import Any, Mapping

from customer_communication_policy import evaluate_outbound_message


_QUOTA_STATES = ("RESERVED", "SENDING", "SENT", "FAILED", "UNCERTAIN")
_ALLOWED_ACTIONS = frozenset({"reply_to_inbound", "approved_proposal", "proposal_follow_up", "invoice_reminder"})
_OPAQUE_ID = re.compile(r"^[A-Za-z0-9._:-]{1,200}$")
_REASON_CODE = re.compile(r"^[a-z0-9_.:-]{1,80}$")


def _field(value: Any, name: str, default: Any = None) -> Any:
    if isinstance(value, Mapping):
        return value.get(name, default)
    try:
        return value[name]
    except (KeyError, TypeError, AttributeError):
        return getattr(value, name, default)


def _changes(result: Any) -> int:
    return int(_field(_field(result, "meta", {}), "changes", 0) or 0)


def _canonical(value: Any) -> str:
    def fallback(item: Any) -> Any:
        if isinstance(item, (set, frozenset, tuple)):
            return sorted(item, key=str) if not isinstance(item, tuple) else list(item)
        return str(item)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=fallback)


class CustomerCommunicationLedger:
    """D1-backed decision/outbox ledger. This class never performs network I/O."""

    def __init__(self, database: Any, *, recipient_hash_key: bytes) -> None:
        if database is None:
            raise ValueError("database_required")
        if not isinstance(recipient_hash_key, bytes) or len(recipient_hash_key) < 32:
            raise ValueError("recipient_hash_key_must_be_32_bytes")
        self._database = database
        self._recipient_hash_key = recipient_hash_key

    def _recipient_hash(self, recipient: Any) -> str:
        raw = recipient.encode("utf-8") if isinstance(recipient, str) else b"<invalid-recipient>"
        if isinstance(recipient, str) and recipient.count("@") == 1:
            local_part, domain = recipient.rsplit("@", 1)
            if local_part and domain and recipient == recipient.strip() and not any(ch.isspace() for ch in recipient):
                try:
                    canonical_domain = domain.encode("idna").decode("ascii").lower()
                except UnicodeError:
                    canonical_domain = domain.casefold()
                raw = f"{local_part}@{canonical_domain}".encode("utf-8")
        return hmac.new(self._recipient_hash_key, raw, hashlib.sha256).hexdigest()

    @staticmethod
    def _message_hash(message: Mapping[str, Any]) -> str:
        return hashlib.sha256(_canonical(message).encode("utf-8")).hexdigest()

    async def _existing(self, idempotency_key: str) -> Any:
        return await self._database.prepare(
            """SELECT idempotency_key, recipient_key_hash, message_sha256, policy_version,
                      action, decision, reason, state
               FROM abh_customer_communication_outbox
               WHERE idempotency_key = ? LIMIT 1"""
        ).bind(idempotency_key).first()

    @staticmethod
    def _same_identity(row: Any, *, recipient_hash: str, message_hash: str,
                       policy_version: str, action: str) -> bool:
        return (
            _field(row, "recipient_key_hash") == recipient_hash
            and _field(row, "message_sha256") == message_hash
            and _field(row, "policy_version") == policy_version
            and _field(row, "action") == action
        )

    async def evaluate_and_reserve(
        self, policy: Mapping[str, Any], message: Mapping[str, Any], *,
        idempotency_key: str, now: datetime,
    ) -> dict[str, Any]:
        """Persist one policy decision; ALLOW reservations consume quota atomically.

        The database insert itself checks global and per-recipient caps. The
        insert trigger writes the audit event in the same statement transaction.
        Denials/escalations are also persisted but do not consume quota.
        """
        if not isinstance(idempotency_key, str) or not _OPAQUE_ID.fullmatch(idempotency_key):
            raise ValueError("idempotency_key_invalid")
        if not isinstance(message, Mapping):
            raise ValueError("message_invalid")
        if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("now_must_be_timezone_aware")
        now_utc = now.astimezone(timezone.utc)
        stamp = now_utc.isoformat()
        utc_day = now_utc.date().isoformat()
        recipient_hash = self._recipient_hash(message.get("recipient"))
        message_hash = self._message_hash(message)
        action_value = message.get("action")
        action = action_value if isinstance(action_value, str) and action_value in _ALLOWED_ACTIONS else "invalid"
        decision = evaluate_outbound_message(
            policy, message,
            counters={"recipient_sent_today": 0, "global_sent_today": 0},
            now=now_utc,
        )
        policy_version = str(decision["policy_version"])
        status = decision["status"]
        reason = decision["reason"]

        existing = await self._existing(idempotency_key)
        if existing is not None:
            if not self._same_identity(
                existing, recipient_hash=recipient_hash, message_hash=message_hash,
                policy_version=policy_version, action=action,
            ):
                return {"status": "IDEMPOTENCY_CONFLICT", "send_authorized": False}
            return {
                "status": "REPLAY", "decision": _field(existing, "decision"),
                "reason": _field(existing, "reason"), "state": _field(existing, "state"),
                "send_authorized": False,
            }

        if status == "ALLOW":
            recipient_limit = policy["max_messages_per_recipient_per_day"]
            global_limit = policy["max_messages_global_per_day"]
            result = await self._database.prepare(
                """
                INSERT INTO abh_customer_communication_outbox (
                    idempotency_key, recipient_key_hash, message_sha256, policy_version,
                    action, utc_day, decision, reason, state, last_transition_reason,
                    created_at, updated_at
                )
                SELECT ?, ?, ?, ?, ?, ?, 'ALLOW', ?, 'RESERVED', ?, ?, ?
                WHERE
                    (SELECT COUNT(*) FROM abh_customer_communication_outbox
                     WHERE utc_day = ? AND state IN ('RESERVED','SENDING','SENT','FAILED','UNCERTAIN'))
                    < ?
                    AND
                    (SELECT COUNT(*) FROM abh_customer_communication_outbox
                     WHERE utc_day = ? AND recipient_key_hash = ?
                       AND state IN ('RESERVED','SENDING','SENT','FAILED','UNCERTAIN'))
                    < ?
                ON CONFLICT(idempotency_key) DO NOTHING
                """
            ).bind(
                idempotency_key, recipient_hash, message_hash, policy_version,
                action, utc_day, reason, "reserved", stamp, stamp,
                utc_day, global_limit, utc_day, recipient_hash, recipient_limit,
            ).run()
            if _changes(result) > 0:
                return {
                    "status": "RESERVED", "decision": "ALLOW", "reason": reason,
                    "state": "RESERVED", "send_authorized": False,
                }
            existing = await self._existing(idempotency_key)
            if existing is not None:
                if not self._same_identity(
                    existing, recipient_hash=recipient_hash, message_hash=message_hash,
                    policy_version=policy_version, action=action,
                ):
                    return {"status": "IDEMPOTENCY_CONFLICT", "send_authorized": False}
                return {
                    "status": "REPLAY", "decision": _field(existing, "decision"),
                    "reason": _field(existing, "reason"), "state": _field(existing, "state"),
                    "send_authorized": False,
                }
            global_count = await self._count(utc_day=utc_day)
            recipient_count = await self._count(utc_day=utc_day, recipient_hash=recipient_hash)
            if recipient_count >= recipient_limit:
                status, reason = "DENY", "recipient_daily_limit_reached"
            elif global_count >= global_limit:
                status, reason = "DENY", "global_daily_limit_reached"
            else:
                return {"status": "RETRYABLE_DB_CONFLICT", "send_authorized": False}

        state = "DENIED" if status == "DENY" else "ESCALATED"
        result = await self._database.prepare(
            """INSERT INTO abh_customer_communication_outbox (
                   idempotency_key, recipient_key_hash, message_sha256, policy_version,
                   action, utc_day, decision, reason, state, last_transition_reason,
                   created_at, updated_at
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(idempotency_key) DO NOTHING"""
        ).bind(
            idempotency_key, recipient_hash, message_hash, policy_version,
            action, utc_day, status, reason, state, reason, stamp, stamp,
        ).run()
        if _changes(result) == 0:
            existing = await self._existing(idempotency_key)
            if existing is None or not self._same_identity(
                existing, recipient_hash=recipient_hash, message_hash=message_hash,
                policy_version=policy_version, action=action,
            ):
                return {"status": "IDEMPOTENCY_CONFLICT", "send_authorized": False}
            return {
                "status": "REPLAY", "decision": _field(existing, "decision"),
                "reason": _field(existing, "reason"), "state": _field(existing, "state"),
                "send_authorized": False,
            }
        return {
            "status": status, "decision": status, "reason": reason,
            "state": state, "send_authorized": False,
        }

    async def _count(self, *, utc_day: str, recipient_hash: str | None = None) -> int:
        if recipient_hash is None:
            row = await self._database.prepare(
                """SELECT COUNT(*) AS total FROM abh_customer_communication_outbox
                   WHERE utc_day = ?
                     AND state IN ('RESERVED','SENDING','SENT','FAILED','UNCERTAIN')"""
            ).bind(utc_day).first()
        else:
            row = await self._database.prepare(
                """SELECT COUNT(*) AS total FROM abh_customer_communication_outbox
                   WHERE utc_day = ? AND recipient_key_hash = ?
                     AND state IN ('RESERVED','SENDING','SENT','FAILED','UNCERTAIN')"""
            ).bind(utc_day, recipient_hash).first()
        return int(_field(row, "total", 0) or 0)

    async def transition(
        self, *, idempotency_key: str, expected_state: str, new_state: str,
        reason: str, now: datetime,
    ) -> bool:
        """Conditionally persist a state transition. Does not call a provider."""
        allowed = {
            ("RESERVED", "SENDING"), ("RESERVED", "ESCALATED"),
            ("SENDING", "SENT"), ("SENDING", "FAILED"), ("SENDING", "UNCERTAIN"),
        }
        if (expected_state, new_state) not in allowed:
            raise ValueError("communication_state_transition_invalid")
        if not isinstance(reason, str) or not _REASON_CODE.fullmatch(reason):
            raise ValueError("transition_reason_invalid")
        if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
            raise ValueError("now_must_be_timezone_aware")
        result = await self._database.prepare(
            """UPDATE abh_customer_communication_outbox
               SET state = ?, last_transition_reason = ?, updated_at = ?
               WHERE idempotency_key = ? AND state = ? AND updated_at <= ?"""
        ).bind(new_state, reason, now.astimezone(timezone.utc).isoformat(),
               idempotency_key, expected_state, now.astimezone(timezone.utc).isoformat()).run()
        return _changes(result) > 0

    async def recover_stale_sending(
        self, *, stale_before: datetime, now: datetime,
    ) -> int:
        """Mark unresolved SENDING rows UNCERTAIN; never requeue or resend them."""
        for value in (stale_before, now):
            if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
                raise ValueError("recovery_times_must_be_timezone_aware")
        cutoff = stale_before.astimezone(timezone.utc).isoformat()
        stamp = now.astimezone(timezone.utc).isoformat()
        if cutoff > stamp:
            raise ValueError("stale_before_must_not_be_after_now")
        result = await self._database.prepare(
            """UPDATE abh_customer_communication_outbox
               SET state = 'UNCERTAIN',
                   last_transition_reason = 'recovery_after_unresolved_send',
                   updated_at = ?
               WHERE state = 'SENDING' AND updated_at <= ?
               RETURNING idempotency_key"""
        ).bind(stamp, cutoff).all()
        # D1 reports trigger side effects in meta.changes. RETURNING counts only
        # the outbox rows actually transitioned, independent of audit-trigger writes.
        return len(_field(result, "results", []) or [])
