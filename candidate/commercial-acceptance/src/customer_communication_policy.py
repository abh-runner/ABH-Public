"""Deterministic, fail-closed policy evaluation for customer email (no transport).

This module evaluates a proposed message against policy inputs. It does not
authenticate a mailbox, verify consent/suppression evidence, send messages, or
grant transmission authority. Even an ALLOW result is only a policy decision;
send_authorized is always False until a separately reviewed transport boundary
performs trusted evidence checks and owner approval.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Mapping

POLICY_VERSION = "abh-customer-communication-v1"
_ALLOWED_ACTIONS = frozenset({
    "reply_to_inbound", "approved_proposal", "proposal_follow_up",
    "invoice_reminder",
})
_CONTACT_BASES = frozenset({"explicit_opt_in", "existing_customer_relationship"})
_ESCALATION_FLAGS = frozenset({
    "changes_legal_terms", "changes_scope", "changes_deadline",
    "requests_or_exposes_sensitive_data", "contains_credentials",
    "dispute_or_complaint", "refund_or_credit", "unapproved_payment_instruction",
})
# Conservative screening for price-bearing text when a reply has no structured amount.
_PRICE_TEXT = re.compile(
    r"(?:[$€£¥]\s*\d|\d[\d,.]*\s*(?:USD|EUR|GBP|TND|CAD|AUD|JPY)\b|"
    r"\b(?:price|pricing|cost|fee|charge|quote|invoice)\b)",
    re.IGNORECASE,
)


def _decision(status: str, reason: str) -> dict[str, Any]:
    return {
        "status": status,
        "reason": reason,
        "policy_version": POLICY_VERSION,
        # A policy decision is never transmission authority.
        "send_authorized": False,
    }


def evaluate_outbound_message(
    policy: Mapping[str, Any],
    message: Mapping[str, Any],
    *,
    counters: Mapping[str, Any],
    now: datetime,
) -> dict[str, Any]:
    """Return ALLOW, DENY, or ESCALATE for one prepared outbound email.

    Required policy keys: enabled, unattended_send_enabled, currency,
    min_amount_minor, max_amount_minor, max_messages_per_recipient_per_day,
    max_messages_global_per_day, quiet_start_utc, quiet_end_utc.
    Required message keys: action, recipient, recipient_approved, contact_basis,
    opt_out, suppressed, amount_minor, currency, flags.
    For a reply without a structured price, body_text is also required and screened
    conservatively for price language. The transport must re-check the final body.
    Counters: recipient_sent_today and global_sent_today.
    This is a policy decision only; a separate transport must enforce it atomically.
    """
    if not isinstance(policy, Mapping) or not isinstance(message, Mapping) or not isinstance(counters, Mapping):
        return _decision("DENY", "input_invalid")
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        return _decision("DENY", "time_invalid")
    try:
        now_utc = now.astimezone(timezone.utc)
        enabled = policy["enabled"] is True
        send_enabled = policy["unattended_send_enabled"] is True
        currency = policy["currency"]
        minimum = policy["min_amount_minor"]
        maximum = policy["max_amount_minor"]
        recipient_limit = policy["max_messages_per_recipient_per_day"]
        global_limit = policy["max_messages_global_per_day"]
        quiet_start = policy["quiet_start_utc"]
        quiet_end = policy["quiet_end_utc"]
        action = message["action"]
        recipient = message["recipient"]
        flags = message["flags"]
        recipient_sent = counters["recipient_sent_today"]
        global_sent = counters["global_sent_today"]
    except (KeyError, TypeError):
        return _decision("DENY", "policy_or_message_incomplete")
    if not enabled or not send_enabled:
        return _decision("DENY", "unattended_sending_disabled")
    if (not isinstance(currency, str) or len(currency) != 3 or not currency.isascii()
            or not currency.isalpha() or not currency.isupper()
            or not isinstance(minimum, int) or isinstance(minimum, bool) or minimum < 0
            or not isinstance(maximum, int) or isinstance(maximum, bool) or maximum < minimum
            or not isinstance(recipient_limit, int) or isinstance(recipient_limit, bool) or recipient_limit < 1
            or not isinstance(global_limit, int) or isinstance(global_limit, bool) or global_limit < 1
            or not isinstance(quiet_start, int) or isinstance(quiet_start, bool)
            or not isinstance(quiet_end, int) or isinstance(quiet_end, bool)
            or not 0 <= quiet_start <= 23 or not 0 <= quiet_end <= 23):
        return _decision("DENY", "policy_configuration_invalid")
    if not isinstance(action, str):
        return _decision("ESCALATE", "action_not_allowlisted")
    if not isinstance(recipient, str) or not recipient or recipient != recipient.strip():
        return _decision("DENY", "recipient_invalid")
    if (not isinstance(message.get("opt_out"), bool)
            or not isinstance(message.get("suppressed"), bool)):
        return _decision("DENY", "suppression_state_invalid")
    if message["opt_out"] or message["suppressed"]:
        return _decision("DENY", "recipient_suppressed")
    if message.get("recipient_approved") is not True:
        return _decision("DENY", "recipient_not_approved")
    if action not in _ALLOWED_ACTIONS:
        return _decision("ESCALATE", "action_not_allowlisted")
    if not isinstance(flags, (set, frozenset, list, tuple)) or any(not isinstance(x, str) for x in flags):
        return _decision("DENY", "message_flags_invalid")
    unknown_flags = set(flags) - _ESCALATION_FLAGS
    if unknown_flags:
        return _decision("DENY", "message_flags_unrecognized")
    if _ESCALATION_FLAGS.intersection(flags):
        return _decision("ESCALATE", "message_requires_owner_review")
    if action == "reply_to_inbound":
        if (not isinstance(message.get("inbound_message_id"), str)
                or not message["inbound_message_id"].strip()):
            return _decision("DENY", "inbound_message_reference_required")
    else:
        contact_basis = message.get("contact_basis")
        if not isinstance(contact_basis, str) or contact_basis not in _CONTACT_BASES:
            return _decision("DENY", "lawful_contact_basis_not_verified")
    amount = message.get("amount_minor")
    message_currency = message.get("currency")
    if amount is None and action == "reply_to_inbound":
        body_text = message.get("body_text")
        if not isinstance(body_text, str):
            return _decision("DENY", "price_free_reply_body_required")
        if message_currency is not None or _PRICE_TEXT.search(body_text):
            return _decision("ESCALATE", "unstructured_price_requires_owner_review")
    elif (not isinstance(amount, int) or isinstance(amount, bool) or amount < minimum
            or amount > maximum or message_currency != currency):
        return _decision("ESCALATE", "price_outside_approved_band_or_currency")
    if (not isinstance(recipient_sent, int) or isinstance(recipient_sent, bool) or recipient_sent < 0
            or not isinstance(global_sent, int) or isinstance(global_sent, bool) or global_sent < 0):
        return _decision("DENY", "send_counter_invalid")
    if recipient_sent >= recipient_limit:
        return _decision("DENY", "recipient_daily_limit_reached")
    if global_sent >= global_limit:
        return _decision("DENY", "global_daily_limit_reached")
    hour = now_utc.hour
    if quiet_start != quiet_end:
        quiet = (quiet_start <= hour < quiet_end if quiet_start < quiet_end
                 else hour >= quiet_start or hour < quiet_end)
        if quiet:
            return _decision("DENY", "quiet_hours")
    return _decision("ALLOW", "within_approved_policy")
