"""Evidence-bound customer acceptance contract; validation is not proof of authority.

This contract deliberately remains separate from WorkState.ACCEPTED. Callers must
verify the accepting actor and evidence with the payer/platform before recording
commercial acceptance or creating a receivable.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit


class CommercialAcceptanceError(ValueError):
    """Raised when a commercial acceptance record is malformed or mismatched."""


_SHA256 = re.compile(r"^[a-f0-9]{64}$")
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_CURRENCY = re.compile(r"^[A-Z]{3}$")
_MAX_MINOR_UNITS = 9_223_372_036_854_775_807
_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_NON_PUBLIC_SUFFIXES = frozenset({
    "arpa", "corp", "home", "internal", "invalid", "lan", "local",
    "example", "localdomain", "localhost", "onion", "test",
})


def _text(value: object, field: str, *, limit: int = 200) -> str:
    # Non-canonical input is rejected, never silently trimmed, so that the
    # validated value and the returned value are always identical.
    if (not isinstance(value, str) or not value or value != value.strip()
            or len(value) > limit):
        raise CommercialAcceptanceError(f"{field}_invalid")
    return value


def _timestamp(value: object, field: str) -> datetime:
    if not isinstance(value, str):
        raise CommercialAcceptanceError(f"{field}_invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise CommercialAcceptanceError(f"{field}_invalid") from None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise CommercialAcceptanceError(f"{field}_timezone_required")
    return parsed.astimezone(timezone.utc)


def _digest(value: object, field: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise CommercialAcceptanceError(f"{field}_invalid")
    return value


def _is_public_hostname(hostname: str) -> bool:
    """Syntactic check only: no DNS resolution and no network access."""
    try:
        ipaddress.ip_address(hostname)
        return False  # IP literals are never accepted as evidence hosts.
    except ValueError:
        pass
    labels = hostname.split(".")
    return (len(labels) >= 2
            and all(_HOST_LABEL.fullmatch(label) for label in labels)
            and labels[-1][0].isalpha()
            and labels[-1] not in _NON_PUBLIC_SUFFIXES)


def _public_evidence_url(value: object) -> str:
    raw = _text(value, "acceptance_evidence_ref", limit=2048)
    # urlsplit drops tabs/newlines silently; reject them before parsing.
    if any(ord(char) <= 32 or ord(char) == 127 for char in raw) or chr(92) in raw:
        raise CommercialAcceptanceError("acceptance_evidence_ref_invalid")
    try:
        parsed = urlsplit(raw)
        port = parsed.port
    except ValueError:
        raise CommercialAcceptanceError("acceptance_evidence_ref_invalid") from None
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or port is not None
            or not _is_public_hostname(parsed.hostname)):
        raise CommercialAcceptanceError("acceptance_evidence_ref_invalid")
    return raw


def validate_commercial_acceptance(
    record: object,
    *,
    expected: dict[str, object],
    now: datetime | None = None,
) -> dict[str, object]:
    """Validate a payer-bound acceptance against immutable order/delivery facts.

    Required expected keys: service_order_id, payer_id, offer_id, offer_version,
    scope_sha256, delivered_artifact_sha256, acceptance_criteria_sha256,
    amount_minor, currency. This verifies data consistency only; it cannot
    authenticate the payer, actor, URL contents, settlement, or delegated authority.
    """
    if not isinstance(record, dict) or not isinstance(expected, dict):
        raise CommercialAcceptanceError("record_or_expected_invalid")
    required_expected = {
        "service_order_id", "payer_id", "offer_id", "offer_version",
        "scope_sha256", "delivered_artifact_sha256",
        "acceptance_criteria_sha256", "amount_minor", "currency",
    }
    if set(expected) != required_expected:
        raise CommercialAcceptanceError("expected_schema_invalid")
    required_record = {
        "acceptance_id", "service_order_id", "payer_id", "offer_id",
        "offer_version", "scope_sha256", "delivered_artifact_sha256",
        "acceptance_criteria_sha256", "accepted", "accepted_by",
        "accepted_at", "acceptance_evidence_ref", "amount_minor", "currency",
    }
    if set(record) != required_record:
        raise CommercialAcceptanceError("acceptance_schema_invalid")

    acceptance_id = _text(record["acceptance_id"], "acceptance_id")
    if not _ID.fullmatch(acceptance_id):
        raise CommercialAcceptanceError("acceptance_id_invalid")

    for key in ("service_order_id", "payer_id", "offer_id", "offer_version"):
        value = _text(record[key], key)
        if value != expected[key]:
            raise CommercialAcceptanceError(f"acceptance_binding_mismatch_{key}")
    for key in ("scope_sha256", "delivered_artifact_sha256", "acceptance_criteria_sha256"):
        value = _digest(record[key], key)
        if value != expected[key] or not isinstance(expected[key], str) or not _SHA256.fullmatch(expected[key]):
            raise CommercialAcceptanceError(f"acceptance_binding_mismatch_{key}")
    if record["accepted"] is not True:
        raise CommercialAcceptanceError("customer_acceptance_not_explicit")
    accepted_by = _text(record["accepted_by"], "accepted_by")
    accepted_at = _timestamp(record["accepted_at"], "accepted_at")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise CommercialAcceptanceError("now_timezone_required")
    current = current.astimezone(timezone.utc)
    if accepted_at > current:
        raise CommercialAcceptanceError("acceptance_timestamp_in_future")
    evidence_ref = _public_evidence_url(record["acceptance_evidence_ref"])
    amount = record["amount_minor"]
    expected_amount = expected["amount_minor"]
    if (isinstance(amount, bool) or not isinstance(amount, int)
            or isinstance(expected_amount, bool) or not isinstance(expected_amount, int)
            or amount < 0 or expected_amount < 0
            or amount > _MAX_MINOR_UNITS or expected_amount > _MAX_MINOR_UNITS):
        raise CommercialAcceptanceError("acceptance_amount_invalid")
    if amount != expected_amount:
        raise CommercialAcceptanceError("acceptance_amount_mismatch")
    currency = record["currency"]
    expected_currency = expected["currency"]
    if (not isinstance(currency, str) or not _CURRENCY.fullmatch(currency)
            or currency != expected_currency):
        raise CommercialAcceptanceError("acceptance_currency_mismatch")
    return {
        "valid": True,
        "acceptance_id": acceptance_id,
        "service_order_id": record["service_order_id"],
        "payer_id": record["payer_id"],
        "offer_id": record["offer_id"],
        "offer_version": record["offer_version"],
        "scope_sha256": record["scope_sha256"],
        "delivered_artifact_sha256": record["delivered_artifact_sha256"],
        "acceptance_criteria_sha256": record["acceptance_criteria_sha256"],
        "accepted_by": accepted_by,
        "accepted_at": accepted_at.isoformat(),
        "acceptance_evidence_ref": evidence_ref,
        "amount_minor": amount,
        "currency": currency,
        "work_state_accepted_is_not_a_substitute": True,
        "authority_verified": False,
        "payment_settled": False,
        "receivable_creation_authorized": False,
    }
