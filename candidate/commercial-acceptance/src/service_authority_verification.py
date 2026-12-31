"""Owner-signed authority over one persisted, verified acceptance (slice 3b).

The label-based verification in ``service_acceptance_store`` proves nothing about who typed
it. Here the owner signs the exact stored facts with an HMAC key that only the owner and the
verifying runtime hold. Agents must never receive that key.

What a valid signature proves: a holder of the key approved these facts before expiry.
What it does NOT prove: that the customer is who ``payer_id`` says, or that money moved.
Default is deny: without a configured key nothing is authorized. Nothing here writes to the
database, creates a receivable or contacts anyone.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping

from commercial_acceptance_contract import CommercialAcceptanceError

DOMAIN = "abh-owner-authority-v1"
_KEY_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
MIN_KEY_BYTES = 32
MAX_LIFETIME = timedelta(hours=24)
_FACTS = ("acceptance_id", "acceptance_sha256", "service_order_id", "payer_id",
          "accepted_by", "amount_minor", "currency")
_FIELDS = _FACTS + ("key_id", "issued_at", "expires_at")
_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def _time(value: Any) -> datetime:
    try:
        return datetime.strptime(value, _FORMAT).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError) as exc:
        raise CommercialAcceptanceError("authority_time_invalid") from exc


def sign_authority(payload: Mapping[str, Any], key: bytes) -> str:
    """Signature over exactly the signed fields. Run by the owner, never by an agent."""
    if not isinstance(key, bytes) or len(key) < MIN_KEY_BYTES:
        raise CommercialAcceptanceError("authority_key_invalid")
    if not isinstance(payload, Mapping) or not set(_FIELDS).issubset(payload):
        raise CommercialAcceptanceError("authority_payload_invalid")
    key_id = payload.get("key_id")
    if not isinstance(key_id, str) or not _KEY_ID.fullmatch(key_id):
        raise CommercialAcceptanceError("authority_key_id_invalid")
    body = json.dumps({"domain": DOMAIN, **{k: payload[k] for k in _FIELDS}},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hmac.new(key, body.encode("ascii"), hashlib.sha256).hexdigest()


async def authority_facts(store: Any, service_order_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Reload the basis from the database and return (basis, facts the owner must sign)."""
    basis = await store.receivable_basis(service_order_id)
    row = await store._stored(basis["acceptance_id"])
    accepted_by = row["accepted_by"] if isinstance(row, dict) else row.accepted_by
    facts = {k: accepted_by if k == "accepted_by" else basis[k] for k in _FACTS}
    return basis, facts


async def authorize_receivable(
    store: Any, service_order_id: str, attestation: Mapping[str, Any] | None, *,
    trusted_keys: Mapping[str, bytes], now: datetime | None = None,
) -> dict[str, Any]:
    """Verify owner approval without treating it as proof of payer identity or authority."""
    basis, facts = await authority_facts(store, service_order_id)
    if basis["verification_method"] != "OWNER_ATTESTED":
        raise CommercialAcceptanceError("authority_method_unsupported")
    if not isinstance(attestation, Mapping) or set(attestation) != set(_FIELDS) | {"signature"}:
        raise CommercialAcceptanceError("authority_attestation_invalid")
    if not isinstance(trusted_keys, Mapping):
        raise CommercialAcceptanceError("authority_keys_invalid")
    key_id = attestation["key_id"]
    if not isinstance(key_id, str) or not _KEY_ID.fullmatch(key_id):
        raise CommercialAcceptanceError("authority_key_id_invalid")
    key = trusted_keys.get(key_id)
    if key is None:
        raise CommercialAcceptanceError("authority_key_untrusted")
    expected = sign_authority(attestation, key)
    signature = attestation["signature"]
    if not isinstance(signature, str) or not signature.isascii() \
            or not hmac.compare_digest(expected, signature):
        raise CommercialAcceptanceError("authority_signature_invalid")
    for name in _FACTS:
        value = attestation[name]
        if type(value) is not type(facts[name]) or value != facts[name]:
            raise CommercialAcceptanceError("authority_facts_mismatch")
    issued, expires = _time(attestation["issued_at"]), _time(attestation["expires_at"])
    current = now or datetime.now(timezone.utc)
    if not isinstance(current, datetime) or current.tzinfo is None or current.utcoffset() is None:
        raise CommercialAcceptanceError("authority_time_invalid")
    current = current.astimezone(timezone.utc)
    if not timedelta(0) < expires - issued <= MAX_LIFETIME:
        raise CommercialAcceptanceError("authority_lifetime_invalid")
    if not issued <= current < expires:
        raise CommercialAcceptanceError("authority_not_current")
    return {**basis, "owner_authority_verified": True, "authority_key_id": key_id,
            # Owner approval is an additional control, not customer/payer authentication.
            "receivable_creation_authorized": False}
