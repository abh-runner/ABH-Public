"""HMAC attestation helpers for evidence emitted by trusted verifier services.

Operational contract: only the source-fetching verifier may possess the signing key.

The secret must be injected at runtime (never committed). A missing key means
all attestations fail verification. HMAC does not prove source truth by itself;
the signer must be a trusted service that independently fetches the source.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

SIGNATURE_FIELD = "attestation_hmac_sha256"


def _canonical_payload(item: dict[str, Any]) -> bytes:
    unsigned = {key: value for key, value in item.items() if key != SIGNATURE_FIELD}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_evidence_item(item: dict[str, Any], key: str | bytes) -> dict[str, Any]:
    """Return a copy signed with a runtime HMAC key; reject weak/missing keys."""
    secret = key.encode("utf-8") if isinstance(key, str) else key
    if not isinstance(secret, bytes) or len(secret) < 32:
        raise ValueError("attestation_key_must_be_at_least_32_bytes")
    result = dict(item)
    result.pop(SIGNATURE_FIELD, None)
    result[SIGNATURE_FIELD] = hmac.new(secret, _canonical_payload(result), hashlib.sha256).hexdigest()
    return result


def verify_evidence_item(item: Any, key: str | bytes | None) -> bool:
    if not isinstance(item, dict) or key is None:
        return False
    secret = key.encode("utf-8") if isinstance(key, str) else key
    if not isinstance(secret, bytes) or len(secret) < 32:
        return False
    supplied = item.get(SIGNATURE_FIELD)
    if not isinstance(supplied, str) or len(supplied) != 64:
        return False
    expected = hmac.new(secret, _canonical_payload(item), hashlib.sha256).hexdigest()
    return hmac.compare_digest(supplied, expected)
