"""Strict signed evidence for a marketplace task's actual reward terms.

This module validates an internal HMAC attestation. It does not fetch a marketplace,
prove funding by itself, or provide a trusted signer. A trusted source-specific
verifier must independently fetch the canonical task, establish open/funded status,
hash the exact source bytes, and only then sign this envelope.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from typing import Any
from urllib.parse import urlsplit

SIGNATURE_FIELD = "attestation_hmac_sha256"
REWARD_EVIDENCE_TYPE = "marketplace_reward_evidence"
REWARD_EVIDENCE_VERIFIER = "marketplace_reward_evidence_verifier"
MAX_EVIDENCE_AGE = timedelta(hours=24)
MAX_FUTURE_SKEW = timedelta(seconds=60)
_PLATFORM_RE = re.compile(r"^[a-z][a-z0-9_-]{0,39}$")
_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/#-]{0,199}$")
_CURRENCY_RE = re.compile(r"^[A-Z0-9]{1,12}$")
_NETWORK_RE = re.compile(r"^[A-Z0-9][A-Z0-9:_-]{0,63}$")
_ASSET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@#-]{0,255}$")
_CAIP19_EVM_RE = re.compile(r"^eip155:([1-9][0-9]*)/erc20:(0x[a-fA-F0-9]{40})$")
_CHAIN_IDS = {"ETHEREUM": "1", "OPTIMISM": "10", "BSC": "56", "POLYGON": "137", "ARBITRUM": "42161", "BASE": "8453"}
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_FIELDS = {
    "type", "verifier", "verification_run_id", "subject", "platform_id",
    "canonical_task_id", "task_state", "reward_funded", "reward_amount",
    "reward_currency", "asset_kind", "asset_id", "network", "source_urls",
    "source_sha256", "observed_at", SIGNATURE_FIELD,
}


def _payload(item: dict[str, Any]) -> bytes:
    unsigned = {key: value for key, value in item.items() if key != SIGNATURE_FIELD}
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            return None
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def _parse_amount(value: Any) -> Decimal | None:
    if not isinstance(value, str) or not value or len(value) > 64:
        return None
    try:
        amount = Decimal(value)
    except (InvalidOperation, ValueError):
        return None
    if not amount.is_finite() or amount <= 0 or str(amount) != value:
        return None
    return amount


def _valid_source_url(value: Any) -> bool:
    if not isinstance(value, str) or len(value) > 2048:
        return False
    try:
        parsed = urlsplit(value)
        return (
            parsed.scheme == "https" and bool(parsed.hostname)
            and parsed.username is None and parsed.password is None
            and parsed.port is None and parsed.fragment == ""
            and parsed.path.startswith("/")
        )
    except ValueError:
        return False


def reward_evidence_rejection_reason(
    item: Any, key: str | bytes | None, *, now: datetime,
    evidence_max_age: timedelta = MAX_EVIDENCE_AGE,
    expected_platform_id: str | None = None,
    expected_task_id: str | None = None,
) -> str | None:
    if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
        return "reward_evidence_timestamp_invalid"
    if (not isinstance(evidence_max_age, timedelta) or evidence_max_age <= timedelta(0)
            or evidence_max_age > MAX_EVIDENCE_AGE):
        return "reward_evidence_age_policy_invalid"
    if not isinstance(item, dict) or set(item) != _FIELDS:
        return "reward_evidence_schema_invalid"
    if item.get("type") != REWARD_EVIDENCE_TYPE or item.get("verifier") != REWARD_EVIDENCE_VERIFIER:
        return "reward_evidence_identity_invalid"
    platform = item.get("platform_id")
    task_id = item.get("canonical_task_id")
    if not isinstance(platform, str) or not _PLATFORM_RE.fullmatch(platform):
        return "reward_evidence_platform_invalid"
    if not isinstance(task_id, str) or not _TASK_ID_RE.fullmatch(task_id):
        return "reward_evidence_task_id_invalid"
    if expected_platform_id is not None and platform != expected_platform_id:
        return "reward_evidence_platform_mismatch"
    if expected_task_id is not None and task_id != expected_task_id:
        return "reward_evidence_task_mismatch"
    if item.get("subject") != f"marketplace-reward:{platform}:{task_id}":
        return "reward_evidence_subject_mismatch"
    if not isinstance(item.get("verification_run_id"), str) or not _RUN_ID_RE.fullmatch(item["verification_run_id"]):
        return "reward_evidence_run_id_invalid"
    if item.get("task_state") != "open":
        return "reward_task_not_open"
    if item.get("reward_funded") is not True:
        return "reward_not_verified_funded"

    amount = _parse_amount(item.get("reward_amount"))
    currency = item.get("reward_currency")
    if amount is None:
        return "reward_evidence_amount_invalid"
    if not isinstance(currency, str) or not _CURRENCY_RE.fullmatch(currency):
        return "reward_evidence_currency_invalid"
    kind = item.get("asset_kind")
    asset_id = item.get("asset_id")
    network = item.get("network")
    if kind == "fiat":
        if asset_id != currency or network is not None:
            return "reward_evidence_fiat_asset_mismatch"
    elif kind == "crypto":
        if not isinstance(asset_id, str) or not _ASSET_ID_RE.fullmatch(asset_id):
            return "reward_evidence_asset_id_invalid"
        match = _CAIP19_EVM_RE.fullmatch(asset_id)
        if match is None:
            return "reward_evidence_crypto_asset_unsupported"
        if not isinstance(network, str) or not _NETWORK_RE.fullmatch(network):
            return "reward_evidence_crypto_network_missing"
        if _CHAIN_IDS.get(network) != match.group(1):
            return "reward_evidence_asset_network_mismatch"
    else:
        return "reward_evidence_asset_kind_invalid"

    urls = item.get("source_urls")
    if (not isinstance(urls, list) or not urls or len(urls) > 10
            or any(not isinstance(url, str) for url in urls)
            or len(urls) != len(set(urls))
            or any(not _valid_source_url(url) for url in urls)):
        return "reward_evidence_sources_invalid"
    digest = item.get("source_sha256")
    if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
        return "reward_evidence_source_digest_invalid"
    observed = _parse_time(item.get("observed_at"))
    if observed is None:
        return "reward_evidence_timestamp_invalid"
    if observed > now + MAX_FUTURE_SKEW or now - observed > evidence_max_age:
        return "reward_evidence_stale_or_future_dated"

    secret = key.encode("utf-8") if isinstance(key, str) else key
    signature = item.get(SIGNATURE_FIELD)
    if not isinstance(secret, bytes) or len(secret) < 32:
        return "attestation_key_missing_or_weak"
    if not isinstance(signature, str) or not re.fullmatch(r"[0-9a-f]{64}", signature):
        return "reward_evidence_signature_invalid"
    expected = hmac.new(secret, _payload(item), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):
        return "reward_evidence_signature_invalid"
    return None


@dataclass(frozen=True, slots=True)
class RewardEvidenceEnvelope:
    """Immutable validated marketplace reward snapshot."""

    signed_item_json: str

    @classmethod
    def from_signed_item(
        cls, item: dict[str, Any], *, attestation_key: str | bytes | None,
        now: datetime | None = None, evidence_max_age: timedelta = MAX_EVIDENCE_AGE,
        expected_platform_id: str | None = None, expected_task_id: str | None = None,
    ) -> "RewardEvidenceEnvelope":
        current = now or datetime.now(timezone.utc)
        if not isinstance(current, datetime) or current.tzinfo is None or current.utcoffset() is None:
            raise ValueError("now_must_be_timezone_aware")
        if not isinstance(evidence_max_age, timedelta) or evidence_max_age <= timedelta(0) or evidence_max_age > MAX_EVIDENCE_AGE:
            raise ValueError("evidence_max_age_invalid")
        reason = reward_evidence_rejection_reason(
            item, attestation_key, now=current.astimezone(timezone.utc),
            evidence_max_age=evidence_max_age, expected_platform_id=expected_platform_id,
            expected_task_id=expected_task_id,
        )
        if reason:
            raise ValueError(reason)
        return cls(json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=False))

    def to_signed_item(self) -> dict[str, Any]:
        try:
            item = json.loads(self.signed_item_json)
        except (TypeError, ValueError):
            return {}
        return item if isinstance(item, dict) else {}
