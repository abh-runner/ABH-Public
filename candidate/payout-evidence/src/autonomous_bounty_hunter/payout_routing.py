"""Signed-evidence-gated routing across configured inbound payout providers.

A PayoutMethod is only a typed wrapper around a signed snapshot. Callers cannot
supply trusted booleans, fee/minimum values, or platform support independently.
The trusted snapshot verifier must fetch and bind provider, platform, and
recipient evidence before signing. Payoneer/PayPal snapshots are fiat-code only;
Binance snapshots currently accept EVM CAIP-19 assets with an exact chain match.
This module only verifies that envelope and selects a route; it never initiates
a transfer or changes an account.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from typing import Any, Literal
from urllib.parse import urlsplit

from autonomous_bounty_hunter.reward_evidence import (
    RewardEvidenceEnvelope, reward_evidence_rejection_reason,
)

Provider = Literal["binance", "payoneer", "paypal"]
PROVIDERS: tuple[Provider, ...] = ("binance", "payoneer", "paypal")
SIGNATURE_FIELD = "attestation_hmac_sha256"
SNAPSHOT_TYPE = "payout_method_snapshot"
SNAPSHOT_VERIFIER = "payout_method_snapshot_verifier"
MAX_EVIDENCE_AGE = timedelta(hours=24)
DEFAULT_EVIDENCE_MAX_AGE = MAX_EVIDENCE_AGE
MAX_FUTURE_SKEW = timedelta(seconds=60)
_CURRENCY_RE = re.compile(r"^[A-Z0-9]{1,12}$")
_ASSET_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@#-]{0,255}$")
_CAIP19_EVM_RE = re.compile(r"^eip155:([1-9][0-9]*)/erc20:(0x[a-fA-F0-9]{40})$")
_EVM_NETWORK_CHAIN_IDS = {"ETHEREUM": "1", "OPTIMISM": "10", "BSC": "56", "POLYGON": "137", "ARBITRUM": "42161", "BASE": "8453"}
_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_NETWORK_RE = re.compile(r"^[A-Z0-9][A-Z0-9:_-]{0,63}$")
_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:_-]{0,99}$")
_PLATFORM_RE = re.compile(r"^[a-z][a-z0-9_-]{0,39}$")
_RUN_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_PROVIDER_DOMAINS = {
    "binance": ("binance.com",),
    "payoneer": ("payoneer.com",),
    "paypal": ("paypal.com",),
}
_SNAPSHOT_FIELDS = {
    "type", "verifier", "verification_run_id", "url", "observed_at",
    "verified", "subject", "platform_id", "provider", "account_alias",
    "platform_supported", "enabled", "payout_country", "country_supported",
    "account_ready", "account_owner_verified", "accepted_currencies", "terms_currency", "asset_id",
    "minimum_payout", "fee_amount", "accepted_networks",
    "provider_source_urls", "platform_source_urls", "source_sha256", SIGNATURE_FIELD,
}


def _canonical_payload(item: dict[str, Any]) -> bytes:
    unsigned = {key: value for key, value in item.items() if key != SIGNATURE_FIELD}
    return json.dumps(
        unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def _verify_signature(item: Any, key: str | bytes | None) -> bool:
    if not isinstance(item, dict) or key is None:
        return False
    secret = key.encode("utf-8") if isinstance(key, str) else key
    supplied = item.get(SIGNATURE_FIELD)
    if not isinstance(secret, bytes) or len(secret) < 32:
        return False
    if not isinstance(supplied, str) or not re.fullmatch(r"[0-9a-f]{64}", supplied):
        return False
    try:
        expected = hmac.new(secret, _canonical_payload(item), hashlib.sha256).hexdigest()
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(supplied, expected)


def _valid_https_url(value: Any) -> tuple[bool, str | None]:
    if not isinstance(value, str) or len(value) > 2048:
        return False, None
    try:
        parsed = urlsplit(value)
        host = (parsed.hostname or "").lower()
        return (
            parsed.scheme == "https"
            and bool(host)
            and parsed.username is None
            and parsed.password is None
            and parsed.port is None
            and parsed.fragment == ""
            and parsed.path.startswith("/")
        ), host
    except ValueError:
        return False, None


def _host_matches_provider(host: str, provider: str) -> bool:
    return any(host == domain or host.endswith("." + domain)
               for domain in _PROVIDER_DOMAINS[provider])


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
        parsed = Decimal(value)
    except (InvalidOperation, ValueError):
        return None
    if not parsed.is_finite() or parsed < 0 or str(parsed) != value:
        return None
    return parsed


def _snapshot_rejection_reason(
    item: Any, key: str | bytes | None, *, now: datetime,
    evidence_max_age: timedelta, expected_platform_id: str | None = None,
) -> str | None:
    if not isinstance(item, dict) or set(item) != _SNAPSHOT_FIELDS:
        return "provider_evidence_schema_invalid"
    if item.get("type") != SNAPSHOT_TYPE or item.get("verifier") != SNAPSHOT_VERIFIER:
        return "provider_evidence_identity_invalid"
    if item.get("verified") is not True:
        return "provider_evidence_not_verified"
    if not isinstance(item.get("verification_run_id"), str) or not _RUN_ID_RE.fullmatch(item["verification_run_id"]):
        return "provider_evidence_run_id_invalid"
    platform_id = item.get("platform_id")
    if not isinstance(platform_id, str) or not _PLATFORM_RE.fullmatch(platform_id):
        return "provider_evidence_platform_invalid"
    if expected_platform_id is not None and platform_id != expected_platform_id:
        return "platform_evidence_mismatch"
    provider = item.get("provider")
    if not isinstance(provider, str) or provider not in PROVIDERS:
        return "provider_evidence_provider_invalid"
    alias = item.get("account_alias")
    if not isinstance(alias, str) or not _ALIAS_RE.fullmatch(alias):
        return "provider_evidence_account_alias_invalid"
    country = item.get("payout_country")
    if not isinstance(country, str) or not _COUNTRY_RE.fullmatch(country):
        return "provider_evidence_country_invalid"
    if not isinstance(item.get("subject"), str) or item["subject"] != (
        f"payout-method:{platform_id}:{provider}:{alias}:{country}"
    ):
        return "provider_evidence_subject_mismatch"
    if not isinstance(item.get("enabled"), bool):
        return "provider_evidence_enabled_flag_invalid"
    for field in ("platform_supported", "country_supported", "account_ready", "account_owner_verified"):
        if item.get(field) is not None and not isinstance(item.get(field), bool):
            return "provider_evidence_policy_flag_invalid"

    currencies = item.get("accepted_currencies")
    if (not isinstance(currencies, list) or not currencies
            or any(not isinstance(code, str) or not _CURRENCY_RE.fullmatch(code) for code in currencies)
            or len(currencies) != len(set(currencies))):
        return "provider_evidence_currencies_invalid"
    terms_currency = item.get("terms_currency")
    if not isinstance(terms_currency, str) or not _CURRENCY_RE.fullmatch(terms_currency) or terms_currency not in currencies:
        return "provider_evidence_terms_currency_invalid"
    if _parse_amount(item.get("minimum_payout")) is None or _parse_amount(item.get("fee_amount")) is None:
        return "provider_evidence_fee_or_minimum_invalid"

    networks = item.get("accepted_networks")
    if (not isinstance(networks, list)
            or any(not isinstance(network, str) or not _NETWORK_RE.fullmatch(network) for network in networks)
            or len(networks) != len(set(networks))):
        return "provider_evidence_networks_invalid"

    asset_id = item.get("asset_id")
    if not isinstance(asset_id, str) or not _ASSET_ID_RE.fullmatch(asset_id):
        return "provider_evidence_asset_id_invalid"
    if provider == "binance":
        asset_match = _CAIP19_EVM_RE.fullmatch(asset_id)
        if asset_match is None:
            return "provider_evidence_crypto_asset_id_invalid"
        if len(networks) != 1 or _EVM_NETWORK_CHAIN_IDS.get(networks[0]) != asset_match.group(1):
            return "provider_evidence_asset_network_mismatch"
    elif asset_id != terms_currency or networks:
        return "provider_evidence_asset_currency_mismatch"

    source_sha256 = item.get("source_sha256")
    if not isinstance(source_sha256, str) or not _SHA256_RE.fullmatch(source_sha256):
        return "provider_evidence_source_digest_invalid"

    provider_urls = item.get("provider_source_urls")
    platform_urls = item.get("platform_source_urls")
    if not isinstance(provider_urls, list) or not provider_urls or not isinstance(platform_urls, list) or not platform_urls:
        return "provider_evidence_sources_missing"
    for url in provider_urls:
        valid, host = _valid_https_url(url)
        if not valid or host is None or not _host_matches_provider(host, provider):
            return "provider_source_url_host_rejected"
    for url in platform_urls:
        valid, _ = _valid_https_url(url)
        if not valid:
            return "platform_source_url_invalid"
    valid_primary, _ = _valid_https_url(item.get("url"))
    if not valid_primary or item.get("url") not in provider_urls:
        return "provider_evidence_primary_source_invalid"

    observed = _parse_time(item.get("observed_at"))
    if observed is None:
        return "provider_evidence_timestamp_invalid"
    if observed > now + MAX_FUTURE_SKEW or now - observed > evidence_max_age:
        return "provider_evidence_stale_or_future_dated"
    if not _verify_signature(item, key):
        return "provider_evidence_signature_invalid"
    return None


@dataclass(frozen=True, slots=True)
class PayoutEvidenceEnvelope:
    """Immutable JSON snapshot whose fields are bound by the HMAC signature."""

    signed_item_json: str

    @classmethod
    def from_signed_item(
        cls, item: dict[str, Any], *, attestation_key: str | bytes | None,
        now: datetime | None = None,
        evidence_max_age: timedelta = DEFAULT_EVIDENCE_MAX_AGE,
    ) -> "PayoutEvidenceEnvelope":
        current = now or datetime.now(timezone.utc)
        if not isinstance(current, datetime) or current.tzinfo is None or current.utcoffset() is None:
            raise ValueError("now_must_be_timezone_aware")
        current = current.astimezone(timezone.utc)
        if not isinstance(evidence_max_age, timedelta) or evidence_max_age <= timedelta(0):
            raise ValueError("evidence_max_age_must_be_positive")
        if evidence_max_age > MAX_EVIDENCE_AGE:
            raise ValueError("evidence_max_age_cannot_exceed_24_hours")
        reason = _snapshot_rejection_reason(
            item, attestation_key, now=current, evidence_max_age=evidence_max_age,
        )
        if reason:
            raise ValueError(reason)
        return cls(json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=False))

    def to_signed_item(self) -> dict[str, Any]:
        try:
            item = json.loads(self.signed_item_json)
        except (TypeError, ValueError, json.JSONDecodeError):
            return {}
        return item if isinstance(item, dict) else {}


@dataclass(frozen=True, slots=True)
class PayoutMethod:
    """A payout method can only be selected from a signed evidence envelope."""

    evidence: PayoutEvidenceEnvelope

    def __post_init__(self) -> None:
        if not isinstance(self.evidence, PayoutEvidenceEnvelope):
            raise TypeError("payout_method_requires_signed_evidence_envelope")

    @classmethod
    def from_signed_evidence(
        cls, item: dict[str, Any], *, attestation_key: str | bytes | None,
        now: datetime | None = None,
        evidence_max_age: timedelta = DEFAULT_EVIDENCE_MAX_AGE,
    ) -> "PayoutMethod":
        return cls(PayoutEvidenceEnvelope.from_signed_item(
            item, attestation_key=attestation_key, now=now,
            evidence_max_age=evidence_max_age,
        ))

    @property
    def account_alias(self) -> str:
        alias = self.evidence.to_signed_item().get("account_alias")
        return alias if isinstance(alias, str) and _ALIAS_RE.fullmatch(alias) else "unverified"

    @property
    def provider(self) -> str:
        provider = self.evidence.to_signed_item().get("provider")
        return provider if isinstance(provider, str) else "unverified"


@dataclass(frozen=True, slots=True)
class PayoutSelection:
    method: PayoutMethod | None
    reason_codes: tuple[str, ...]
    rejected: tuple[tuple[str, str], ...]


def select_payout_method(
    methods: tuple[PayoutMethod, ...] | list[PayoutMethod],
    *,
    reward_evidence: RewardEvidenceEnvelope,
    canonical_task_id: str,
    payout_country: str,
    platform_id: str,
    attestation_key: str | bytes | None,
    now: datetime | None = None,
    evidence_max_age: timedelta = DEFAULT_EVIDENCE_MAX_AGE,
) -> PayoutSelection:
    """Choose a route only from signed task-reward and provider evidence.

    Reward amount, currency, exact asset, network, open state and funding status
    are never accepted as raw caller arguments; they come only from the signed
    marketplace envelope and are revalidated at selection time.
    """
    if not isinstance(reward_evidence, RewardEvidenceEnvelope):
        raise ValueError("signed_reward_evidence_required")
    if not isinstance(canonical_task_id, str) or not canonical_task_id:
        raise ValueError("canonical_task_id_required")
    if not isinstance(payout_country, str) or not _COUNTRY_RE.fullmatch(payout_country):
        raise ValueError("payout_country_invalid")
    if not isinstance(platform_id, str) or not _PLATFORM_RE.fullmatch(platform_id):
        raise ValueError("platform_id_invalid")
    if not isinstance(evidence_max_age, timedelta) or evidence_max_age <= timedelta(0):
        raise ValueError("evidence_max_age_must_be_positive")
    if evidence_max_age > MAX_EVIDENCE_AGE:
        raise ValueError("evidence_max_age_cannot_exceed_24_hours")
    secret = attestation_key.encode("utf-8") if isinstance(attestation_key, str) else attestation_key
    if not isinstance(secret, bytes) or len(secret) < 32:
        raise ValueError("attestation_key_missing_or_weak")
    current = now or datetime.now(timezone.utc)
    if not isinstance(current, datetime) or current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("now_must_be_timezone_aware")
    current = current.astimezone(timezone.utc)
    if not isinstance(methods, (tuple, list)) or any(not isinstance(method, PayoutMethod) for method in methods):
        raise ValueError("methods_must_contain_only_payout_methods")

    reward_item = reward_evidence.to_signed_item()
    reward_reason = reward_evidence_rejection_reason(
        reward_item, secret, now=current, evidence_max_age=evidence_max_age,
        expected_platform_id=platform_id, expected_task_id=canonical_task_id,
    )
    if reward_reason:
        return PayoutSelection(None, (reward_reason,), ())

    reward_amount = _parse_amount(reward_item["reward_amount"])
    reward_currency = reward_item["reward_currency"]
    reward_asset_id = reward_item["asset_id"]
    reward_network = reward_item["network"]
    if reward_amount is None:
        return PayoutSelection(None, ("reward_evidence_amount_invalid",), ())

    eligible: list[tuple[PayoutMethod, Decimal]] = []
    rejected: list[tuple[str, str]] = []
    for method in methods:
        item = method.evidence.to_signed_item()
        alias = method.account_alias
        reason = _snapshot_rejection_reason(
            item, secret, now=current, evidence_max_age=evidence_max_age,
            expected_platform_id=platform_id,
        )
        if reason:
            rejected.append((alias, reason))
            continue
        provider = item["provider"]
        if item["platform_supported"] is not True:
            reason = "provider_not_supported_by_platform"
        elif not item["enabled"]:
            reason = "method_disabled"
        elif item["payout_country"] != payout_country:
            reason = "payout_country_mismatch"
        elif item["country_supported"] is not True:
            reason = "country_support_not_verified"
        elif item["account_ready"] is not True:
            reason = "receiving_account_not_verified_ready"
        elif item["account_owner_verified"] is not True:
            reason = "receiving_account_owner_not_verified"
        elif reward_currency not in item["accepted_currencies"]:
            reason = "reward_currency_not_accepted"
        elif reward_currency != item["terms_currency"]:
            reason = "payout_terms_currency_mismatch"
        elif reward_asset_id != item["asset_id"]:
            reason = "reward_asset_not_exactly_verified"
        else:
            minimum = _parse_amount(item["minimum_payout"])
            fee = _parse_amount(item["fee_amount"])
            if minimum is None or fee is None:
                reason = "provider_evidence_fee_or_minimum_invalid"
            elif fee > reward_amount or reward_amount - fee < minimum:
                reason = "net_reward_below_provider_minimum"
            elif reward_item["asset_kind"] == "crypto" and (
                provider != "binance" or not reward_network
                or reward_network not in item["accepted_networks"]
                or _EVM_NETWORK_CHAIN_IDS.get(reward_network)
                != _CAIP19_EVM_RE.fullmatch(reward_asset_id).group(1)
            ):
                reason = "binance_network_not_exactly_verified"
            elif reward_item["asset_kind"] == "fiat" and provider == "binance":
                reason = "fiat_reward_cannot_use_crypto_provider"
            else:
                reason = None
        if reason:
            rejected.append((alias, reason))
        else:
            eligible.append((method, fee))

    if not eligible:
        reasons = tuple(sorted({reason for _, reason in rejected})) or ("no_payout_methods_configured",)
        return PayoutSelection(None, reasons, tuple(rejected))
    selected = min(
        eligible,
        key=lambda pair: (pair[1], pair[0].provider, pair[0].account_alias),
    )[0]
    return PayoutSelection(selected, (), tuple(rejected))
