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
_EVM_NETWORK_CHAIN_IDS = {"ETHEREUM": "1", "OPTIMISM": "10", "BSC": "56", "POLYGON": "137", "ARBITRUM": "42161", "BASE": "8453", "TEMPO": "4217"}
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
    "account_ready", "account_owner_verified", "accepted_currencies", "terms_currency", "asset_kind", "asset_id",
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

    asset_kind = item.get("asset_kind")
    if not isinstance(asset_kind, str) or asset_kind not in {"fiat", "crypto"}:
        return "provider_evidence_asset_kind_invalid"
    asset_id = item.get("asset_id")
    if not isinstance(asset_id, str) or not _ASSET_ID_RE.fullmatch(asset_id):
        return "provider_evidence_asset_id_invalid"
    if provider == "binance":
        if asset_kind != "crypto":
            return "provider_evidence_asset_kind_mismatch"
        asset_match = _CAIP19_EVM_RE.fullmatch(asset_id)
        if asset_match is None:
            return "provider_evidence_crypto_asset_id_invalid"
        if len(networks) != 1 or _EVM_NETWORK_CHAIN_IDS.get(networks[0]) != asset_match.group(1):
            return "provider_evidence_asset_network_mismatch"
    elif asset_kind != "fiat":
        return "provider_evidence_asset_kind_mismatch"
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


_TASK_REWARD_PLATFORM_RULES = {
    "taskmarket": ("taskmarket_task_reward_snapshot", "taskmarket_task_reward_verifier", ("taskmarket.dev", "api.taskmarket.dev", "basescan.org", "explore.tempo.xyz")),
    "clawlancer": ("clawlancer_task_reward_snapshot", "clawlancer_task_reward_verifier", ("clawlancer.ai", "basescan.org")),
    "bounty": ("bounty_task_reward_snapshot", "bounty_task_reward_verifier", ("trybounty.ai", "docs.trybounty.ai", "github.com", "api.github.com")),
    "algora": ("algora_task_reward_snapshot", "algora_task_reward_verifier", ("algora.io", "github.com", "api.github.com", "raw.githubusercontent.com")),
}
_TASK_REWARD_FIELDS = {
    "type", "verifier", "verification_run_id", "url", "observed_at",
    "verified", "subject", "platform_id", "task_id", "task_state",
    "claim_state", "funding_state", "reward_amount_minor",
    "gross_reward_amount_minor", "platform_fee_amount_minor",
    "currency", "minor_unit_scale", "asset_kind", "asset_id", "network",
    "source_urls", "source_sha256", SIGNATURE_FIELD,
}
_TASK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/#-]{0,255}$")


def _host_matches_platform(host: str, platform_id: str) -> bool:
    rules = _TASK_REWARD_PLATFORM_RULES.get(platform_id)
    return bool(rules) and any(host == domain or host.endswith("." + domain) for domain in rules[2])


def _task_reward_rejection_reason(
    item: Any, key: str | bytes | None, *, now: datetime,
    evidence_max_age: timedelta,
) -> str | None:
    if not isinstance(item, dict) or set(item) != _TASK_REWARD_FIELDS:
        return "task_reward_evidence_schema_invalid"
    platform_id = item.get("platform_id")
    rules = _TASK_REWARD_PLATFORM_RULES.get(platform_id) if isinstance(platform_id, str) else None
    if rules is None:
        return "task_reward_platform_invalid"
    expected_type, expected_verifier, _ = rules
    if item.get("type") != expected_type or item.get("verifier") != expected_verifier:
        return "task_reward_evidence_identity_invalid"
    if item.get("verified") is not True:
        return "task_reward_evidence_not_verified"
    run_id = item.get("verification_run_id")
    if not isinstance(run_id, str) or not _RUN_ID_RE.fullmatch(run_id):
        return "task_reward_verification_run_id_invalid"
    task_id = item.get("task_id")
    if not isinstance(task_id, str) or not _TASK_ID_RE.fullmatch(task_id):
        return "task_reward_task_id_invalid"
    if platform_id == "taskmarket" and not re.fullmatch(r"0x[0-9a-fA-F]{64}", task_id):
        return "task_reward_task_id_invalid"
    url = item.get("url")
    valid_primary, primary_host = _valid_https_url(url)
    if not valid_primary or primary_host is None or not _host_matches_platform(primary_host, platform_id):
        return "task_reward_primary_source_rejected"
    if item.get("subject") != url:
        return "task_reward_subject_mismatch"
    if not isinstance(item.get("task_state"), str) or item.get("task_state") not in {"open", "closed"}:
        return "task_reward_task_state_invalid"
    if not isinstance(item.get("claim_state"), str) or item.get("claim_state") not in {"open_for_submission", "unclaimed", "claimed", "closed"}:
        return "task_reward_claim_state_invalid"
    if not isinstance(item.get("funding_state"), str) or item.get("funding_state") not in {"verified_escrowed", "direct_sponsor_promise", "unfunded", "unknown"}:
        return "task_reward_funding_state_invalid"
    for field in ("reward_amount_minor", "gross_reward_amount_minor", "platform_fee_amount_minor"):
        value = item.get(field)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 10**15:
            return "task_reward_amount_invalid"
    reward = item["reward_amount_minor"]
    gross = item["gross_reward_amount_minor"]
    fee = item["platform_fee_amount_minor"]
    if reward <= 0 or gross != reward + fee:
        return "task_reward_amount_arithmetic_invalid"
    scale = item.get("minor_unit_scale")
    if isinstance(scale, bool) or not isinstance(scale, int) or not 0 <= scale <= 18:
        return "task_reward_minor_unit_scale_invalid"
    currency = item.get("currency")
    if not isinstance(currency, str) or not _CURRENCY_RE.fullmatch(currency):
        return "task_reward_currency_invalid"
    asset_kind = item.get("asset_kind")
    if not isinstance(asset_kind, str) or asset_kind not in {"fiat", "crypto"}:
        return "task_reward_asset_kind_invalid"
    asset_id = item.get("asset_id")
    if not isinstance(asset_id, str) or not _ASSET_ID_RE.fullmatch(asset_id):
        return "task_reward_asset_id_invalid"
    network = item.get("network")
    if asset_kind == "fiat":
        if asset_id != currency or network is not None:
            return "task_reward_fiat_asset_mismatch"
    else:
        asset_match = _CAIP19_EVM_RE.fullmatch(asset_id)
        if asset_match is None or not isinstance(network, str) or not _NETWORK_RE.fullmatch(network):
            return "task_reward_crypto_asset_invalid"
        if _EVM_NETWORK_CHAIN_IDS.get(network) != asset_match.group(1):
            return "task_reward_asset_network_mismatch"
    source_urls = item.get("source_urls")
    if (not isinstance(source_urls, list) or len(source_urls) < 2 or len(source_urls) > 8
            or any(not isinstance(source_url, str) for source_url in source_urls)
            or len(source_urls) != len(set(source_urls)) or url not in source_urls):
        return "task_reward_sources_invalid"
    for source_url in source_urls:
        valid, host = _valid_https_url(source_url)
        if not valid or host is None or not _host_matches_platform(host, platform_id):
            return "task_reward_source_host_rejected"
    digests = item.get("source_sha256")
    if not isinstance(digests, dict) or set(digests) != set(source_urls):
        return "task_reward_source_digest_set_invalid"
    if any(not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest) for digest in digests.values()):
        return "task_reward_source_digest_invalid"
    observed = _parse_time(item.get("observed_at"))
    if observed is None:
        return "task_reward_timestamp_invalid"
    if observed > now + MAX_FUTURE_SKEW or now - observed > evidence_max_age:
        return "task_reward_evidence_stale_or_future_dated"
    if not _verify_signature(item, key):
        return "task_reward_evidence_signature_invalid"
    return None


@dataclass(frozen=True, slots=True)
class TaskRewardEvidenceEnvelope:
    """Immutable task/reward facts attested by a trusted platform-specific verifier."""

    signed_item_json: str

    @classmethod
    def from_signed_item(
        cls, item: dict[str, Any], *, attestation_key: str | bytes | None,
        now: datetime | None = None,
        evidence_max_age: timedelta = DEFAULT_EVIDENCE_MAX_AGE,
    ) -> "TaskRewardEvidenceEnvelope":
        current = now or datetime.now(timezone.utc)
        if not isinstance(current, datetime) or current.tzinfo is None or current.utcoffset() is None:
            raise ValueError("now_must_be_timezone_aware")
        current = current.astimezone(timezone.utc)
        if not isinstance(evidence_max_age, timedelta) or evidence_max_age <= timedelta(0):
            raise ValueError("evidence_max_age_must_be_positive")
        if evidence_max_age > MAX_EVIDENCE_AGE:
            raise ValueError("evidence_max_age_cannot_exceed_24_hours")
        reason = _task_reward_rejection_reason(item, attestation_key, now=current, evidence_max_age=evidence_max_age)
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
    task_reward_evidence: TaskRewardEvidenceEnvelope,
    payout_country: str,
    attestation_key: str | bytes | None,
    now: datetime | None = None,
    evidence_max_age: timedelta = DEFAULT_EVIDENCE_MAX_AGE,
) -> PayoutSelection:
    """Choose a route only from matching, fresh task and recipient evidence."""
    if not isinstance(task_reward_evidence, TaskRewardEvidenceEnvelope):
        raise ValueError("task_reward_evidence_required")
    if not isinstance(payout_country, str) or not _COUNTRY_RE.fullmatch(payout_country):
        raise ValueError("payout_country_invalid")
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

    task_item = task_reward_evidence.to_signed_item()
    task_reason = _task_reward_rejection_reason(
        task_item, secret, now=current, evidence_max_age=evidence_max_age,
    )
    if task_reason:
        return PayoutSelection(None, (task_reason,), tuple(
            (method.account_alias, "task_reward_evidence_invalid") for method in methods
        ))
    if task_item["task_state"] != "open":
        reason = "task_not_open"
    elif task_item["claim_state"] not in {"open_for_submission", "unclaimed"}:
        reason = "task_not_available_or_already_claimed"
    elif task_item["funding_state"] != "verified_escrowed":
        reason = "task_funding_not_verified_escrowed"
    else:
        reason = None
    if reason:
        return PayoutSelection(None, (reason,), tuple(
            (method.account_alias, reason) for method in methods
        ))

    reward_amount = (
        Decimal(task_item["reward_amount_minor"])
        / (Decimal(10) ** task_item["minor_unit_scale"])
    )
    reward_currency = task_item["currency"]
    reward_asset_id = task_item["asset_id"]
    reward_network = task_item["network"]
    platform_id = task_item["platform_id"]
    asset_kind = task_item["asset_kind"]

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
        elif item["terms_currency"] != reward_currency:
            reason = "payout_terms_currency_mismatch"
        elif item["asset_kind"] != asset_kind:
            reason = "payout_asset_kind_mismatch"
        elif item["asset_id"] != reward_asset_id:
            reason = "payout_asset_id_mismatch"
        elif asset_kind == "crypto" and (
            provider != "binance" or reward_network not in item["accepted_networks"]
        ):
            reason = "payout_crypto_network_not_exactly_verified"
        elif asset_kind == "fiat" and (
            provider == "binance" or reward_network is not None or item["accepted_networks"]
        ):
            reason = "payout_fiat_route_mismatch"
        else:
            minimum = _parse_amount(item["minimum_payout"])
            fee = _parse_amount(item["fee_amount"])
            if minimum is None or fee is None:
                reason = "provider_evidence_fee_or_minimum_invalid"
            elif fee > reward_amount or reward_amount - fee < minimum:
                reason = "net_reward_below_provider_minimum"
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
