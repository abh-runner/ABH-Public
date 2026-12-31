"""Evidence-bound payout routing.

This module verifies an HMAC-signed, subject-bound evidence envelope before
selecting a route. The signing key must exist only in the trusted verifier
runtime; the selector receives it from a protected runtime secret. This module
selects a route and never initiates a transfer or changes an account.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Literal
from urllib.parse import urlsplit

Provider = Literal["binance", "payoneer", "paypal"]
AssetKind = Literal["fiat", "crypto"]
PROVIDERS: tuple[Provider, ...] = ("binance", "payoneer", "paypal")
MAX_EVIDENCE_AGE = timedelta(hours=24)
_CURRENCY_RE = re.compile(r"^[A-Z0-9]{1,12}$")
_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
_NETWORK_RE = re.compile(r"^[A-Z0-9][A-Z0-9:_-]{0,63}$")
_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:_-]{0,99}$")
_PROVIDER_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,39}$")
_EVIDENCE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SIGNATURE_RE = re.compile(r"^[0-9a-f]{64}$")
_TRUSTED_EVIDENCE_HOSTS = {
    "binance": frozenset({"binance.com", "www.binance.com", "api.binance.com"}),
    "payoneer": frozenset({"payoneer.com", "www.payoneer.com", "pubs.payoneer.com"}),
    "paypal": frozenset({"paypal.com", "www.paypal.com", "developer.paypal.com"}),
}
_EVIDENCE_SCHEMA = "abh.payout-evidence.v1"


def _string_sequence(value: object, field_name: str) -> tuple[str, ...]:
    if not isinstance(value, (tuple, list)):
        raise ValueError(f"{field_name} must be a sequence of strings")
    if any(not isinstance(item, str) for item in value):
        raise ValueError(f"{field_name} must contain only strings")
    return tuple(value)


def _valid_source_uri(provider: str, value: object) -> bool:
    if not isinstance(value, str) or len(value) > 2048:
        return False
    try:
        parsed = urlsplit(value)
        host = (parsed.hostname or "").lower()
        return (
            parsed.scheme == "https"
            and host in _TRUSTED_EVIDENCE_HOSTS.get(provider, ())
            and parsed.username is None
            and parsed.password is None
            and parsed.port is None
            and bool(parsed.path)
            and not parsed.fragment
        )
    except ValueError:
        return False


def _secret_bytes(key: str | bytes | None) -> bytes | None:
    secret = key.encode("utf-8") if isinstance(key, str) else key
    if not isinstance(secret, bytes) or len(secret) < 32:
        return None
    return secret


@dataclass(frozen=True, slots=True)
class PayoutEvidence:
    """Signed facts bound to one marketplace, provider account alias and route."""

    evidence_id: str
    platform_id: str
    provider: Provider
    account_alias: str
    payout_country: str
    asset_kind: AssetKind
    platform_provider_supported: bool
    country_supported: bool
    account_ready: bool
    accepted_currencies: tuple[str, ...]
    minimum_payout: Decimal
    minimum_payout_currency: str
    fee_amount: Decimal
    fee_currency: str
    accepted_networks: tuple[str, ...]
    observed_at: datetime
    source_uri: str
    source_sha256: str
    attestation_hmac_sha256: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.evidence_id, str) or not _EVIDENCE_ID_RE.fullmatch(self.evidence_id):
            raise ValueError("evidence_id_invalid")
        if not isinstance(self.platform_id, str) or not _PROVIDER_ID_RE.fullmatch(self.platform_id):
            raise ValueError("platform_id_invalid")
        if not isinstance(self.provider, str) or self.provider not in PROVIDERS:
            raise ValueError("unsupported_payout_provider")
        if not isinstance(self.account_alias, str) or not _ALIAS_RE.fullmatch(self.account_alias):
            raise ValueError("account_alias_invalid")
        if not isinstance(self.payout_country, str) or not _COUNTRY_RE.fullmatch(self.payout_country):
            raise ValueError("payout_country_invalid")
        if self.asset_kind not in ("fiat", "crypto"):
            raise ValueError("asset_kind_invalid")
        for value, name in (
            (self.platform_provider_supported, "platform_provider_supported"),
            (self.country_supported, "country_supported"),
            (self.account_ready, "account_ready"),
        ):
            if not isinstance(value, bool):
                raise ValueError(f"{name}_must_be_boolean")

        currencies = _string_sequence(self.accepted_currencies, "accepted_currencies")
        if not currencies or any(not _CURRENCY_RE.fullmatch(code) for code in currencies):
            raise ValueError("accepted_currencies_invalid")
        if len(currencies) != len(set(currencies)):
            raise ValueError("accepted_currencies_duplicate")
        object.__setattr__(self, "accepted_currencies", currencies)

        for value, name in (
            (self.minimum_payout, "minimum_payout"),
            (self.fee_amount, "fee_amount"),
        ):
            if not isinstance(value, Decimal) or not value.is_finite() or value < 0:
                raise ValueError(f"{name}_invalid")

        for value, name in (
            (self.minimum_payout_currency, "minimum_payout_currency"),
            (self.fee_currency, "fee_currency"),
        ):
            if not isinstance(value, str) or not _CURRENCY_RE.fullmatch(value):
                raise ValueError(f"{name}_invalid")
            if value not in currencies:
                raise ValueError(f"{name}_not_in_accepted_currencies")

        networks = _string_sequence(self.accepted_networks, "accepted_networks")
        if any(not isinstance(item, str) or not _NETWORK_RE.fullmatch(item) for item in networks):
            raise ValueError("accepted_networks_invalid")
        if len(networks) != len(set(networks)):
            raise ValueError("accepted_networks_duplicate")
        object.__setattr__(self, "accepted_networks", networks)
        if self.asset_kind == "crypto":
            if self.provider != "binance":
                raise ValueError("crypto_evidence_provider_must_be_binance")
            if not networks:
                raise ValueError("crypto_evidence_requires_network")
        elif networks:
            raise ValueError("fiat_evidence_must_not_list_chain_networks")

        if (
            not isinstance(self.observed_at, datetime)
            or self.observed_at.tzinfo is None
            or self.observed_at.utcoffset() is None
        ):
            raise ValueError("observed_at_must_be_timezone_aware")
        object.__setattr__(self, "observed_at", self.observed_at.astimezone(timezone.utc))

        if not _valid_source_uri(self.provider, self.source_uri):
            raise ValueError("source_uri_not_trusted_for_provider")
        if not isinstance(self.source_sha256, str) or not _SIGNATURE_RE.fullmatch(self.source_sha256):
            raise ValueError("source_sha256_invalid")
        if self.attestation_hmac_sha256 is not None and (
            not isinstance(self.attestation_hmac_sha256, str)
            or not _SIGNATURE_RE.fullmatch(self.attestation_hmac_sha256)
        ):
            raise ValueError("attestation_signature_invalid")

    def unsigned_payload(self) -> dict[str, object]:
        return {
            "schema": _EVIDENCE_SCHEMA,
            "evidence_id": self.evidence_id,
            "platform_id": self.platform_id,
            "provider": self.provider,
            "account_alias": self.account_alias,
            "payout_country": self.payout_country,
            "asset_kind": self.asset_kind,
            "platform_provider_supported": self.platform_provider_supported,
            "country_supported": self.country_supported,
            "account_ready": self.account_ready,
            "accepted_currencies": list(self.accepted_currencies),
            "minimum_payout": format(self.minimum_payout, "f"),
            "minimum_payout_currency": self.minimum_payout_currency,
            "fee_amount": format(self.fee_amount, "f"),
            "fee_currency": self.fee_currency,
            "accepted_networks": list(self.accepted_networks),
            "observed_at": self.observed_at.isoformat().replace("+00:00", "Z"),
            "source_uri": self.source_uri,
            "source_sha256": self.source_sha256,
        }


def sign_payout_evidence(evidence: PayoutEvidence, key: str | bytes) -> PayoutEvidence:
    """Sign evidence inside the trusted verifier only; never expose the key to callers."""
    if not isinstance(evidence, PayoutEvidence):
        raise TypeError("evidence_must_be_PayoutEvidence")
    secret = _secret_bytes(key)
    if secret is None:
        raise ValueError("attestation_key_must_be_at_least_32_bytes")
    payload = json.dumps(
        evidence.unsigned_payload(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    signature = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    return replace(evidence, attestation_hmac_sha256=signature)


def verify_payout_evidence(evidence: object, key: str | bytes | None) -> bool:
    """Verify signature; missing/weak key, unsigned or tampered evidence fails closed."""
    if not isinstance(evidence, PayoutEvidence) or evidence.attestation_hmac_sha256 is None:
        return False
    secret = _secret_bytes(key)
    if secret is None:
        return False
    payload = json.dumps(
        evidence.unsigned_payload(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    expected = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(evidence.attestation_hmac_sha256, expected)


@dataclass(frozen=True, slots=True)
class PayoutMethod:
    """Owner-enabled route alias plus its signed, exact-scope evidence."""

    provider: Provider
    account_alias: str
    enabled: bool
    evidence: PayoutEvidence | None

    def __post_init__(self) -> None:
        if not isinstance(self.provider, str) or self.provider not in PROVIDERS:
            raise ValueError("unsupported_payout_provider")
        if not isinstance(self.account_alias, str) or not _ALIAS_RE.fullmatch(self.account_alias):
            raise ValueError("account_alias_invalid")
        if not isinstance(self.enabled, bool):
            raise ValueError("enabled_must_be_boolean")
        if self.evidence is not None and not isinstance(self.evidence, PayoutEvidence):
            raise ValueError("evidence_must_be_PayoutEvidence_or_none")


@dataclass(frozen=True, slots=True)
class PayoutSelection:
    method: PayoutMethod | None
    reason_codes: tuple[str, ...]
    rejected: tuple[tuple[str, str], ...]


def select_payout_method(
    methods: tuple[PayoutMethod, ...] | list[PayoutMethod],
    *,
    reward_amount: Decimal,
    reward_currency: str,
    reward_asset_kind: AssetKind,
    payout_country: str,
    platform_id: str,
    attestation_key: str | bytes | None,
    reward_network: str | None = None,
    now: datetime | None = None,
    evidence_max_age: timedelta = MAX_EVIDENCE_AGE,
) -> PayoutSelection:
    """Choose the lowest-fee route only after verifying one signed route envelope.

    The envelope binds platform, provider, account alias, country, account and
    platform readiness, reward asset, fee, minimum, network and source URI.
    The selector never trusts caller-supplied readiness booleans or timestamps.
    Fiat providers are never assumed to convert crypto. Binance routes require
    an exact reward-network match. Evidence freshness cannot exceed 24 hours.
    """
    if not isinstance(reward_amount, Decimal) or not reward_amount.is_finite() or reward_amount <= 0:
        raise ValueError("reward_amount_must_be_positive_finite_decimal")
    if not isinstance(reward_currency, str) or not _CURRENCY_RE.fullmatch(reward_currency):
        raise ValueError("reward_currency_invalid")
    if reward_asset_kind not in ("fiat", "crypto"):
        raise ValueError("reward_asset_kind_invalid")
    if not isinstance(payout_country, str) or not _COUNTRY_RE.fullmatch(payout_country):
        raise ValueError("payout_country_invalid")
    if not isinstance(platform_id, str) or not _PROVIDER_ID_RE.fullmatch(platform_id):
        raise ValueError("platform_id_invalid")
    if not isinstance(evidence_max_age, timedelta) or evidence_max_age <= timedelta(0):
        raise ValueError("evidence_max_age_must_be_positive")
    if evidence_max_age > MAX_EVIDENCE_AGE:
        raise ValueError("evidence_max_age_exceeds_24_hour_policy")
    current = now or datetime.now(timezone.utc)
    if not isinstance(current, datetime) or current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("now_must_be_timezone_aware")
    current = current.astimezone(timezone.utc)

    if not isinstance(methods, (tuple, list)) or any(
        not isinstance(method, PayoutMethod) for method in methods
    ):
        raise ValueError("methods_must_contain_only_PayoutMethod_values")
    if reward_network is not None and (
        not isinstance(reward_network, str) or not _NETWORK_RE.fullmatch(reward_network)
    ):
        raise ValueError("reward_network_invalid")

    eligible: list[PayoutMethod] = []
    rejected: list[tuple[str, str]] = []

    for method in methods:
        reason: str | None = None
        evidence = method.evidence
        if not method.enabled:
            reason = "method_disabled"
        elif evidence is None or not verify_payout_evidence(evidence, attestation_key):
            reason = "provider_evidence_not_verified"
        elif (
            evidence.provider != method.provider
            or evidence.account_alias != method.account_alias
            or evidence.platform_id != platform_id
        ):
            reason = "payout_evidence_binding_mismatch"
        elif evidence.observed_at > current or current - evidence.observed_at > evidence_max_age:
            reason = "provider_evidence_stale_or_future_dated"
        elif evidence.platform_provider_supported is not True:
            reason = "provider_not_supported_by_platform"
        elif evidence.payout_country != payout_country:
            reason = "payout_country_mismatch"
        elif evidence.country_supported is not True:
            reason = "country_support_not_verified"
        elif evidence.account_ready is not True:
            reason = "receiving_account_not_verified_ready"
        elif reward_currency not in evidence.accepted_currencies:
            reason = "reward_currency_not_accepted"
        elif reward_asset_kind == "crypto" and method.provider != "binance":
            reason = "crypto_reward_requires_explicit_conversion_route"
        elif evidence.asset_kind != reward_asset_kind:
            reason = "reward_asset_kind_mismatch"
        elif (
            evidence.minimum_payout_currency != reward_currency
            or evidence.fee_currency != reward_currency
        ):
            reason = "minimum_or_fee_currency_not_verified"
        elif evidence.fee_amount > reward_amount or reward_amount - evidence.fee_amount < evidence.minimum_payout:
            reason = "net_reward_below_provider_minimum"
        elif reward_asset_kind == "crypto" and not reward_network:
            reason = "crypto_reward_network_required"
        elif reward_asset_kind == "crypto" and reward_network not in evidence.accepted_networks:
            reason = "binance_network_not_exactly_verified"
        elif reward_asset_kind == "fiat" and reward_network is not None:
            reason = "fiat_reward_network_not_allowed"

        if reason:
            rejected.append((method.account_alias, reason))
        else:
            eligible.append(method)

    if not eligible:
        reasons = tuple(sorted({reason for _, reason in rejected})) or ("no_payout_methods_configured",)
        return PayoutSelection(None, reasons, tuple(rejected))

    selected = min(
        eligible,
        key=lambda item: (
            item.evidence.fee_amount,
            item.provider,
            item.account_alias,
        ),
    )
    return PayoutSelection(selected, (), tuple(rejected))
