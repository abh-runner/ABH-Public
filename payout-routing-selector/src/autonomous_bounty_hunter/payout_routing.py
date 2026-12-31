"""Evidence-gated routing across configured inbound payout providers.

Only opaque account aliases belong here. Account identifiers, API credentials,
wallet secrets, and personal data must remain in a dedicated secrets store.
This module selects a route; it never initiates a transfer or changes an account.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from typing import Literal

Provider = Literal["binance", "payoneer", "paypal"]
PROVIDERS: tuple[Provider, ...] = ("binance", "payoneer", "paypal")
MAX_EVIDENCE_AGE = timedelta(hours=24)
_CURRENCY_RE = re.compile(r"^[A-Z0-9]{1,12}$")
_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
_NETWORK_RE = re.compile(r"^[A-Z0-9][A-Z0-9:_-]{0,63}$")
_ALIAS_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:_-]{0,99}$")
_PROVIDER_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{0,39}$")


def _string_sequence(value: object, field_name: str) -> tuple[str, ...]:
    if not isinstance(value, (tuple, list)):
        raise ValueError(f"{field_name} must be a sequence of strings")
    if any(not isinstance(item, str) for item in value):
        raise ValueError(f"{field_name} must contain only strings")
    return tuple(value)


@dataclass(frozen=True, slots=True)
class PayoutMethod:
    provider: Provider
    account_alias: str
    enabled: bool
    payout_country: str
    country_supported: bool | None
    account_ready: bool | None
    accepted_currencies: tuple[str, ...]
    minimum_payout: Decimal | None
    fee_amount: Decimal | None
    evidence_verified: bool | None
    evidence_observed_at: datetime | None
    minimum_payout_currency: str | None = None
    fee_currency: str | None = None
    accepted_networks: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.provider, str) or self.provider not in PROVIDERS:
            raise ValueError("unsupported payout provider")
        if not isinstance(self.account_alias, str) or not _ALIAS_RE.fullmatch(self.account_alias):
            raise ValueError("account_alias must be a bounded opaque identifier")
        if not isinstance(self.enabled, bool):
            raise ValueError("enabled must be a boolean")
        if not isinstance(self.payout_country, str) or not _COUNTRY_RE.fullmatch(self.payout_country):
            raise ValueError("payout_country must be an uppercase ISO alpha-2 code")
        for value, name in (
            (self.country_supported, "country_supported"),
            (self.account_ready, "account_ready"),
            (self.evidence_verified, "evidence_verified"),
        ):
            if value is not None and not isinstance(value, bool):
                raise ValueError(f"{name} must be a boolean or None")
        for value, name in ((self.minimum_payout, "minimum_payout"), (self.fee_amount, "fee_amount")):
            if value is not None and (
                not isinstance(value, Decimal) or not value.is_finite() or value < 0
            ):
                raise ValueError(f"{name} must be a finite non-negative Decimal")

        currencies = _string_sequence(self.accepted_currencies, "accepted_currencies")
        if any(not _CURRENCY_RE.fullmatch(code) for code in currencies):
            raise ValueError("accepted_currencies must contain bounded uppercase asset codes")
        if len(currencies) != len(set(currencies)):
            raise ValueError("accepted_currencies must not contain duplicates")
        object.__setattr__(self, "accepted_currencies", currencies)
        for value, name in (
            (self.minimum_payout_currency, "minimum_payout_currency"),
            (self.fee_currency, "fee_currency"),
        ):
            if value is not None and (
                not isinstance(value, str) or not _CURRENCY_RE.fullmatch(value)
            ):
                raise ValueError(f"{name} must be a bounded uppercase asset code or None")
            if value is not None and value not in currencies:
                raise ValueError(f"{name} must be present in accepted_currencies")

        networks = _string_sequence(self.accepted_networks, "accepted_networks")
        if any(not _NETWORK_RE.fullmatch(network) for network in networks):
            raise ValueError("accepted_networks must contain bounded uppercase identifiers")
        if len(networks) != len(set(networks)):
            raise ValueError("accepted_networks must not contain duplicates")
        object.__setattr__(self, "accepted_networks", networks)

        if self.evidence_observed_at is not None:
            if (
                not isinstance(self.evidence_observed_at, datetime)
                or self.evidence_observed_at.tzinfo is None
                or self.evidence_observed_at.utcoffset() is None
            ):
                raise ValueError("evidence_observed_at must be timezone-aware")
            object.__setattr__(
                self, "evidence_observed_at",
                self.evidence_observed_at.astimezone(timezone.utc),
            )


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
    payout_country: str,
    platform_supported_providers: tuple[str, ...] | list[str],
    reward_network: str | None = None,
    now: datetime | None = None,
    evidence_max_age: timedelta = timedelta(hours=24),
) -> PayoutSelection:
    """Choose the lowest-fee fully verified route; fail closed on uncertainty.

    The signed route evidence must attest country, recipient account readiness,
    accepted reward asset, minimum, fee and any required network for this exact
    platform/recipient route. Minimum and fee amounts must be denominated in
    the same asset as the reward. Evidence freshness cannot exceed 24 hours.
    Fiat providers are never assumed to convert crypto. Binance routes require
    an exact reward-network match. A platform must explicitly support the
    provider, country, currency, account, fee and minimum must all be verified.
    """
    if not isinstance(reward_amount, Decimal) or not reward_amount.is_finite() or reward_amount <= 0:
        raise ValueError("reward_amount must be a positive finite Decimal")
    if not isinstance(reward_currency, str) or not _CURRENCY_RE.fullmatch(reward_currency):
        raise ValueError("reward_currency must be a bounded uppercase asset code")
    if not isinstance(payout_country, str) or not _COUNTRY_RE.fullmatch(payout_country):
        raise ValueError("payout_country must be an uppercase ISO alpha-2 code")
    if not isinstance(evidence_max_age, timedelta) or evidence_max_age <= timedelta(0):
        raise ValueError("evidence_max_age must be a positive timedelta")
    if evidence_max_age > MAX_EVIDENCE_AGE:
        raise ValueError("evidence_max_age cannot exceed the 24-hour evidence policy")
    current = now or datetime.now(timezone.utc)
    if not isinstance(current, datetime) or current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    current = current.astimezone(timezone.utc)

    if not isinstance(methods, (tuple, list)) or any(
        not isinstance(method, PayoutMethod) for method in methods
    ):
        raise ValueError("methods must contain only PayoutMethod values")
    provider_ids = _string_sequence(platform_supported_providers, "platform_supported_providers")
    if any(not _PROVIDER_ID_RE.fullmatch(item.lower()) for item in provider_ids):
        raise ValueError("platform_supported_providers contains an invalid provider identifier")
    supported = {item.lower() for item in provider_ids}

    if reward_network is not None and (
        not isinstance(reward_network, str) or not _NETWORK_RE.fullmatch(reward_network)
    ):
        raise ValueError("reward_network must be a bounded uppercase identifier")

    eligible: list[PayoutMethod] = []
    rejected: list[tuple[str, str]] = []

    for method in methods:
        reason: str | None = None
        if method.provider not in supported:
            reason = "provider_not_supported_by_platform"
        elif not method.enabled:
            reason = "method_disabled"
        elif method.payout_country != payout_country:
            reason = "payout_country_mismatch"
        elif method.country_supported is not True:
            reason = "country_support_not_verified"
        elif method.account_ready is not True:
            reason = "receiving_account_not_verified_ready"
        elif reward_currency not in method.accepted_currencies:
            reason = "reward_currency_not_accepted"
        elif method.minimum_payout is None or method.fee_amount is None:
            reason = "minimum_or_fee_not_verified"
        elif (method.minimum_payout_currency != reward_currency
              or method.fee_currency != reward_currency):
            reason = "minimum_or_fee_currency_not_verified"
        elif method.fee_amount > reward_amount or reward_amount - method.fee_amount < method.minimum_payout:
            reason = "net_reward_below_provider_minimum"
        elif method.evidence_verified is not True or method.evidence_observed_at is None:
            reason = "provider_evidence_not_verified"
        elif method.evidence_observed_at > current or current - method.evidence_observed_at > evidence_max_age:
            reason = "provider_evidence_stale_or_future_dated"
        elif method.provider == "binance" and (
            not reward_network or reward_network not in method.accepted_networks
        ):
            reason = "binance_network_not_exactly_verified"
        elif method.provider != "binance" and reward_network is not None:
            reason = "crypto_reward_requires_explicit_conversion_route"
        if reason:
            rejected.append((method.account_alias, reason))
        else:
            eligible.append(method)

    if not eligible:
        reasons = tuple(sorted({reason for _, reason in rejected})) or ("no_payout_methods_configured",)
        return PayoutSelection(None, reasons, tuple(rejected))

    # Fees are comparable because every eligible route receives the same asset.
    selected = min(eligible, key=lambda item: (item.fee_amount, item.provider, item.account_alias))
    return PayoutSelection(selected, (), tuple(rejected))
