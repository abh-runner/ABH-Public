"""Currency-neutral, evidence-first economic eligibility gate.

No location or preferred payment-provider assumptions are made here. Amounts,
fees, probabilities, and opportunity cost must be expressed in the same verified
reward asset before an opportunity can pass.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal
from typing import Literal

Decision = Literal["ELIGIBLE", "BLOCKED_EVIDENCE", "REJECTED"]
_CURRENCY_PATTERN = re.compile(r"^[A-Z][A-Z0-9]{1,11}$")


@dataclass(frozen=True)
class EconomicEvidence:
    reward_amount: Decimal | None
    reward_currency: str | None
    entry_fee: Decimal | None
    platform_fee: Decimal | None
    network_fee: Decimal | None
    payout_fee: Decimal | None
    fee_currency: str | None
    opportunity_cost: Decimal | None
    opportunity_cost_currency: str | None
    estimated_effort_hours: Decimal | None
    acceptance_probability: Decimal | None
    payment_probability: Decimal | None
    funding_verified: bool | None
    competition_clear: bool | None
    terms_verified: bool | None
    acceptance_criteria_verified: bool | None
    payout_route_verified: bool | None
    asset_liquidity_verified: bool | None


@dataclass(frozen=True)
class EconomicAssessment:
    decision: Decision
    reason_codes: tuple[str, ...]
    reward_currency: str | None
    net_reward: Decimal | None
    expected_value: Decimal | None
    net_reward_per_hour: Decimal | None
    expected_value_per_hour: Decimal | None


def _valid_nonnegative(value: Decimal | None) -> bool:
    return value is not None and value.is_finite() and value >= 0


def _valid_probability(value: Decimal | None) -> bool:
    return value is not None and value.is_finite() and Decimal("0") <= value <= Decimal("1")


def evaluate_economic_evidence(evidence: EconomicEvidence) -> EconomicAssessment:
    """Return ELIGIBLE only when evidence and positive expected value are complete."""
    currency = evidence.reward_currency.strip().upper() if evidence.reward_currency else None
    reasons: list[str] = []

    if evidence.entry_fee is not None and evidence.entry_fee.is_finite() and evidence.entry_fee > 0:
        return EconomicAssessment(
            "REJECTED", ("positive_entry_fee_prohibited",), currency, None, None, None, None
        )

    if not currency or not _CURRENCY_PATTERN.fullmatch(currency):
        reasons.append("reward_currency_unverified")
    if not _valid_nonnegative(evidence.reward_amount) or evidence.reward_amount == 0:
        reasons.append("exact_positive_reward_unverified")
    if evidence.entry_fee is None:
        reasons.append("entry_fee_unverified")
    elif not _valid_nonnegative(evidence.entry_fee):
        reasons.append("entry_fee_invalid")
    if evidence.fee_currency is None or evidence.fee_currency.strip().upper() != currency:
        reasons.append("fees_not_verified_in_reward_currency")
    for name, value in (
        ("platform_fee", evidence.platform_fee),
        ("network_fee", evidence.network_fee),
        ("payout_fee", evidence.payout_fee),
    ):
        if not _valid_nonnegative(value):
            reasons.append(f"{name}_unverified")
    if evidence.opportunity_cost_currency is None or evidence.opportunity_cost_currency.strip().upper() != currency:
        reasons.append("opportunity_cost_currency_mismatch")
    if not _valid_nonnegative(evidence.opportunity_cost):
        reasons.append("opportunity_cost_unverified")
    if not _valid_nonnegative(evidence.estimated_effort_hours) or evidence.estimated_effort_hours == 0:
        reasons.append("effort_estimate_unverified")
    if not _valid_probability(evidence.acceptance_probability):
        reasons.append("acceptance_probability_unverified")
    if not _valid_probability(evidence.payment_probability):
        reasons.append("payment_probability_unverified")

    for field_name in (
        "funding_verified",
        "competition_clear",
        "terms_verified",
        "acceptance_criteria_verified",
        "payout_route_verified",
        "asset_liquidity_verified",
    ):
        if getattr(evidence, field_name) is not True:
            reasons.append(f"{field_name}_not_verified")

    if reasons:
        return EconomicAssessment(
            "BLOCKED_EVIDENCE", tuple(sorted(set(reasons))), currency, None, None, None, None
        )

    assert evidence.reward_amount is not None
    assert evidence.platform_fee is not None
    assert evidence.network_fee is not None
    assert evidence.payout_fee is not None
    assert evidence.opportunity_cost is not None
    assert evidence.estimated_effort_hours is not None
    assert evidence.acceptance_probability is not None
    assert evidence.payment_probability is not None

    net_reward = (
        evidence.reward_amount
        - evidence.platform_fee
        - evidence.network_fee
        - evidence.payout_fee
    )
    if net_reward <= 0:
        return EconomicAssessment(
            "REJECTED", ("fees_consume_reward",), currency, net_reward, None, None, None
        )

    expected_value = (
        evidence.acceptance_probability
        * evidence.payment_probability
        * net_reward
        - evidence.opportunity_cost
    )
    if expected_value <= 0:
        return EconomicAssessment(
            "REJECTED", ("non_positive_expected_value",), currency,
            net_reward, expected_value, net_reward / evidence.estimated_effort_hours,
            expected_value / evidence.estimated_effort_hours,
        )

    return EconomicAssessment(
        "ELIGIBLE",
        (),
        currency,
        net_reward,
        expected_value,
        net_reward / evidence.estimated_effort_hours,
        expected_value / evidence.estimated_effort_hours,
    )
