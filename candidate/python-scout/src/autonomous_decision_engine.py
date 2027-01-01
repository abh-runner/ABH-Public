"""Deterministic, fail-closed autonomy policy for opportunity decisions.

This module only produces decisions; it performs no external side effects.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict
from enum import Enum
from typing import Any


class Action(str, Enum):
    REJECT = "REJECT"
    HOLD = "HOLD"
    SELECT = "SELECT_FOR_PRIVATE_WORK"
    PREPARE_OFFER = "PREPARE_OFFER"
    OUTREACH = "OUTREACH"
    SUBMIT = "SUBMIT"
    EXECUTE = "EXECUTE"


@dataclass(frozen=True)
class AutonomyPolicy:
    # Broad discovery defaults: no arbitrary minimum reward, win-rate, risk,
    # duration, or offer-size cutoff. Missing proof still produces HOLD.
    min_win_probability: float = 0.0
    min_expected_profit_minor: int = 1
    max_risk_score: int = 100
    max_estimated_hours: float | None = None
    max_offer_minor: int | None = None
    outbound_enabled: bool = False
    submissions_enabled: bool = False
    execution_enabled: bool = False
    require_funding_evidence: bool = True
    require_payout_route: bool = True
    zero_spend: bool = False


@dataclass(frozen=True)
class OpportunityAssessment:
    opportunity_id: str
    verified: bool
    funding_verified: bool
    payout_route_verified: bool
    platform_policy_allows: bool
    scope_clear: bool
    acceptance_criteria_clear: bool
    capability_match: bool
    independent_qa_available: bool
    reward_minor: int
    estimated_cost_minor: int | None
    estimated_hours: float | None
    win_probability: float | None
    risk_score: int | None
    offer_minor: int | None = None
    evidence_refs: tuple[str, ...] = ()
    reward_verified: bool = False


@dataclass(frozen=True)
class Decision:
    opportunity_id: str
    action: Action
    score: int
    expected_profit_minor: int
    expected_value_minor: int
    reasons: tuple[str, ...]
    next_actions: tuple[str, ...]
    external_action_authorized: bool = False

    def as_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["action"] = self.action.value
        return value


def _valid_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def evaluate_opportunity(
    item: OpportunityAssessment, policy: AutonomyPolicy = AutonomyPolicy()
) -> Decision:
    """Evaluate using verified facts and permissive, non-arbitrary economics."""
    reasons: list[str] = []
    blockers: list[str] = []
    if not item.opportunity_id.strip():
        raise ValueError("opportunity_id_required")
    if isinstance(item.reward_minor, bool) or not isinstance(item.reward_minor, int) or item.reward_minor < 0:
        raise ValueError("invalid_reward_minor")
    if item.estimated_cost_minor is not None and (
        isinstance(item.estimated_cost_minor, bool) or not isinstance(item.estimated_cost_minor, int)
        or item.estimated_cost_minor < 0
    ):
        raise ValueError("invalid_estimated_cost_minor")
    if item.estimated_hours is not None and (
        not _valid_number(item.estimated_hours) or item.estimated_hours < 0
    ):
        raise ValueError("invalid_estimated_hours")
    if item.win_probability is not None and (
        not _valid_number(item.win_probability) or not 0 <= item.win_probability <= 1
    ):
        raise ValueError("invalid_win_probability")
    if item.risk_score is not None and (
        isinstance(item.risk_score, bool) or not isinstance(item.risk_score, int) or item.risk_score < 0
    ):
        raise ValueError("invalid_risk_score")
    if not isinstance(policy.min_expected_profit_minor, int) or policy.min_expected_profit_minor < 0:
        raise ValueError("invalid_profit_floor")
    if item.reward_minor <= 0:
        blockers.append("reward_missing_or_nonpositive")
    if not item.reward_verified:
        blockers.append("reward_terms_unverified")
    # Unknown economics are not converted into an invented loss or zero chance.
    # A verified reward may enter private review, but cannot authorize external action.
    if (item.reward_verified and item.reward_minor > 0 and item.evidence_refs
            and (item.estimated_cost_minor is None or item.win_probability is None)):
        return Decision(
            item.opportunity_id, Action.SELECT, 0, 0, 0,
            ("verified_reward_terms_present", "economics_unassessed_not_assumed_loss",
             "funding_and_payout_still_unverified", "private_review_only"),
            ("assess_scope_and_platform_rules", "estimate_direct_cash_costs_from_verified_fees",
             "collect_funding_and_payout_proof", "record_outcome_for_probability_calibration"),
            False,
        )
    if item.estimated_cost_minor is not None and item.estimated_cost_minor > item.reward_minor:
        blockers.append("cost_exceeds_reward")
    if not item.verified:
        blockers.append("opportunity_not_verified")
    if policy.require_funding_evidence and not item.funding_verified:
        blockers.append("funding_unverified")
    if policy.require_payout_route and not item.payout_route_verified:
        blockers.append("payout_route_unverified")
    if not item.platform_policy_allows:
        blockers.append("platform_policy_not_cleared")
    if not item.scope_clear or not item.acceptance_criteria_clear:
        blockers.append("scope_or_acceptance_unclear")
    if not item.capability_match:
        blockers.append("capability_mismatch")
    if not item.independent_qa_available:
        blockers.append("independent_qa_unavailable")
    if policy.max_estimated_hours is not None and (item.estimated_hours is None or item.estimated_hours > policy.max_estimated_hours):
        blockers.append("hours_limit_exceeded")
    if item.risk_score is None or item.risk_score > policy.max_risk_score:
        blockers.append("risk_limit_exceeded")
    if item.offer_minor is not None:
        if isinstance(item.offer_minor, bool) or not isinstance(item.offer_minor, int) or item.offer_minor <= 0:
            blockers.append("invalid_offer_price")
        elif policy.max_offer_minor is not None and item.offer_minor > policy.max_offer_minor:
            blockers.append("offer_limit_exceeded")
    if not item.evidence_refs:
        blockers.append("evidence_refs_missing")

    expected_value = round(item.reward_minor * item.win_probability) if item.win_probability is not None else 0
    expected_profit = expected_value - (item.estimated_cost_minor or 0)
    if item.win_probability is not None and expected_profit < policy.min_expected_profit_minor:
        blockers.append("expected_profit_below_floor")
    if item.win_probability is not None and item.win_probability < policy.min_win_probability:
        blockers.append("win_probability_below_floor")
    if item.estimated_cost_minor is None:
        blockers.append("trusted_cost_model_unavailable")
    if item.win_probability is None:
        blockers.append("calibrated_win_probability_unavailable")

    if blockers:
        reasons.extend(blockers)
        return Decision(item.opportunity_id, Action.HOLD, 0, expected_profit, expected_value,
                       tuple(reasons), ("gather_missing_evidence_or_reject",))

    score = max(0, min(100, round(item.win_probability * 50)
                        + 25 + max(0, 25 - (item.risk_score or 100))))
    reasons.extend(("hard_gates_passed", "expected_profit_nonnegative",
                    "verified_evidence_present"))
    if policy.zero_spend and (item.estimated_cost_minor or 0) > 0:
        reasons.append("cost_requires_existing_zero_spend_authority")
        return Decision(item.opportunity_id, Action.HOLD, score, expected_profit,
                        expected_value, tuple(reasons),
                        ("confirm_cost_is_within_existing_free_budget",))

    if item.offer_minor is None:
        action = Action.SELECT
        next_actions = ("prepare_scope_and_solution_plan", "build_private_prototype", "run_independent_qa")
    else:
        action = Action.PREPARE_OFFER
        next_actions = ("prepare_offer_and_outreach_draft", "revalidate_evidence_before_send")
    external = False
    if action == Action.PREPARE_OFFER and policy.outbound_enabled:
        action = Action.OUTREACH
        next_actions = ("send_one_policy_compliant_initial_contact", "record_delivery_and_schedule_followup")
        external = True
    return Decision(item.opportunity_id, action, score, expected_profit, expected_value,
                   tuple(reasons), tuple(next_actions), external)
