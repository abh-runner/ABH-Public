"""P1 opportunity qualification: country/age/task/KYC/cashout + existing trust/economic gates.

Unknown or stale facts block; only evidence-backed candidates can be eligible.
KYC and other identity actions remain human-only.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from dataclasses import asdict, dataclass
from decimal import Decimal
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from .economic_gate import EconomicEvidence, evaluate_economic_evidence
from .opportunity_trust import (
    Evidence, EvidenceStatus, OpportunityFacts, OpportunityDecision,
    CompetitionStatus, RewardType, evaluate_opportunity,
)


@dataclass(frozen=True, slots=True)
class QualificationGate:
    name: str
    passed: bool
    blocked: bool
    reason: str
    source_urls: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class QualificationInput:
    country_code: str | None
    country_eligibility: Evidence
    age_eligibility: Evidence
    task_requirements: Evidence
    kyc_requirement_evidence: Evidence
    kyc_required: bool | None
    minimum_cashout_amount: Decimal | None
    minimum_cashout_currency: str | None
    minimum_cashout_evidence: Evidence
    reward_accumulable: bool | None
    reward_accumulation_evidence: Evidence
    opportunity_facts: OpportunityFacts
    economic_evidence: EconomicEvidence


@dataclass(frozen=True, slots=True)
class QualificationAssessment:
    decision: str
    reason_codes: tuple[str, ...]
    gates: tuple[QualificationGate, ...]
    trust_decision: str
    economic_decision: str
    reward_currency: str | None
    net_reward: Decimal | None
    expected_value: Decimal | None
    expected_value_per_hour: Decimal | None
    human_handoff_required: bool
    country_code: str | None


def _simple_gate(name: str, evidence: Evidence, *, now, max_age_hours: int = 24) -> QualificationGate:
    from datetime import timedelta
    trust = evaluate_opportunity(
        OpportunityFacts(
            issue_open=True,
            listing_evidence=evidence,
            competition=CompetitionStatus.UNKNOWN,
            competition_evidence=evidence,
            funding=evidence,
            reward_type=RewardType.UNKNOWN,
            cashout_route=evidence,
            eligibility=evidence,
            repository_safety=evidence,
        ),
        now=now,
        evidence_max_age=timedelta(hours=max_age_hours),
    )
    gate = trust.gates[0]
    return QualificationGate(name, gate.passed, gate.blocked, gate.reason, gate.evidence_urls)


def _country_gate(evidence: Evidence, *, actor_country_code: str | None, now) -> QualificationGate:
    """Apply geography only when the acting account is explicitly known."""
    if actor_country_code is None:
        return QualificationGate(
            "country_eligibility", True, False,
            "actor_country_context_absent; no global country filter applied",
            evidence.source_urls,
        )
    if evidence.status in {EvidenceStatus.FAIL, EvidenceStatus.PASS}:
        return _simple_gate("country_eligibility", evidence, now=now)
    return QualificationGate(
        "country_eligibility", False, True,
        "actor_country_eligibility_unverified",
        evidence.source_urls,
    )


def evaluate_qualification(inputs: QualificationInput, *, now=None) -> QualificationAssessment:
    current = now or datetime.now(timezone.utc)
    if inputs.country_code is not None and (
        not isinstance(inputs.country_code, str)
        or not re.fullmatch(r"[A-Z]{2}", inputs.country_code)
    ):
        raise ValueError("country_code must be two uppercase letters when provided")
    gates: list[QualificationGate] = []
    gates.append(_country_gate(
        inputs.country_eligibility, actor_country_code=inputs.country_code, now=current
    ))
    for name, evidence in (
        ("age_eligibility", inputs.age_eligibility),
        ("task_requirements", inputs.task_requirements),
        ("kyc_requirement_disclosure", inputs.kyc_requirement_evidence),
    ):
        gate = _simple_gate(name, evidence, now=current)
        gates.append(gate)

    if inputs.kyc_required is None:
        gates.append(QualificationGate("kyc_action", False, True, "kyc_requirement_unknown"))
    elif inputs.kyc_required:
        gates.append(QualificationGate("kyc_action", False, True,
            "identity_verification_requires_human_handoff", inputs.kyc_requirement_evidence.source_urls))
    else:
        gates.append(QualificationGate("kyc_action", True, False, "no_kyc_required",
            inputs.kyc_requirement_evidence.source_urls))

    threshold = _simple_gate("minimum_cashout_evidence", inputs.minimum_cashout_evidence, now=current)
    if not threshold.passed:
        gates.append(threshold)
    else:
        reward = inputs.economic_evidence.reward_amount
        reward_currency = (inputs.economic_evidence.reward_currency or "").strip().upper()
        threshold_currency = (inputs.minimum_cashout_currency or "").strip().upper()
        if (inputs.minimum_cashout_amount is None or not inputs.minimum_cashout_amount.is_finite()
                or inputs.minimum_cashout_amount < 0):
            gates.append(QualificationGate("cashout_threshold", False, True, "minimum_cashout_amount_unknown"))
        elif threshold_currency != reward_currency or not threshold_currency:
            gates.append(QualificationGate("cashout_threshold", False, True, "cashout_currency_mismatch",
                inputs.minimum_cashout_evidence.source_urls))
        elif reward is None or not reward.is_finite() or reward < 0:
            gates.append(QualificationGate("cashout_threshold", False, True, "reward_amount_unknown"))
        elif reward >= inputs.minimum_cashout_amount:
            gates.append(QualificationGate("cashout_threshold", True, False, "reward_meets_minimum_cashout",
                inputs.minimum_cashout_evidence.source_urls))
        elif inputs.reward_accumulable is True and inputs.reward_accumulation_evidence.status is EvidenceStatus.PASS:
            accumulation = _simple_gate("reward_accumulation", inputs.reward_accumulation_evidence, now=current)
            gates.append(QualificationGate("cashout_threshold", accumulation.passed, accumulation.blocked,
                "below_minimum_but_verified_accumulation_supported" if accumulation.passed else accumulation.reason,
                accumulation.source_urls))
        elif inputs.reward_accumulable is False and inputs.reward_accumulation_evidence.status is EvidenceStatus.PASS:
            gates.append(QualificationGate("cashout_threshold", False, False, "minimum_cashout_not_reachable",
                inputs.reward_accumulation_evidence.source_urls))
        else:
            gates.append(QualificationGate("cashout_threshold", False, True, "reward_accumulation_unknown",
                inputs.reward_accumulation_evidence.source_urls))

    trust = evaluate_opportunity(inputs.opportunity_facts, now=current)
    economic = evaluate_economic_evidence(inputs.economic_evidence)
    gates.append(QualificationGate("opportunity_trust", trust.decision is OpportunityDecision.ELIGIBLE,
        trust.decision is OpportunityDecision.BLOCKED_EVIDENCE, "trust_" + trust.decision.value))
    gates.append(QualificationGate("economic_viability", economic.decision == "ELIGIBLE",
        economic.decision == "BLOCKED_EVIDENCE", "economic_" + economic.decision))

    if any(not g.passed and not g.blocked for g in gates):
        decision = "REJECTED"
    elif any(g.blocked for g in gates):
        decision = "BLOCKED_EVIDENCE"
    else:
        decision = "ELIGIBLE"
    reasons = tuple(sorted({g.reason for g in gates if not g.passed}))
    human_handoff = any(g.reason == "identity_verification_requires_human_handoff" for g in gates)
    return QualificationAssessment(
        decision=decision, reason_codes=reasons, gates=tuple(gates),
        trust_decision=trust.decision.value, economic_decision=economic.decision,
        reward_currency=economic.reward_currency,
        net_reward=economic.net_reward, expected_value=economic.expected_value,
        expected_value_per_hour=economic.expected_value_per_hour,
        human_handoff_required=human_handoff, country_code=inputs.country_code,
    )


def unverified_clue_packets_to_payload(*, clue_packets: Sequence[Mapping[str, Any]],
                                       country_code: str | None = None) -> dict[str, Any]:
    """Convert source-read clue packets into a qualification payload that can only block.

    Extracted text is never promoted to PASS. This bridge makes candidate clues
    consumable by the existing qualification queue while preserving UNKNOWN
    until a separate primary-source verification step supplies reviewed facts.
    """
    if country_code is not None and (
        not isinstance(country_code, str) or not re.fullmatch(r"[A-Z]{2}", country_code)
    ):
        raise ValueError("country_code must be two uppercase letters when provided")
    if not isinstance(clue_packets, Sequence) or isinstance(clue_packets, (str, bytes)) or not clue_packets:
        raise ValueError("qualification_clue_packets_required")

    source_urls: set[str] = set()
    timestamps: list[datetime] = []
    for packet in clue_packets:
        if not isinstance(packet, Mapping):
            raise TypeError("qualification_clue_packet_invalid")
        source_url = packet.get("source_url")
        parsed = urlsplit(source_url) if isinstance(source_url, str) else None
        if parsed is None or parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("qualification_clue_source_must_be_https")
        observed_at = packet.get("observed_at")
        if not isinstance(observed_at, str) or not observed_at.strip():
            raise ValueError("qualification_clue_timestamp_required")
        normalized = observed_at[:-1] + "+00:00" if observed_at.endswith("Z") else observed_at
        try:
            stamp = datetime.fromisoformat(normalized)
        except ValueError as exc:
            raise ValueError("qualification_clue_timestamp_invalid") from exc
        if stamp.tzinfo is None or stamp.utcoffset() is None:
            raise ValueError("qualification_clue_timestamp_must_be_aware")
        source_urls.add(source_url)
        timestamps.append(stamp.astimezone(timezone.utc))

    observed_at = max(timestamps).isoformat()
    unknown_evidence = {
        "status": EvidenceStatus.UNKNOWN.value,
        "source_urls": sorted(source_urls),
        "observed_at": observed_at,
        "reason": "extracted_clues_are_unverified; primary_source_review_required",
    }
    opportunity_facts = {
        "issue_open": True,
        "listing_evidence": unknown_evidence,
        "competition": CompetitionStatus.UNKNOWN.value,
        "competition_evidence": unknown_evidence,
        "funding": unknown_evidence,
        "reward_type": RewardType.UNKNOWN.value,
        "cashout_route": unknown_evidence,
        "eligibility": unknown_evidence,
        "repository_safety": unknown_evidence,
    }
    economic_evidence = {
        "reward_amount": None,
        "reward_currency": None,
        "entry_fee": None,
        "platform_fee": None,
        "network_fee": None,
        "payout_fee": None,
        "fee_currency": None,
        "opportunity_cost": None,
        "opportunity_cost_currency": None,
        "estimated_effort_hours": None,
        "acceptance_probability": None,
        "payment_probability": None,
        "funding_verified": None,
        "competition_clear": None,
        "terms_verified": None,
        "acceptance_criteria_verified": None,
        "payout_route_verified": None,
        "asset_liquidity_verified": None,
    }
    return {
        "country_code": country_code,
        "country_eligibility": unknown_evidence,
        "age_eligibility": unknown_evidence,
        "task_requirements": unknown_evidence,
        "kyc_requirement_evidence": unknown_evidence,
        "kyc_required": None,
        "minimum_cashout_amount": None,
        "minimum_cashout_currency": None,
        "minimum_cashout_evidence": unknown_evidence,
        "reward_accumulable": None,
        "reward_accumulation_evidence": unknown_evidence,
        "opportunity_facts": opportunity_facts,
        "economic_evidence": economic_evidence,
    }


def evidence_from_payload(raw: dict[str, Any]) -> Evidence:
    return Evidence(
        status=EvidenceStatus(raw["status"]),
        source_urls=tuple(raw.get("source_urls", ())),
        observed_at=raw["observed_at"],
        reason=raw["reason"],
    )


def qualification_input_from_payload(raw: dict[str, Any]) -> QualificationInput:
    from .opportunity_trust import CompetitionStatus, RewardType
    facts = raw["opportunity_facts"]
    econ = raw["economic_evidence"]
    return QualificationInput(
        country_code=raw.get("country_code"),
        country_eligibility=evidence_from_payload(raw["country_eligibility"]),
        age_eligibility=evidence_from_payload(raw["age_eligibility"]),
        task_requirements=evidence_from_payload(raw["task_requirements"]),
        kyc_requirement_evidence=evidence_from_payload(raw["kyc_requirement_evidence"]),
        kyc_required=raw.get("kyc_required"),
        minimum_cashout_amount=Decimal(raw["minimum_cashout_amount"]) if raw.get("minimum_cashout_amount") is not None else None,
        minimum_cashout_currency=raw.get("minimum_cashout_currency"),
        minimum_cashout_evidence=evidence_from_payload(raw["minimum_cashout_evidence"]),
        reward_accumulable=raw.get("reward_accumulable"),
        reward_accumulation_evidence=evidence_from_payload(raw["reward_accumulation_evidence"]),
        opportunity_facts=OpportunityFacts(
            issue_open=bool(facts["issue_open"]),
            listing_evidence=evidence_from_payload(facts["listing_evidence"]),
            competition=CompetitionStatus(facts["competition"]),
            competition_evidence=evidence_from_payload(facts["competition_evidence"]),
            funding=evidence_from_payload(facts["funding"]),
            reward_type=RewardType(facts["reward_type"]),
            cashout_route=evidence_from_payload(facts["cashout_route"]),
            eligibility=evidence_from_payload(facts["eligibility"]),
            repository_safety=evidence_from_payload(facts["repository_safety"]),
        ),
        economic_evidence=EconomicEvidence(**{
            key: Decimal(value) if value is not None and key in {
                "reward_amount", "entry_fee", "platform_fee", "network_fee", "payout_fee",
                "opportunity_cost", "estimated_effort_hours", "acceptance_probability", "payment_probability"
            } else value
            for key, value in econ.items()
        }),
    )


def assessment_to_dict(assessment: QualificationAssessment) -> dict[str, Any]:
    def decimal(value):
        return str(value) if value is not None else None
    return {
        "decision": assessment.decision,
        "reason_codes": list(assessment.reason_codes),
        "gates": [asdict(gate) for gate in assessment.gates],
        "trust_decision": assessment.trust_decision,
        "economic_decision": assessment.economic_decision,
        "reward_currency": assessment.reward_currency,
        "net_reward": decimal(assessment.net_reward),
        "expected_value": decimal(assessment.expected_value),
        "expected_value_per_hour": decimal(assessment.expected_value_per_hour),
        "human_handoff_required": assessment.human_handoff_required,
        "country_code": assessment.country_code,
    }


def rank_qualification_assessments(
    assessments: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Rank only within a shared verified reward currency.

    Cross-currency EV/hour values are not comparable without an independently
    verified FX conversion. When eligible candidates use multiple currencies,
    none is selected as the overall winner; each is marked incomparable.
    """
    from decimal import InvalidOperation

    if not isinstance(assessments, Sequence) or isinstance(assessments, (str, bytes)):
        raise TypeError("qualification_assessments_must_be_a_sequence")
    parsed: list[tuple[dict[str, Any], Decimal | None, str | None]] = []
    eligible_currencies: set[str] = set()
    for item in assessments:
        if not isinstance(item, Mapping):
            raise TypeError("qualification_assessment_must_be_an_object")
        record = dict(item)
        raw_value = record.get("expected_value_per_hour")
        try:
            value = Decimal(str(raw_value)) if raw_value is not None else None
        except (InvalidOperation, ValueError):
            value = None
        currency = record.get("reward_currency")
        if isinstance(currency, str):
            currency = currency.strip().upper()
        else:
            currency = None
        positive = value is not None and value.is_finite() and value > 0
        valid_currency = currency is not None and re.fullmatch(r"[A-Z][A-Z0-9]{1,11}", currency)
        if record.get("decision") == "ELIGIBLE" and positive and valid_currency:
            eligible_currencies.add(currency)
        parsed.append((record, value if positive else None, currency if valid_currency else None))

    cross_currency = len(eligible_currencies) > 1
    ranked: list[tuple[int, Decimal, str, dict[str, Any], str]] = []
    for record, value, currency in parsed:
        decision = record.get("decision")
        positive = value is not None
        if decision == "ELIGIBLE" and positive and currency and cross_currency:
            tier, basis, sort_value = 1, "incomparable_currency_requires_verified_fx", Decimal(0)
        elif decision == "ELIGIBLE" and positive and currency:
            tier, basis, sort_value = 0, f"verified_expected_value_per_hour_desc:{currency}", value
        elif decision == "REJECTED":
            tier, basis, sort_value = 2, "rejected_after_economic_or_hard_gate", Decimal(0)
        else:
            tier, basis, sort_value = 1, (
                "eligible_missing_positive_expected_value_or_currency"
                if decision == "ELIGIBLE"
                else "blocked_or_unverified_evidence"
            ), Decimal(0)
        candidate_id = str(record.get("candidate_id", ""))
        ranked.append((tier, -sort_value, candidate_id, record, basis))

    ranked.sort(key=lambda row: (row[0], row[1], row[2]))
    result = []
    for position, (_, _, _, record, basis) in enumerate(ranked, 1):
        result.append({
            **record,
            "rank": None if cross_currency else position,
            "ranking_basis": basis,
        })
    return result
