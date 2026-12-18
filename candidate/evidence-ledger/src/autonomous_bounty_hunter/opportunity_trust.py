"""Deterministic, evidence-backed hard gates for bounty opportunity selection.

LLM outputs are not accepted as proof of funding, availability, eligibility,
payment convertibility, or repository safety.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from urllib.parse import urlsplit


class EvidenceStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    UNKNOWN = "UNKNOWN"


class CompetitionStatus(str, Enum):
    AVAILABLE = "AVAILABLE"
    COMPETED = "COMPETED"
    UNKNOWN = "UNKNOWN"


class RewardType(str, Enum):
    FIAT_CASH = "FIAT_CASH"
    CASH_CONVERTIBLE_STABLECOIN = "CASH_CONVERTIBLE_STABLECOIN"
    PLATFORM_CREDIT = "PLATFORM_CREDIT"
    INTERNAL_TOKEN = "INTERNAL_TOKEN"
    UNKNOWN = "UNKNOWN"


class OpportunityDecision(str, Enum):
    ELIGIBLE = "ELIGIBLE"
    BLOCKED_EVIDENCE = "BLOCKED_EVIDENCE"
    REJECTED = "REJECTED"


@dataclass(frozen=True, slots=True)
class Evidence:
    """A check result tied to primary-source URLs and an observation time."""

    status: EvidenceStatus
    source_urls: tuple[str, ...]
    observed_at: str
    reason: str

    def __post_init__(self) -> None:
        if not isinstance(self.status, EvidenceStatus):
            raise TypeError("status must be an EvidenceStatus")
        if not self.reason.strip():
            raise ValueError("evidence reason is required")
        for url in self.source_urls:
            parsed = urlsplit(url)
            if parsed.scheme != "https" or not parsed.hostname:
                raise ValueError("evidence URLs must be absolute HTTPS URLs")
        _parse_timestamp(self.observed_at)


@dataclass(frozen=True, slots=True)
class OpportunityFacts:
    issue_open: bool
    listing_evidence: Evidence
    competition: CompetitionStatus
    competition_evidence: Evidence
    funding: Evidence
    reward_type: RewardType
    cashout_route: Evidence
    eligibility: Evidence
    repository_safety: Evidence


@dataclass(frozen=True, slots=True)
class GateResult:
    name: str
    passed: bool
    blocked: bool
    reason: str
    evidence_urls: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class OpportunityEvaluation:
    decision: OpportunityDecision
    gates: tuple[GateResult, ...]

    @property
    def eligible(self) -> bool:
        return self.decision is OpportunityDecision.ELIGIBLE


def _parse_timestamp(value: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("observed_at must be an ISO-8601 timestamp")
    normalized = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ValueError("observed_at must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("observed_at must include a timezone")
    return parsed.astimezone(timezone.utc)


def _evidence_gate(
    name: str,
    evidence: Evidence,
    *,
    now: datetime,
    max_age: timedelta,
) -> GateResult:
    observed = _parse_timestamp(evidence.observed_at)
    if observed > now:
        return GateResult(name, False, True, "evidence_timestamp_is_in_future", evidence.source_urls)
    if now - observed > max_age:
        return GateResult(name, False, True, "evidence_is_stale", evidence.source_urls)
    if not evidence.source_urls:
        return GateResult(name, False, True, "missing_primary_source_evidence", ())
    if evidence.status is EvidenceStatus.PASS:
        return GateResult(name, True, False, evidence.reason, evidence.source_urls)
    if evidence.status is EvidenceStatus.FAIL:
        return GateResult(name, False, False, evidence.reason, evidence.source_urls)
    return GateResult(name, False, True, evidence.reason, evidence.source_urls)


def evaluate_opportunity(
    facts: OpportunityFacts,
    *,
    now: datetime | None = None,
    evidence_max_age: timedelta = timedelta(hours=24),
) -> OpportunityEvaluation:
    """Evaluate hard gates; unknown or stale evidence never passes.

    This function is intentionally deterministic and must run independently
    of any language model.
    """
    if evidence_max_age <= timedelta(0):
        raise ValueError("evidence_max_age must be positive")
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    current = current.astimezone(timezone.utc)

    gates: list[GateResult] = []
    if not facts.issue_open:
        gates.append(GateResult("listing_state", False, False, "issue_is_not_open", facts.listing_evidence.source_urls))
    else:
        gates.append(_evidence_gate("listing_state", facts.listing_evidence, now=current, max_age=evidence_max_age))

    competition_evidence = _evidence_gate(
        "competition_evidence", facts.competition_evidence, now=current, max_age=evidence_max_age
    )
    if facts.competition is CompetitionStatus.AVAILABLE:
        gates.append(GateResult(
            "practical_availability", competition_evidence.passed,
            competition_evidence.blocked, competition_evidence.reason,
            competition_evidence.evidence_urls,
        ))
    elif facts.competition is CompetitionStatus.COMPETED:
        if competition_evidence.passed:
            gates.append(GateResult(
                "practical_availability", False, False,
                "decisive_competing_claim_or_prior_solution_found",
                competition_evidence.evidence_urls,
            ))
        else:
            gates.append(GateResult(
                "practical_availability", False, True,
                "competing_claim_requires_fresh_primary_evidence",
                competition_evidence.evidence_urls,
            ))
    else:
        gates.append(GateResult(
            "practical_availability", False, True, "competition_status_unknown",
            competition_evidence.evidence_urls,
        ))

    gates.append(_evidence_gate("funding", facts.funding, now=current, max_age=evidence_max_age))

    if facts.reward_type is RewardType.FIAT_CASH:
        gates.append(GateResult("reward_type", True, False, "reward_is_fiat_cash", ()))
    elif facts.reward_type is RewardType.CASH_CONVERTIBLE_STABLECOIN:
        gates.append(GateResult("reward_type", True, False, "stablecoin_requires_verified_cashout_route", ()))
    elif facts.reward_type in {RewardType.PLATFORM_CREDIT, RewardType.INTERNAL_TOKEN}:
        gates.append(GateResult("reward_type", False, False, "reward_is_not_verified_cash", ()))
    else:
        gates.append(GateResult("reward_type", False, True, "reward_convertibility_unknown", ()))

    gates.append(_evidence_gate("payout_route", facts.cashout_route, now=current, max_age=evidence_max_age))
    gates.append(_evidence_gate("participation_eligibility", facts.eligibility, now=current, max_age=evidence_max_age))
    gates.append(_evidence_gate("repository_safety", facts.repository_safety, now=current, max_age=evidence_max_age))

    if any(not gate.passed and not gate.blocked for gate in gates):
        decision = OpportunityDecision.REJECTED
    elif any(gate.blocked for gate in gates):
        decision = OpportunityDecision.BLOCKED_EVIDENCE
    else:
        decision = OpportunityDecision.ELIGIBLE
    return OpportunityEvaluation(decision, tuple(gates))
