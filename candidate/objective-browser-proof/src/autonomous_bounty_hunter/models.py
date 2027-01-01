"""Typed, dependency-free domain records.

These records validate shape and invariants only. They do not prove external
claims, grant authority, or persist themselves.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from enum import StrEnum
from urllib.parse import parse_qsl, urlsplit


def _non_empty(value: str, field_name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")


_SENSITIVE_URL_QUERY_KEYS = {
    "access_token", "api_key", "apikey", "auth", "authorization", "code",
    "credential", "key", "password", "secret", "session", "sessionid", "token",
}
_SECRET_QUERY_ASSIGNMENT = re.compile(
    r"(?i)\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret|password)\s*[:=]"
)


def _public_http_url(value: str, field_name: str) -> None:
    """Validate a public evidence URL shape; network egress must enforce DNS/IP policy separately."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty public HTTP(S) URL")
    if any(ord(char) < 32 or ord(char) == 127 or char.isspace() for char in value):
        raise ValueError(f"{field_name} contains whitespace or control characters")
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"{field_name} is malformed") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not host or not parsed.netloc:
        raise ValueError(f"{field_name} must be an absolute HTTP(S) URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{field_name} must not embed URL credentials")
    host = host.rstrip(".").lower()
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        raise ValueError(f"{field_name} must not target a local hostname")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None and not address.is_global:
        raise ValueError(f"{field_name} must not target a non-public IP address")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(f"{field_name} port is invalid")
    if any(
        key.casefold() in _SENSITIVE_URL_QUERY_KEYS
        for key, _ in parse_qsl(parsed.query, keep_blank_values=True)
    ):
        raise ValueError(f"{field_name} contains a sensitive query parameter")
    if _SECRET_QUERY_ASSIGNMENT.search(parsed.query):
        raise ValueError(f"{field_name} contains secret-like query data")


def _utc(value: datetime, field_name: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware")
    return value.astimezone(timezone.utc)


class OpportunityStatus(StrEnum):
    DISCOVERED = "DISCOVERED"
    TRIAGED = "TRIAGED"
    VERIFIED = "VERIFIED"
    UNVERIFIED = "UNVERIFIED"
    SELECTED = "SELECTED"
    REJECTED = "REJECTED"
    DEFERRED = "DEFERRED"
    STALE = "STALE"


class ClaimStatus(StrEnum):
    VERIFIED = "VERIFIED"
    UNVERIFIED = "UNVERIFIED"
    REJECTED = "REJECTED"
    STALE = "STALE"


class WorkState(StrEnum):
    DRAFT = "DRAFT"
    READY = "READY"
    PLANNED = "PLANNED"
    IN_PROGRESS = "IN_PROGRESS"
    TESTING = "TESTING"
    REVIEW = "REVIEW"
    READY_TO_SUBMIT = "READY_TO_SUBMIT"
    SUBMITTED = "SUBMITTED"
    ACCEPTED = "ACCEPTED"
    REJECTED = "REJECTED"
    DISPUTED = "DISPUTED"
    CLOSED = "CLOSED"
    BLOCKED = "BLOCKED"
    CANCELLED = "CANCELLED"
    EXPIRED = "EXPIRED"
    FAILED = "FAILED"
    INDETERMINATE = "INDETERMINATE"


class FinanceState(StrEnum):
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNVERIFIED = "UNVERIFIED"
    CLAIMED = "CLAIMED"
    APPROVED = "APPROVED"
    RECEIVABLE = "RECEIVABLE"
    PARTIALLY_RECEIVED = "PARTIALLY_RECEIVED"
    RECEIVED = "RECEIVED"
    DISPUTED = "DISPUTED"
    WRITTEN_OFF = "WRITTEN_OFF"


class RiskClass(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    PROHIBITED = "PROHIBITED"


REQUIRED_VERIFICATION_CLAIMS = frozenset({
    "sponsor_identity",
    "funding_evidence",
    "task_status",
    "eligibility",
    "platform_terms",
    "license",
    "ai_policy",
    "acceptance_criteria",
    "payout_conditions",
})


@dataclass(frozen=True, slots=True)
class Money:
    """Exact amount in minor units (e.g. cents); negative values may represent costs."""

    amount_minor: int
    currency: str

    def __post_init__(self) -> None:
        if isinstance(self.amount_minor, bool) or not isinstance(self.amount_minor, int):
            raise ValueError("amount_minor must be an integer")
        if not isinstance(self.currency, str) or not re.fullmatch(r"[A-Z]{3}", self.currency):
            raise ValueError("currency must be a three-letter uppercase code")


@dataclass(frozen=True, slots=True)
class EvidenceReference:
    source_name: str
    uri: str
    evidence_type: str
    observed_at: datetime

    def __post_init__(self) -> None:
        _non_empty(self.source_name, "source_name")
        _non_empty(self.evidence_type, "evidence_type")
        _non_empty(self.uri, "uri")
        _public_http_url(self.uri, "evidence uri")
        object.__setattr__(self, "observed_at", _utc(self.observed_at, "observed_at"))


@dataclass(frozen=True, slots=True)
class VerificationClaim:
    claim_type: str
    status: ClaimStatus
    evidence: tuple[EvidenceReference, ...] = ()
    verified_at: datetime | None = None
    notes: str = ""

    def __post_init__(self) -> None:
        _non_empty(self.claim_type, "claim_type")
        if not isinstance(self.status, ClaimStatus):
            raise ValueError("status must be a ClaimStatus")
        evidence = tuple(self.evidence)
        if any(not isinstance(item, EvidenceReference) for item in evidence):
            raise ValueError("evidence must contain EvidenceReference values")
        object.__setattr__(self, "evidence", evidence)
        if self.verified_at is not None:
            object.__setattr__(self, "verified_at", _utc(self.verified_at, "verified_at"))
        if self.status == ClaimStatus.VERIFIED and (not evidence or self.verified_at is None):
            raise ValueError("verified claims require evidence and verified_at")


@dataclass(frozen=True, slots=True)
class Opportunity:
    opportunity_id: str
    source: str
    source_id: str
    url: str
    title: str
    discovered_at: datetime
    status: OpportunityStatus = OpportunityStatus.DISCOVERED
    reward: Money | None = None
    claims: tuple[VerificationClaim, ...] = ()

    def __post_init__(self) -> None:
        for name in ("opportunity_id", "source", "source_id", "url", "title"):
            _non_empty(getattr(self, name), name)
        _public_http_url(self.url, "opportunity url")
        if not isinstance(self.status, OpportunityStatus):
            raise ValueError("status must be an OpportunityStatus")
        if self.reward is not None and not isinstance(self.reward, Money):
            raise ValueError("reward must be Money or None")
        claims = tuple(self.claims)
        if any(not isinstance(item, VerificationClaim) for item in claims):
            raise ValueError("claims must contain VerificationClaim values")
        claim_types = [claim.claim_type for claim in claims]
        if len(claim_types) != len(set(claim_types)):
            raise ValueError("claim_type values must be unique per opportunity")
        if self.status in {OpportunityStatus.VERIFIED, OpportunityStatus.SELECTED}:
            verified = {claim.claim_type for claim in claims if claim.status == ClaimStatus.VERIFIED}
            missing = REQUIRED_VERIFICATION_CLAIMS - verified
            if missing:
                raise ValueError(f"cannot mark opportunity {self.status.value}: required claims not verified: {', '.join(sorted(missing))}")
        object.__setattr__(self, "discovered_at", _utc(self.discovered_at, "discovered_at"))
        object.__setattr__(self, "claims", claims)


@dataclass(frozen=True, slots=True)
class WorkItem:
    task_id: str
    opportunity_id: str
    title: str
    state: WorkState
    risk_class: RiskClass
    created_at: datetime
    updated_at: datetime
    acceptance_criteria: tuple[str, ...] = ()
    budget_limit: Money | None = None

    def __post_init__(self) -> None:
        for name in ("task_id", "opportunity_id", "title"):
            _non_empty(getattr(self, name), name)
        if not isinstance(self.state, WorkState):
            raise ValueError("state must be a WorkState")
        if not isinstance(self.risk_class, RiskClass):
            raise ValueError("risk_class must be a RiskClass")
        if self.budget_limit is not None and not isinstance(self.budget_limit, Money):
            raise ValueError("budget_limit must be Money or None")
        if self.budget_limit is not None and self.budget_limit.amount_minor < 0:
            raise ValueError("budget_limit cannot be negative")
        object.__setattr__(self, "created_at", _utc(self.created_at, "created_at"))
        object.__setattr__(self, "updated_at", _utc(self.updated_at, "updated_at"))
        if isinstance(self.acceptance_criteria, str):
            raise ValueError("acceptance_criteria must be a sequence of strings, not one string")
        criteria = tuple(self.acceptance_criteria)
        if any(not isinstance(item, str) or not item.strip() for item in criteria):
            raise ValueError("acceptance criteria must be non-empty strings")
        object.__setattr__(self, "acceptance_criteria", tuple(item.strip() for item in criteria))
        if self.updated_at < self.created_at:
            raise ValueError("updated_at cannot be earlier than created_at")
        if self.state not in {WorkState.DRAFT, WorkState.CANCELLED} and not self.acceptance_criteria:
            raise ValueError("non-draft work items require acceptance criteria")
        if self.state not in {WorkState.DRAFT, WorkState.CANCELLED} and self.budget_limit is None:
            raise ValueError("non-draft work items require an explicit budget limit")


@dataclass(frozen=True, slots=True)
class WorkTransition:
    task_id: str
    from_state: WorkState
    to_state: WorkState
    actor: str
    reason: str
    occurred_at: datetime
    reconciled: bool = False
    evidence_refs: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _non_empty(self.task_id, "task_id")
        _non_empty(self.actor, "actor")
        _non_empty(self.reason, "reason")
        if not isinstance(self.from_state, WorkState) or not isinstance(self.to_state, WorkState):
            raise ValueError("transition states must be WorkState values")
        if not isinstance(self.reconciled, bool):
            raise ValueError("reconciled must be a boolean")
        object.__setattr__(self, "occurred_at", _utc(self.occurred_at, "occurred_at"))
        refs = tuple(self.evidence_refs)
        if any(not isinstance(ref, str) or not ref.strip() for ref in refs):
            raise ValueError("evidence_refs must contain non-empty strings")
        object.__setattr__(self, "evidence_refs", refs)


@dataclass(frozen=True, slots=True)
class AuditEvent:
    event_id: str
    actor: str
    action: str
    subject_id: str
    occurred_at: datetime
    outcome: str
    reason: str
    correlation_id: str
    delegation_ref: str | None = None
    details: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        for name in ("event_id", "actor", "action", "subject_id", "outcome", "reason", "correlation_id"):
            _non_empty(getattr(self, name), name)
        if self.delegation_ref is not None:
            _non_empty(self.delegation_ref, "delegation_ref")
        object.__setattr__(self, "occurred_at", _utc(self.occurred_at, "occurred_at"))
        details = tuple(self.details)
        for pair in details:
            if not isinstance(pair, tuple) or len(pair) != 2 or not all(isinstance(v, str) for v in pair):
                raise ValueError("details must contain (string, string) pairs")
        object.__setattr__(self, "details", details)
