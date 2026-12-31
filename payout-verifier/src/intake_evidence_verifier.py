"""Fail-closed validator for structured opportunity evidence bundles.

This validates metadata and cryptographic attestations, not the truth of claims.
The HMAC key must be held only by the trusted verifier runtime.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import re
from typing import Any
from urllib.parse import urlsplit

from evidence_attestation import verify_evidence_item
from autonomous_bounty_hunter.payout_routing import TaskRewardEvidenceEnvelope

ASSET_CODE_RE = re.compile(r"[A-Z0-9][A-Z0-9._-]{0,31}")
VERIFIER_BY_TYPE = {
    "canonical_open": "github_issue_verifier",
    "canonical_status": "github_issue_verifier",
    "funding_proof": "marketplace_funding_verifier",
    "escrow_status": "marketplace_funding_verifier",
    "payment_commitment": "marketplace_funding_verifier",
    "payout_route": {"clawlancer_payout_route_verifier", "algora_payout_route_verifier", "bounty_payout_route_verifier"},
    "platform_policy": "platform_policy_verifier",
    "scope_document": "task_scope_verifier",
    "acceptance_criteria": "task_scope_verifier",
    "capability_assessment": "abh_capability_verifier",
    "qa_plan": "abh_qa_verifier",
    "reward_terms": {"marketplace_reward_verifier", "clawlancer_reward_terms_verifier"},
    # Qualification evidence identities are reserved for source-specific
    # verifiers. No host is trusted until an implementation exists.
    "country_eligibility": "marketplace_eligibility_verifier",
    "age_eligibility": "marketplace_eligibility_verifier",
    "task_requirements": {"github_task_requirements_verifier", "clawlancer_task_requirements_verifier"},
    "kyc_requirement_disclosure": "marketplace_terms_verifier",
    "minimum_cashout": "marketplace_payout_verifier",
    "reward_accumulation": "taskmarket_reward_accumulation_verifier",
    "taskmarket_task_reward_snapshot": "taskmarket_task_reward_verifier",
    "clawlancer_task_reward_snapshot": "clawlancer_task_reward_verifier",
    "bounty_task_reward_snapshot": "bounty_task_reward_verifier",
    "algora_task_reward_snapshot": "algora_task_reward_verifier",
}
GATE_TYPES = {
    "canonical_verified": {"canonical_open", "canonical_status"},
    "funding_verified": {"funding_proof", "escrow_status", "payment_commitment"},
    "payout_route_verified": {"payout_route"},
    "platform_policy_allowed": {"platform_policy"},
    "scope_clear": {"scope_document"},
    "acceptance_criteria_clear": {"acceptance_criteria"},
    "capability_match": {"capability_assessment"},
    "independent_qa_available": {"qa_plan"},
    "country_eligibility_verified": {"country_eligibility"},
    "age_eligibility_verified": {"age_eligibility"},
    "task_requirements_verified": {"task_requirements"},
    "kyc_disclosure_verified": {"kyc_requirement_disclosure"},
    "minimum_cashout_verified": {"minimum_cashout"},
    "reward_accumulation_verified": {"reward_accumulation"},
    "task_reward_verified": {
        "taskmarket_task_reward_snapshot", "clawlancer_task_reward_snapshot",
        "bounty_task_reward_snapshot", "algora_task_reward_snapshot",
    },
}
TRUSTED_HOSTS_BY_VERIFIER = {
    "github_issue_verifier": {"github.com", "api.github.com"},
    "marketplace_reward_verifier": {"clawlancer.ai", "api.taskmarket.dev"},
    "github_task_requirements_verifier": {"github.com"},
    "taskmarket_reward_accumulation_verifier": {"docs.taskmarket.dev"},
    "clawlancer_payout_route_verifier": {"clawlancer.ai"},
    "clawlancer_task_requirements_verifier": {"clawlancer.ai"},
    "clawlancer_reward_terms_verifier": {"clawlancer.ai"},
    "algora_payout_route_verifier": {"raw.githubusercontent.com"},
    "bounty_payout_route_verifier": {"trybounty.ai"},
    "taskmarket_task_reward_verifier": {"taskmarket.dev", "api.taskmarket.dev", "basescan.org", "explore.tempo.xyz"},
    "clawlancer_task_reward_verifier": {"clawlancer.ai", "basescan.org"},
    "bounty_task_reward_verifier": {"trybounty.ai", "docs.trybounty.ai", "github.com", "api.github.com"},
    "algora_task_reward_verifier": {"algora.io", "github.com", "api.github.com", "raw.githubusercontent.com"},
}
MAX_EVIDENCE_AGE = timedelta(hours=24)
MAX_FUTURE_SKEW = timedelta(seconds=60)
MAX_REWARD_MINOR = 10**12


def _valid_https_url(value: Any, allowed_hosts: set[str] | None = None) -> bool:
    if not isinstance(value, str) or len(value) > 2048:
        return False
    try:
        parsed = urlsplit(value)
        host = (parsed.hostname or "").lower()
        return (parsed.scheme == "https" and bool(host)
                and not parsed.username and not parsed.password
                and parsed.port is None and not parsed.fragment
                and allowed_hosts is not None and host in allowed_hosts)
    except ValueError:
        return False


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


def _valid_time(value: Any, *, now: datetime | None = None) -> bool:
    parsed = _parse_time(value)
    current = now or datetime.now(timezone.utc)
    if current.tzinfo is None or current.utcoffset() is None:
        return False
    current = current.astimezone(timezone.utc)
    return parsed is not None and parsed <= current + MAX_FUTURE_SKEW and current - parsed <= MAX_EVIDENCE_AGE


def validate_evidence_bundle(
    bundle: Any, *, expected_subject: str | None = None,
    now: datetime | None = None, attestation_key: str | bytes | None = None,
) -> dict[str, Any]:
    """Validate proof metadata and HMAC. Missing runtime key or signature fails closed."""
    empty_facts = {gate: False for gate in GATE_TYPES}
    if not isinstance(bundle, dict):
        return {"status": "HOLD", "facts": empty_facts, "reward_verified": False,
                "verified_gates": [], "issues": ["evidence_bundle_missing_or_not_object"],
                "evidence_refs": [], "reward": None}
    items = bundle.get("items")
    if not isinstance(items, list):
        items = []
    valid_items, issues = [], []
    for index, item in enumerate(items):
        if not isinstance(item, dict):
            issues.append(f"evidence_item_{index}_not_object")
            continue
        evidence_type = item.get("type")
        verifier = item.get("verifier")
        allowed_hosts = TRUSTED_HOSTS_BY_VERIFIER.get(verifier, set())
        expected_verifier = VERIFIER_BY_TYPE.get(evidence_type)
        allowed_verifiers = ({expected_verifier} if isinstance(expected_verifier, str)
                             else set(expected_verifier or ()))
        if (evidence_type not in VERIFIER_BY_TYPE
                or verifier not in allowed_verifiers
                or not allowed_hosts
                or not isinstance(item.get("verification_run_id"), str)
                or not item.get("verification_run_id", "").strip()
                or not _valid_https_url(item.get("url"), allowed_hosts)
                or not isinstance(item.get("subject"), str) or not item.get("subject", "").strip()
                or (expected_subject is not None and item.get("subject") != expected_subject)
                or not _valid_time(item.get("observed_at"), now=now)
                or item.get("verified") is not True
                or not verify_evidence_item(item, attestation_key)):
            issues.append(f"evidence_item_{index}_invalid_untrusted_or_unsigned")
            continue
        if evidence_type in {
            "taskmarket_task_reward_snapshot", "clawlancer_task_reward_snapshot",
            "bounty_task_reward_snapshot", "algora_task_reward_snapshot",
        }:
            try:
                TaskRewardEvidenceEnvelope.from_signed_item(
                    item, attestation_key=attestation_key, now=now,
                )
            except ValueError:
                issues.append(f"evidence_item_{index}_task_reward_schema_or_signature_invalid")
                continue
        valid_items.append(item)
    facts = {gate: any(item.get("type") in types for item in valid_items)
             for gate, types in GATE_TYPES.items()}
    verified_gates = [gate for gate, passed in facts.items() if passed]
    for gate, passed in facts.items():
        if not passed:
            issues.append(f"{gate}_evidence_missing")
    reward = bundle.get("reward")
    reward_items = [item for item in valid_items if item.get("type") == "reward_terms"]
    reward_item = reward_items[0] if len(reward_items) == 1 else None
    amount = reward.get("amount_minor") if isinstance(reward, dict) else None
    currency = reward.get("currency") if isinstance(reward, dict) else None
    scale = reward.get("minor_unit_scale") if isinstance(reward, dict) else None
    reward_verified = (
        reward_item is not None
        and isinstance(amount, int) and not isinstance(amount, bool)
        and 0 < amount <= MAX_REWARD_MINOR
        and isinstance(currency, str) and ASSET_CODE_RE.fullmatch(currency.upper()) is not None
        # Asset precision is source metadata; do not assume fiat/token decimals.
        and isinstance(scale, int) and not isinstance(scale, bool) and 0 <= scale <= 18
        and reward_item.get("amount_minor") == amount
        and str(reward_item.get("currency", "")).upper() == currency.upper()
        and reward_item.get("minor_unit_scale") == scale
    )
    if not reward_verified:
        issues.append("reward_terms_evidence_missing_mismatched_invalid_or_unsigned")
    refs = list(dict.fromkeys(item["url"] for item in valid_items))
    return {
        "status": "VERIFIED" if all(facts.values()) and reward_verified else "HOLD",
        "facts": facts, "reward_verified": reward_verified,
        "verified_gates": verified_gates, "issues": sorted(set(issues)),
        "evidence_refs": refs, "reward": reward if reward_verified else None,
        "validated_item_count": len(valid_items),
        "validation_note": "HMAC and metadata validated; signer must independently verify external source truth.",
    }
