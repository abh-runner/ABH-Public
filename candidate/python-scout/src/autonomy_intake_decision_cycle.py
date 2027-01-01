"""D1 intake adapter and append-only decision audit for ABH autonomy.

No outreach, submissions, payments, or execution occur in this module.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from typing import Any

from autonomous_decision_engine import (
    Action, AutonomyPolicy, OpportunityAssessment, evaluate_opportunity,
)
from intake_evidence_verifier import validate_evidence_bundle

# Runtime-only secret supplied to the trusted verifier; never commit this key.
EVIDENCE_ATTESTATION_KEY = os.environ.get("ABH_EVIDENCE_HMAC_KEY")

MAX_INTAKE_ROWS = 100
ASSET_CODE_RE = re.compile(r"[A-Z0-9][A-Z0-9._-]{0,31}")


def _rows(result: Any) -> list[dict[str, Any]]:
    rows = getattr(result, "results", None)
    if rows is None and isinstance(result, dict):
        rows = result.get("results", [])
    return rows if isinstance(rows, list) else []


def _json_object(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            decoded = json.loads(value)
        except (ValueError, TypeError):
            return {}
        return decoded if isinstance(decoded, dict) else {}
    return {}


def assessment_from_intake(row: dict[str, Any]) -> OpportunityAssessment:
    """Translate intake row only using explicit evidence flags; fail closed."""
    explanation = _json_object(row.get("score_explanation_json"))
    # Prefer separately persisted producer evidence; legacy embedded bundle is fallback.
    persisted_bundle = _json_object(row.get("evidence_bundle_json"))
    bundle = persisted_bundle if persisted_bundle else explanation.get("verification_bundle")
    expected_subject = row.get("canonical_url")
    validated = validate_evidence_bundle(
        bundle,
        expected_subject=expected_subject if isinstance(expected_subject, str) else None,
        attestation_key=EVIDENCE_ATTESTATION_KEY,
    )
    # Producer-supplied decision_facts are untrusted and never authorize a gate.
    verified_facts = validated.get("facts", {})
    source = str(row.get("source") or "unknown")
    source_id = str(row.get("source_id") or row.get("intake_id") or "")
    intake_id = str(row.get("intake_id") or "")
    refs = tuple(validated.get("evidence_refs", []))
    reward_record = validated.get("reward") if validated.get("reward_verified") else None
    raw_reward = reward_record.get("amount_minor") if isinstance(reward_record, dict) else 0
    # Keep the source-verified amount in its native atomic units. No FX or
    # cross-asset normalization is performed; the portfolio intake guard owns
    # cross-run comparability. Signed reward evidence may retain a candidate for
    # private review, but it does not authorize selection or external action.
    reward = raw_reward if isinstance(raw_reward, int) and not isinstance(raw_reward, bool) else 0
    # Intake effort and producer-supplied economics are not trusted estimates.
    # Keep unknown values unknown; do not manufacture a loss or a zero win rate.
    hours = None
    cost_minor = None
    win_probability = None
    risk_score = None
    return OpportunityAssessment(
        opportunity_id=intake_id or f"{source}:{source_id}",
        verified=verified_facts.get("canonical_verified") is True,
        funding_verified=verified_facts.get("funding_verified") is True,
        payout_route_verified=verified_facts.get("payout_route_verified") is True,
        platform_policy_allows=verified_facts.get("platform_policy_allowed") is True,
        scope_clear=verified_facts.get("scope_clear") is True,
        acceptance_criteria_clear=verified_facts.get("acceptance_criteria_clear") is True,
        capability_match=verified_facts.get("capability_match") is True,
        independent_qa_available=verified_facts.get("independent_qa_available") is True,
        reward_minor=reward,
        estimated_cost_minor=cost_minor,
        estimated_hours=hours,
        win_probability=win_probability,
        risk_score=risk_score,
        offer_minor=None,
        evidence_refs=refs,
        reward_verified=validated.get("reward_verified") is True,
    )


def _verified_currency(explanation: dict[str, Any]) -> str | None:
    expected_subject = explanation.get("canonical_url")
    result = validate_evidence_bundle(explanation.get("verification_bundle"),
                                      expected_subject=expected_subject if isinstance(expected_subject, str) else None,
                                      attestation_key=EVIDENCE_ATTESTATION_KEY)
    reward = result.get("reward")
    return reward.get("currency") if isinstance(reward, dict) else None


def decide_intake_row(row: dict[str, Any], policy: AutonomyPolicy = AutonomyPolicy()) -> dict[str, Any]:
    assessment = assessment_from_intake(row)
    decision = evaluate_opportunity(assessment, policy)
    explanation = _json_object(row.get("score_explanation_json"))
    persisted_bundle = _json_object(row.get("evidence_bundle_json"))
    bundle = persisted_bundle if persisted_bundle else explanation.get("verification_bundle")
    currency = _verified_currency({"verification_bundle": bundle, "canonical_url": row.get("canonical_url")})
    currency_gate = (
        "PASS_ASSET_IDENTITY_ONLY"
        if isinstance(currency, str) and ASSET_CODE_RE.fullmatch(currency.upper()) is not None
        else "HOLD_ASSET_IDENTITY_UNVERIFIED"
    )
    validated_evidence = validate_evidence_bundle(
        bundle,
        expected_subject=row.get("canonical_url") if isinstance(row.get("canonical_url"), str) else None,
        attestation_key=EVIDENCE_ATTESTATION_KEY,
    )
    decision_payload = decision.as_dict()
    decision_payload.update({
        "intake_id": row.get("intake_id"),
        "source": row.get("source"),
        "source_id": row.get("source_id"),
        "title": row.get("title"),
        "canonical_url": row.get("canonical_url"),
        "candidate_type": row.get("candidate_type"),
        "existing_priority": row.get("priority_score"),
        "currency": currency,
        "currency_gate": currency_gate,
        "minor_unit_scale": validated_evidence.get("reward", {}).get("minor_unit_scale")
            if isinstance(validated_evidence.get("reward"), dict) else None,
        "evidence_validation": validated_evidence,
        # These qualification facts remain false until their dedicated
        # source-specific verifiers are implemented and trusted.
        "qualification_validation": {
            "status": "VERIFIED" if all(
                validated_evidence.get("facts", {}).get(gate) is True
                for gate in (
                    "country_eligibility_verified", "age_eligibility_verified",
                    "task_requirements_verified", "kyc_disclosure_verified",
                    "minimum_cashout_verified", "reward_accumulation_verified",
                )
            ) else "HOLD",
            "facts": {
                gate: validated_evidence.get("facts", {}).get(gate) is True
                for gate in (
                    "country_eligibility_verified", "age_eligibility_verified",
                    "task_requirements_verified", "kyc_disclosure_verified",
                    "minimum_cashout_verified", "reward_accumulation_verified",
                )
            },
            "human_kyc_required": None,
        },
        "evidence_score": row.get("evidence_score"),
        "payment_confidence": row.get("payment_confidence"),
        "intake_explanation": explanation,
        # Uncertain economics are retained for follow-up, never silently filtered.
        "candidate_retained": True,
        "retention_disposition": "RETAIN_FOR_REVIEW",
        "economics_state": (
            "UNASSESSED" if assessment.estimated_cost_minor is None or assessment.win_probability is None
            else "ASSESSED"
        ),
    })
    # A candidate may be retained for private review, but must not enter the
    # eligible/selection set until every qualification gate is source-verified.
    if decision_payload["qualification_validation"]["status"] != "VERIFIED":
        decision_payload["action"] = Action.HOLD.value
        decision_payload["reasons"] = sorted(set(
            list(decision_payload.get("reasons", [])) + ["qualification_evidence_unverified"]
        ))
    return decision_payload


async def run_d1_autonomy_decision_cycle(
    database: Any, *, now: datetime | None = None, limit: int = 50,
    policy: AutonomyPolicy = AutonomyPolicy(),
) -> dict[str, Any]:
    """Evaluate bounded queued rows, append/read-verify audit, and report top eligible.

    This is deliberately a read-and-audit cycle. Queue state is not mutated, and
    external action flags remain off. Each run is idempotent by run ID plus intake ID.
    """
    observed = now or datetime.now(timezone.utc)
    if observed.tzinfo is None or observed.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_INTAKE_ROWS:
        raise ValueError(f"limit must be 1..{MAX_INTAKE_ROWS}")
    stamp = observed.astimezone(timezone.utc).isoformat()
    run_id = "decision-" + observed.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    result = await database.prepare(
        """SELECT intake_id,candidate_type,source,source_id,canonical_url,title,observed_at,
                  expected_reward_minor,reward_currency,payment_confidence,evidence_score,
                  delivery_fit_score,effort_minutes,expected_value_minor,priority_score,
                  score_explanation_json,queue_status,
                  (SELECT b.bundle_json FROM abh_evidence_bundles b
                   WHERE b.intake_id=abh_unified_intake.intake_id
                   ORDER BY b.produced_at DESC LIMIT 1) AS evidence_bundle_json
           FROM abh_unified_intake
           WHERE queue_status IN ('QUEUED','HOLD')
           ORDER BY priority_score DESC,last_seen_at DESC LIMIT ?"""
    ).bind(limit).all()
    rows = _rows(result)
    decisions = [decide_intake_row(row, policy) for row in rows]
    eligible = [d for d in decisions if d["action"] in (Action.SELECT.value, Action.PREPARE_OFFER.value)]
    eligible.sort(key=lambda d: (d["score"], d["expected_profit_minor"], d.get("existing_priority") or 0), reverse=True)
    selected = eligible[0] if eligible else None
    inserted = 0
    verified = 0
    for decision in decisions:
        event_id = f"{run_id}:{decision['opportunity_id']}"
        encoded = json.dumps(decision, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        await database.prepare(
            """INSERT OR IGNORE INTO abh_autonomy_decision_audit
               (event_id,run_id,intake_id,decision,score,expected_value_minor,
                expected_profit_minor,reasons_json,decision_json,created_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)"""
        ).bind(
            event_id, run_id, decision.get("intake_id"), decision["action"], decision["score"],
            decision["expected_value_minor"], decision["expected_profit_minor"],
            json.dumps(decision["reasons"], separators=(",", ":")), encoded, stamp,
        ).run()
        row_check = await database.prepare(
            "SELECT event_id,decision_json FROM abh_autonomy_decision_audit WHERE event_id=? LIMIT 1"
        ).bind(event_id).first()
        if not isinstance(row_check, dict) or row_check.get("event_id") != event_id or row_check.get("decision_json") != encoded:
            raise RuntimeError("autonomy_decision_audit_readback_mismatch")
        inserted += 1
        verified += 1
    return {
        "status": "VERIFIED" if verified == len(decisions) else "PARTIAL",
        "run_id": run_id,
        "intake_examined": len(rows),
        "decisions_written": inserted,
        "decisions_verified": verified,
        "eligible_count": len(eligible),
        "selected_candidate": selected,
        "selection_state": "REVIEW_CANDIDATES_RETAINED_SELECTION_PENDING_VERIFICATION",
        "selection_blockers": [
            "trusted_cost_model_unavailable",
            "calibrated_win_probability_unavailable",
            "candidates_retained_for_review",
            "funding_and_payout_verifiers_unavailable",
            "country_age_terms_and_kyc_verifiers_unavailable",
            "minimum_cashout_and_reward_accumulation_verifiers_unavailable",
        ],
        "decision_counts": {action.value: sum(d["action"] == action.value for d in decisions) for action in Action},
        "external_actions": False,
        "queue_mutations": False,
        "decisions": decisions,
    }
