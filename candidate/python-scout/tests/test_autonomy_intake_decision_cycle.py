import unittest
from unittest.mock import patch
from evidence_attestation import sign_evidence_item
from datetime import datetime, timezone

from autonomous_decision_engine import Action, AutonomyPolicy
from autonomy_intake_decision_cycle import assessment_from_intake, decide_intake_row


def valid_bundle():
    verifiers = {"canonical_open": "github_issue_verifier", "funding_proof": "marketplace_funding_verifier",
                 "payout_route": "marketplace_payout_verifier", "platform_policy": "platform_policy_verifier",
                 "scope_document": "task_scope_verifier", "acceptance_criteria": "task_scope_verifier",
                 "capability_assessment": "abh_capability_verifier", "qa_plan": "abh_qa_verifier",
                 "reward_terms": "marketplace_reward_verifier"}
    return {"items": [{"type": kind, "verifier": verifiers[kind], "verification_run_id": "test-run",
                       "url": "https://github.com/acme/repo/issues/1" if kind == "canonical_open" else "https://clawlancer.ai/api/listings", "observed_at": "2026-11-26T20:00:00Z",
                       "verified": True, "subject": "https://example.com/task/1", **({"amount_minor": 10000, "currency": "USD", "minor_unit_scale": 2} if kind == "reward_terms" else {})} for kind in verifiers],
            "reward": {"amount_minor": 10000, "currency": "USD", "minor_unit_scale": 2}}


def row(**overrides):
    base = {
        "intake_id": "intake-abc", "candidate_type": "READY_WORK",
        "source": "taskmarket", "source_id": "task-1",
        "canonical_url": "https://example.com/task/1", "title": "Paid task",
        "expected_reward_minor": 10000, "reward_currency": "USD",
        "payment_confidence": 95, "evidence_score": 90, "priority_score": 800,
        "effort_minutes": 120, "score_explanation_json": "{}",
    }
    base.update(overrides)
    return base


class IntakeDecisionAdapterTests(unittest.TestCase):
    def test_missing_explicit_facts_hold_even_if_confidence_high(self):
        d = decide_intake_row(row())
        self.assertEqual(d["action"], Action.HOLD.value)
        self.assertIn("funding_unverified", d["reasons"])
        self.assertIn("opportunity_not_verified", d["reasons"])

    def test_explicit_verified_facts_can_be_selected(self):
        facts = {
            "canonical_verified": True, "funding_verified": True,
            "payout_route_verified": True, "platform_policy_allowed": True,
            "scope_clear": True, "acceptance_criteria_clear": True,
            "capability_match": True, "independent_qa_available": True,
            "estimated_cost_minor": 0, "win_probability": 0.8, "risk_score": 10,
        }
        d = decide_intake_row(row(score_explanation_json={"decision_facts": facts, "verification_bundle": valid_bundle()}))
        self.assertEqual(d["action"], Action.HOLD.value)
        self.assertIn("opportunity_not_verified", d["reasons"])

    def test_untrusted_decision_facts_cannot_reduce_cost_or_risk(self):
        facts = {
            "estimated_cost_minor": 0, "win_probability": 1.0,
            "risk_score": 0, "offer_minor": 1,
            "canonical_verified": True, "funding_verified": True,
            "payout_route_verified": True, "platform_policy_allowed": True,
            "scope_clear": True, "acceptance_criteria_clear": True,
            "capability_match": True, "independent_qa_available": True,
        }
        assessment = assessment_from_intake(row(score_explanation_json={
            "decision_facts": facts, "verification_bundle": valid_bundle(),
        }))
        self.assertIsNone(assessment.estimated_cost_minor)
        self.assertIsNone(assessment.win_probability)
        self.assertIsNone(assessment.risk_score)
        self.assertIsNone(assessment.offer_minor)
        self.assertFalse(assessment.funding_verified)
        self.assertFalse(assessment.verified)

    def test_unverified_row_asset_label_does_not_become_evidence(self):
        d = decide_intake_row(row(reward_currency="BTC"))
        self.assertEqual(d["action"], Action.HOLD.value)
        self.assertEqual(d["currency_gate"], "HOLD_ASSET_IDENTITY_UNVERIFIED")
        self.assertIn("reward_missing_or_nonpositive", d["reasons"])

    def test_signed_non_allowlisted_asset_keeps_native_units_but_still_holds(self):
        key = "test-evidence-signing-key-material-32-bytes"
        observed = datetime.now(timezone.utc)
        observed_text = observed.isoformat()
        canonical_url = "https://example.com/task/1"
        reward_item = sign_evidence_item({
            "type": "reward_terms",
            "verifier": "marketplace_reward_verifier",
            "verification_run_id": "btc-run-2",
            "url": "https://clawlancer.ai/api/listings/btc-2",
            "observed_at": observed_text,
            "verified": True,
            "subject": canonical_url,
            "amount_minor": 123456789,
            "currency": "BTC",
            "minor_unit_scale": 8,
        }, key)
        source_row = row(score_explanation_json={
            "verification_bundle": {
                "items": [reward_item],
                "reward": {"amount_minor": 123456789, "currency": "BTC", "minor_unit_scale": 8},
            },
        })
        with patch("autonomy_intake_decision_cycle.EVIDENCE_ATTESTATION_KEY", key):
            assessment = assessment_from_intake(source_row)
            decision = decide_intake_row(source_row)
        self.assertEqual(assessment.reward_minor, 123456789)
        self.assertEqual(decision["currency"], "BTC")
        self.assertEqual(decision["minor_unit_scale"], 8)
        self.assertEqual(decision["currency_gate"], "PASS_ASSET_IDENTITY_ONLY")
        self.assertEqual(decision["action"], Action.HOLD.value)
        self.assertIn("qualification_evidence_unverified", decision["reasons"])
        self.assertEqual(decision["economics_state"], "UNASSESSED")
        self.assertIn("economics_unassessed_not_assumed_loss", decision["reasons"])
        self.assertFalse(decision["evidence_validation"]["facts"]["funding_verified"])
        self.assertFalse(decision["evidence_validation"]["facts"]["payout_route_verified"])

    def test_missing_cost_estimate_is_not_assumed_free(self):
        facts = {
            "canonical_verified": True, "funding_verified": True,
            "payout_route_verified": True, "platform_policy_allowed": True,
            "scope_clear": True, "acceptance_criteria_clear": True,
            "capability_match": True, "independent_qa_available": True,
            "win_probability": 0.95, "risk_score": 5,
        }
        d = decide_intake_row(row(score_explanation_json={"decision_facts": facts, "verification_bundle": valid_bundle()}))
        self.assertEqual(d["action"], Action.HOLD.value)
        self.assertIn("reward_missing_or_nonpositive", d["reasons"])

    def test_signed_reward_only_bundle_is_retained_but_held_from_selection(self):
        key = "test-evidence-signing-key-material-32-bytes"
        bundle = valid_bundle()
        signed_items = []
        for item in bundle["items"]:
            item["observed_at"] = datetime.now(timezone.utc).isoformat()
            signed_items.append(sign_evidence_item(item, key))
        bundle["items"] = signed_items
        source_row = row(score_explanation_json={"verification_bundle": bundle})
        with patch("autonomy_intake_decision_cycle.EVIDENCE_ATTESTATION_KEY", key):
            decision = decide_intake_row(source_row)
        self.assertEqual(decision["action"], Action.HOLD.value)
        self.assertIn("qualification_evidence_unverified", decision["reasons"])
        self.assertEqual(decision["economics_state"], "UNASSESSED")
        self.assertTrue(decision["candidate_retained"])
        self.assertFalse(decision["external_action_authorized"])
        self.assertIn("funding_and_payout_still_unverified", decision["reasons"])

    def test_non_https_evidence_is_ignored(self):
        a = assessment_from_intake(row(canonical_url="http://bad.example"))
        self.assertEqual(a.evidence_refs, ())

    def test_policy_outreach_stays_separate(self):
        facts = {"canonical_verified": True, "funding_verified": True,
                 "payout_route_verified": True, "platform_policy_allowed": True,
                 "scope_clear": True, "acceptance_criteria_clear": True,
                 "capability_match": True, "independent_qa_available": True,
                 "estimated_cost_minor": 0, "win_probability": .8, "risk_score": 5,
                 "offer_minor": 4000}
        d = decide_intake_row(row(score_explanation_json={"decision_facts": facts, "verification_bundle": valid_bundle()}))
        self.assertEqual(d["action"], Action.HOLD.value)
        self.assertFalse(d["external_action_authorized"])



class FakeStatement:
    def __init__(self, db, sql):
        self.db, self.sql, self.params = db, sql, ()

    def bind(self, *params):
        self.params = params
        return self

    async def all(self):
        if "FROM abh_unified_intake" in self.sql:
            return type("Result", (), {"results": self.db.rows})()
        raise AssertionError("unexpected all query")

    async def run(self):
        if "INSERT OR IGNORE INTO abh_autonomy_decision_audit" in self.sql:
            event_id = self.params[0]
            self.db.audit[event_id] = {
                "event_id": event_id, "decision_json": self.params[8],
            }
            return {"meta": {"changes": 1}}
        raise AssertionError("unexpected run query")

    async def first(self):
        if "FROM abh_autonomy_decision_audit" in self.sql:
            return self.db.audit.get(self.params[0])
        raise AssertionError("unexpected first query")


class FakeDB:
    def __init__(self, rows):
        self.rows, self.audit = rows, {}

    def prepare(self, sql):
        return FakeStatement(self, sql)


class DecisionCycleTests(unittest.IsolatedAsyncioTestCase):
    async def test_records_holds_and_read_verifies_audit(self):
        from autonomy_intake_decision_cycle import run_d1_autonomy_decision_cycle
        db = FakeDB([row()])
        result = await run_d1_autonomy_decision_cycle(
            db, now=datetime(2026, 11, 26, tzinfo=timezone.utc), limit=1,
        )
        self.assertEqual(result["status"], "VERIFIED")
        self.assertEqual(result["intake_examined"], 1)
        self.assertEqual(result["decisions_verified"], 1)
        self.assertEqual(result["decision_counts"][Action.HOLD.value], 1)
        self.assertTrue(result["decisions"][0]["candidate_retained"])
        self.assertIsNone(result["selected_candidate"])
        self.assertEqual(result["selection_state"], "REVIEW_CANDIDATES_RETAINED_SELECTION_PENDING_VERIFICATION")
        self.assertIn("trusted_cost_model_unavailable", result["selection_blockers"])
        self.assertIn("candidates_retained_for_review", result["selection_blockers"])
        self.assertTrue(result["decisions"][0]["candidate_retained"])
        self.assertEqual(result["decisions"][0]["retention_disposition"], "RETAIN_FOR_REVIEW")
        self.assertIn("calibrated_win_probability_unavailable", result["selection_blockers"])
        self.assertFalse(result["external_actions"])
        self.assertFalse(result["queue_mutations"])
        self.assertEqual(len(db.audit), 1)

    async def test_qualification_gates_are_audited_as_hold_until_trusted_verifiers_exist(self):
        from autonomy_intake_decision_cycle import run_d1_autonomy_decision_cycle
        db = FakeDB([row()])
        result = await run_d1_autonomy_decision_cycle(
            db, now=datetime(2026, 11, 26, tzinfo=timezone.utc), limit=1,
        )
        qualification = result["decisions"][0]["qualification_validation"]
        self.assertEqual(qualification["status"], "HOLD")
        self.assertTrue(all(value is False for value in qualification["facts"].values()))
        self.assertIsNone(qualification["human_kyc_required"])
        self.assertIn(
            "country_age_terms_and_kyc_verifiers_unavailable",
            result["selection_blockers"],
        )
        self.assertIn(
            "minimum_cashout_and_reward_accumulation_verifiers_unavailable",
            result["selection_blockers"],
        )
        self.assertFalse(result["external_actions"])
        self.assertFalse(result["queue_mutations"])

    async def test_unverified_economics_never_select_candidate(self):
        from autonomy_intake_decision_cycle import run_d1_autonomy_decision_cycle
        facts = {
            "canonical_verified": True, "funding_verified": True,
            "payout_route_verified": True, "platform_policy_allowed": True,
            "scope_clear": True, "acceptance_criteria_clear": True,
            "capability_match": True, "independent_qa_available": True,
            "estimated_cost_minor": 0, "win_probability": 0.9, "risk_score": 5,
        }
        db = FakeDB([row(score_explanation_json={"decision_facts": facts, "verification_bundle": valid_bundle()})])
        result = await run_d1_autonomy_decision_cycle(
            db, now=datetime(2026, 11, 26, tzinfo=timezone.utc), limit=1,
        )
        self.assertEqual(result["eligible_count"], 0)
        self.assertIsNone(result["selected_candidate"])
        self.assertEqual(result["decision_counts"][Action.HOLD.value], 1)


if __name__ == "__main__":
    unittest.main()
