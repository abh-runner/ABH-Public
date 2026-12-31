import unittest
from dataclasses import replace
from decimal import Decimal
from datetime import datetime, timezone

from autonomous_bounty_hunter.opportunity_trust import (
    Evidence, EvidenceStatus, CompetitionStatus, RewardType, OpportunityFacts,
)
from autonomous_bounty_hunter.economic_gate import EconomicEvidence
from autonomous_bounty_hunter.opportunity_qualification import (
    QualificationInput, evaluate_qualification, rank_qualification_assessments, qualification_input_from_payload,
    unverified_clue_packets_to_payload,
)

NOW = datetime.now(timezone.utc)
STAMP = NOW.isoformat()
URL = "https://platform.example/terms"


def ev(status=EvidenceStatus.PASS, reason="verified on primary source"):
    return Evidence(status=status, source_urls=(URL,), observed_at=STAMP, reason=reason)


def facts():
    return OpportunityFacts(
        issue_open=True, listing_evidence=ev(),
        competition=CompetitionStatus.AVAILABLE, competition_evidence=ev(),
        funding=ev(), reward_type=RewardType.CASH_CONVERTIBLE_STABLECOIN,
        cashout_route=ev(), eligibility=ev(), repository_safety=ev(),
    )


def econ(reward="100"):
    return EconomicEvidence(
        reward_amount=Decimal(reward), reward_currency="USDC",
        entry_fee=Decimal("0"), platform_fee=Decimal("2"),
        network_fee=Decimal("1"), payout_fee=Decimal("1"), fee_currency="USDC",
        opportunity_cost=Decimal("5"), opportunity_cost_currency="USDC",
        estimated_effort_hours=Decimal("2"), acceptance_probability=Decimal("0.8"),
        payment_probability=Decimal("0.9"), funding_verified=True,
        competition_clear=True, terms_verified=True, acceptance_criteria_verified=True,
        payout_route_verified=True, asset_liquidity_verified=True,
    )


def low_reward_econ():
    return replace(econ("5"), platform_fee=Decimal("0"), network_fee=Decimal("0"),
                   payout_fee=Decimal("0"), opportunity_cost=Decimal("0"))


def base():
    return QualificationInput(
        country_code=None, country_eligibility=ev(EvidenceStatus.UNKNOWN, "actor context absent"), age_eligibility=ev(),
        task_requirements=ev(), kyc_requirement_evidence=ev(), kyc_required=False,
        minimum_cashout_amount=Decimal("10"), minimum_cashout_currency="USDC",
        minimum_cashout_evidence=ev(), reward_accumulable=None,
        reward_accumulation_evidence=ev(EvidenceStatus.UNKNOWN, "accumulation not checked"),
        opportunity_facts=facts(), economic_evidence=econ(),
    )



class OpportunityQualificationTests(unittest.TestCase):
    def test_extracted_clues_remain_unknown_and_cannot_qualify(self):
        payload = unverified_clue_packets_to_payload(
            clue_packets=[{
                "source_url": URL,
                "observed_at": STAMP,
                "findings": [
                    {"category": "payout_method", "excerpt": "USDC wallet payout",
                     "status": "UNVERIFIED"},
                    {"category": "availability_or_open", "excerpt": "tasks available",
                     "status": "UNVERIFIED"},
                ],
            }],
        )
        self.assertEqual(payload["country_eligibility"]["status"], "UNKNOWN")
        self.assertEqual(payload["opportunity_facts"]["reward_type"], "UNKNOWN")
        self.assertIsNone(payload["economic_evidence"]["reward_amount"])
        assessment = evaluate_qualification(
            qualification_input_from_payload(payload), now=NOW
        )
        self.assertEqual(assessment.decision, "BLOCKED_EVIDENCE")
        self.assertEqual(assessment.economic_decision, "BLOCKED_EVIDENCE")

    def test_clue_bridge_rejects_missing_or_non_https_source_provenance(self):
        with self.assertRaisesRegex(ValueError, "qualification_clue_packets_required"):
            unverified_clue_packets_to_payload(clue_packets=[])
        with self.assertRaisesRegex(ValueError, "qualification_clue_source_must_be_https"):
            unverified_clue_packets_to_payload(clue_packets=[{
                "source_url": "http://example.test/terms", "observed_at": STAMP,
            }])

    def test_verified_task_terms_cashout_and_economics_pass_without_actor_country(self):
        result = evaluate_qualification(base(), now=NOW)
        self.assertEqual(result.decision, "ELIGIBLE")
        self.assertEqual(result.economic_decision, "ELIGIBLE")
        self.assertEqual(result.expected_value, Decimal("64.12"))
        self.assertFalse(result.human_handoff_required)

    def test_kyc_requirement_blocks_and_hands_off_to_human(self):
        result = evaluate_qualification(replace(base(), kyc_required=True), now=NOW)
        self.assertEqual(result.decision, "BLOCKED_EVIDENCE")
        self.assertTrue(result.human_handoff_required)
        self.assertIn("identity_verification_requires_human_handoff", result.reason_codes)

    def test_explicit_country_restriction_rejects_for_known_actor(self):
        result = evaluate_qualification(replace(base(), country_code="DE",
            country_eligibility=ev(EvidenceStatus.FAIL, "actor country not supported")), now=NOW)
        self.assertEqual(result.decision, "REJECTED")
        self.assertIn("actor country not supported", result.reason_codes)

    def test_unknown_country_does_not_block_without_actor_context(self):
        result = evaluate_qualification(replace(base(), country_code=None,
            country_eligibility=ev(EvidenceStatus.UNKNOWN, "actor context absent")), now=NOW)
        self.assertEqual(result.decision, "ELIGIBLE")
        country = next(g for g in result.gates if g.name == "country_eligibility")
        self.assertTrue(country.passed)
        self.assertFalse(country.blocked)

    def test_country_restriction_is_scoped_to_the_assessed_actor(self):
        blocked = evaluate_qualification(replace(base(), country_code="DE",
            country_eligibility=ev(EvidenceStatus.FAIL, "DE not supported")), now=NOW)
        allowed = evaluate_qualification(replace(base(), country_code="US",
            country_eligibility=ev()), now=NOW)
        self.assertEqual(blocked.decision, "REJECTED")
        self.assertEqual(allowed.decision, "ELIGIBLE")

    def test_unknown_country_blocks_when_actor_context_is_supplied(self):
        result = evaluate_qualification(replace(base(), country_code="DE",
            country_eligibility=ev(EvidenceStatus.UNKNOWN, "actor eligibility not checked")), now=NOW)
        self.assertEqual(result.decision, "BLOCKED_EVIDENCE")
        country = next(g for g in result.gates if g.name == "country_eligibility")
        self.assertFalse(country.passed)
        self.assertTrue(country.blocked)

  
    def test_reward_below_cashout_minimum_without_accumulation_rejects(self):
        item = replace(base(), economic_evidence=low_reward_econ(), reward_accumulable=False,
                       reward_accumulation_evidence=ev())
        result = evaluate_qualification(item, now=NOW)
        self.assertEqual(result.decision, "REJECTED")
        self.assertIn("minimum_cashout_not_reachable", result.reason_codes)

    def test_reward_below_minimum_with_verified_accumulation_passes_cashout_gate(self):
        item = replace(base(), economic_evidence=low_reward_econ(), reward_accumulable=True,
                       reward_accumulation_evidence=ev())
        result = evaluate_qualification(item, now=NOW)
        self.assertEqual(result.decision, "ELIGIBLE")

    def test_unknown_accumulation_blocks_cashout(self):
        item = replace(base(), economic_evidence=low_reward_econ(), reward_accumulable=None)
        result = evaluate_qualification(item, now=NOW)
        self.assertEqual(result.decision, "BLOCKED_EVIDENCE")

    def test_cashout_currency_mismatch_blocks(self):
        item = replace(base(), minimum_cashout_currency="EUR")
        result = evaluate_qualification(item, now=NOW)
        self.assertEqual(result.decision, "BLOCKED_EVIDENCE")
        self.assertIn("cashout_currency_mismatch", result.reason_codes)

    def test_stale_age_evidence_blocks(self):
        stale = Evidence(EvidenceStatus.PASS, (URL,), "2026-11-26T19:00:00+00:00", "old")
        result = evaluate_qualification(replace(base(), age_eligibility=stale), now=NOW)
        self.assertEqual(result.decision, "BLOCKED_EVIDENCE")
        self.assertIn("evidence_is_stale", result.reason_codes)

    def test_final_ranking_prioritizes_verified_expected_value_per_hour(self):
        ranked = rank_qualification_assessments([
            {"candidate_id": "low", "decision": "ELIGIBLE", "expected_value_per_hour": "2.50", "reward_currency": "USD"},
            {"candidate_id": "blocked", "decision": "BLOCKED_EVIDENCE", "expected_value_per_hour": None},
            {"candidate_id": "high", "decision": "ELIGIBLE", "expected_value_per_hour": "8.75", "reward_currency": "USD"},
            {"candidate_id": "rejected", "decision": "REJECTED", "expected_value_per_hour": "-1"},
        ])
        self.assertEqual([item["candidate_id"] for item in ranked],
                         ["high", "low", "blocked", "rejected"])
        self.assertEqual(ranked[0]["ranking_basis"], "verified_expected_value_per_hour_desc:USD")
        self.assertEqual([item["rank"] for item in ranked], [1, 2, 3, 4])

    def test_eligible_candidate_without_positive_expected_value_is_demoted(self):
        ranked = rank_qualification_assessments([
            {"candidate_id": "bad", "decision": "ELIGIBLE", "expected_value_per_hour": None, "reward_currency": "USD"},
            {"candidate_id": "good", "decision": "ELIGIBLE", "expected_value_per_hour": "0.01", "reward_currency": "USD"},
        ])
        self.assertEqual([item["candidate_id"] for item in ranked], ["good", "bad"])
        self.assertEqual(
            ranked[1]["ranking_basis"],
            "eligible_missing_positive_expected_value_or_currency",
        )

    def test_final_ranking_does_not_compare_different_currencies_without_fx(self):
        ranked = rank_qualification_assessments([
            {"candidate_id": "usd", "decision": "ELIGIBLE",
             "expected_value_per_hour": "8.00", "reward_currency": "USD"},
            {"candidate_id": "eur", "decision": "ELIGIBLE",
             "expected_value_per_hour": "7.00", "reward_currency": "EUR"},
        ])
        self.assertEqual({item["ranking_basis"] for item in ranked},
                         {"incomparable_currency_requires_verified_fx"})
        self.assertTrue(all(item["rank"] is None for item in ranked))

    def test_eligible_without_verified_currency_is_demoted(self):
        ranked = rank_qualification_assessments([
            {"candidate_id": "missing-currency", "decision": "ELIGIBLE",
             "expected_value_per_hour": "1000.00"},
            {"candidate_id": "verified", "decision": "ELIGIBLE",
             "expected_value_per_hour": "1.00", "reward_currency": "USD"},
        ])
        self.assertEqual(ranked[0]["candidate_id"], "verified")
        self.assertEqual(
            ranked[1]["ranking_basis"],
            "eligible_missing_positive_expected_value_or_currency",
        )

    def test_country_code_validation(self):
        with self.assertRaises(ValueError):
            evaluate_qualification(replace(base(), country_code="Tunisia"), now=NOW)


if __name__ == "__main__":
    unittest.main()
