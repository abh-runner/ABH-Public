"""Regression tests for the global-scope decision: ABH is a worldwide system; country is optional,
explicit and opportunity-specific. Tunisia appears only as one fixture among several."""
from __future__ import annotations

import inspect
import re
import sys
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # sibling test fixtures, independent of runner cwd

from autonomous_bounty_hunter import objective_runtime
from autonomous_bounty_hunter.open_task_verifier import (
    NOT_MET, NOT_VERIFIED, VERIFIED, ActorContext, assess_opportunity, extract_terms_facts, summarize_mission,
)
from autonomous_bounty_hunter.opportunity_qualification import evaluate_qualification, unverified_clue_packets_to_payload
from test_opportunity_qualification import NOW, EvidenceStatus, base, ev

HOSTS = ("algora.io", "docs.algora.io")
PAYOUT_LIST_DOC = ("Payments\nSupported countries/regions\nPayouts to the following countries/regions are supported:\n"
                   "Albania\nTunisia\nTurkey\nContributors always get 100% of the bounty.\nMinimum payout $20.\n")


def actor(code, name, **extra):
    return ActorContext(applicant_country_code=code, applicant_country_name=name,
                        payout_country_code=code, payout_country_name=name, **extra)


def facts(applicant="VERIFIED_PRIMARY", payout="VERIFIED_PRIMARY", code="TN", name="Tunisia", economics=True):
    out = {
        "applicant_eligibility": {"status": applicant, "value": {"scope": "ACTOR_COUNTRY", "country_code": code, "country_name": name}},
        "payout_country_support": {"status": payout, "value": {"scope": "ACTOR_PAYOUT_COUNTRY", "country_code": code, "country_name": name}},
        "payout_methods": {"status": "VERIFIED_PRIMARY", "value": {"methods": ["Stripe"]}},
        "fees": {"status": "VERIFIED_PRIMARY", "value": {"worker_share_pct": "100", "fee_pct": None}},
        "withdrawal_fee": {"status": "VERIFIED_PRIMARY", "value": {"fixed_usd": "3"}},
        "minimum_payout": {"status": "VERIFIED_PRIMARY", "value": {"amount": "20", "currency": "USD"}},
    }
    if not economics:
        del out["withdrawal_fee"]
    return out


CANDIDATE = {"availability": "OPEN_UNCLAIMED", "reward": {"amount": "100", "currency": "USD"},
             "requirements": {"status": VERIFIED}, "flags": []}


class DifferentCountriesAreIndependent(unittest.TestCase):
    def test_same_terms_page_gives_each_country_its_own_answer(self):
        verdicts = {}
        for code, name in (("TN", "Tunisia"), ("FR", "France"), ("JP", "Japan"), ("BR", "Brazil")):
            f = extract_terms_facts(PAYOUT_LIST_DOC, "https://docs.algora.io/p", HOSTS, actor_context=actor(code, name))
            verdicts[code] = f["payout_country_support"]["status"]
        self.assertEqual(verdicts, {"TN": "VERIFIED_PRIMARY", "FR": "NOT_LISTED", "JP": "NOT_LISTED", "BR": "NOT_LISTED"})

    def test_qualification_for_each_country_is_evaluated_independently(self):
        results = {code: evaluate_qualification(replace(base(), country_code=code), now=NOW) for code in ("TN", "FR", "JP", "BR")}
        self.assertEqual({r.country_code for r in results.values()}, {"TN", "FR", "JP", "BR"})
        self.assertEqual(len({r.decision for r in results.values()}), 1)
        excluded = evaluate_qualification(replace(base(), country_code="TN", country_eligibility=ev(EvidenceStatus.FAIL, "terms exclude this country")), now=NOW)
        other = evaluate_qualification(replace(base(), country_code="FR"), now=NOW)
        self.assertEqual(excluded.decision, "REJECTED")
        self.assertNotEqual(other.decision, "REJECTED")


class MissingCountryEvidenceIsNeverAFalseRejection(unittest.TestCase):
    def test_no_actor_context_is_not_verified_never_not_met(self):
        out = assess_opportunity(CANDIDATE, facts(), actor_context=None)
        self.assertEqual(out["verdict"], NOT_VERIFIED)
        self.assertEqual(out["blockers"], [])
        self.assertIn("applicant_eligibility_unverified_for_actor_context", out["missing"])

    def test_country_none_and_unknown_evidence_is_neutral_without_actor_context(self):
        a = evaluate_qualification(replace(base(), country_code=None, country_eligibility=ev(EvidenceStatus.UNKNOWN, "no country supplied")), now=NOW)
        self.assertIsNone(a.country_code)
        self.assertEqual(a.decision, "ELIGIBLE")
        country = next(g for g in a.gates if g.name == "country_eligibility")
        self.assertTrue(country.passed)
        self.assertFalse(country.blocked)

    def test_invalid_country_is_still_an_input_error_when_supplied(self):
        with self.assertRaises(ValueError):
            evaluate_qualification(replace(base(), country_code="Tunisia"), now=NOW)
        with self.assertRaises(ValueError):
            ActorContext(applicant_country_code="tn")


class OneCountrysRestrictionDoesNotStopOtherMarkets(unittest.TestCase):
    def test_exclusion_for_one_actor_country_leaves_other_countries_unblocked(self):
        text = "Payments are not available in Tunisia for workers."
        tn = extract_terms_facts(text, "https://algora.io/terms", HOSTS, actor_context=actor("TN", "Tunisia"))
        fr = extract_terms_facts(text, "https://algora.io/terms", HOSTS, actor_context=actor("FR", "France"))
        self.assertEqual(tn["applicant_eligibility"]["status"], "EXCLUDED")
        self.assertEqual(fr["applicant_eligibility"]["status"], "UNKNOWN")
        verdict = assess_opportunity(CANDIDATE, {**facts(), "applicant_eligibility": tn["applicant_eligibility"]},
                                     actor_context=actor("TN", "Tunisia", payout_methods=("Stripe",), payout_account_available=True))["verdict"]
        self.assertEqual(verdict, NOT_MET)

    def test_a_blocked_market_does_not_hide_a_verified_market(self):
        tn_actor = actor("TN", "Tunisia", payout_methods=("Stripe",), payout_account_available=True)
        blocked = {"candidate": CANDIDATE, "assessment": assess_opportunity(CANDIDATE, facts(applicant="EXCLUDED"), actor_context=tn_actor)}
        open_market = {"candidate": dict(CANDIDATE, id="b"), "assessment": assess_opportunity(CANDIDATE, facts(), actor_context=tn_actor)}
        self.assertEqual(blocked["assessment"]["verdict"], NOT_MET)
        self.assertEqual(open_market["assessment"]["verdict"], VERIFIED)
        mission = summarize_mission([blocked, open_market], {})
        self.assertEqual(mission["mission_verdict"], VERIFIED)
        self.assertEqual(mission["best_candidate"]["candidate"].get("id"), "b")


class NoCountryIsSilentlySelected(unittest.TestCase):
    def test_context_defaults_are_empty(self):
        ctx = ActorContext()
        self.assertTrue(all(getattr(ctx, f) in (None, ()) for f in ("applicant_country_code", "residency_country_code", "payout_country_code")))
        self.assertIsNone(unverified_clue_packets_to_payload.__kwdefaults__["country_code"])
        sig = inspect.signature(objective_runtime.ObjectiveRuntimeStore.enqueue_candidate_clue_qualification)
        self.assertIsNone(sig.parameters["country_code"].default)

    def test_no_hardcoded_country_literal_in_runtime_code_or_scripts(self):
        root = Path(__file__).resolve().parents[1]
        offenders = []
        for folder in ("src", "scripts", "cloudflare/python-scout/src"):
            for path in (root / folder).rglob("*.py"):
                for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                    if re.search(r"country_code\s*[=:]\s*[\"'][A-Za-z]{2,}[\"']", line) or re.search(r"[\"']TN[\"']|Tunisia", line):
                        offenders.append(f"{path.relative_to(root)}:{n}")
        self.assertEqual(offenders, [])


class PaymentEligibilityAndProfitabilityAreIndependent(unittest.TestCase):
    TN = actor("TN", "Tunisia", payout_methods=("Stripe",), payout_account_available=True)

    def test_payout_country_blocked_while_economics_are_complete(self):
        out = assess_opportunity(CANDIDATE, facts(payout="EXCLUDED"), actor_context=self.TN)
        self.assertEqual(out["criteria"]["payout_country_support"], "EXCLUDED")
        self.assertEqual(out["criteria"]["fees_and_net"], VERIFIED)
        self.assertEqual(out["verdict"], NOT_MET)

    def test_payout_verified_while_economics_are_incomplete(self):
        out = assess_opportunity(CANDIDATE, facts(economics=False), actor_context=self.TN)
        self.assertEqual(out["criteria"]["payout_country_support"], VERIFIED)
        self.assertEqual(out["criteria"]["payout_method"], VERIFIED)
        self.assertEqual(out["criteria"]["fees_and_net"], "UNKNOWN")
        self.assertEqual(out["verdict"], NOT_VERIFIED)

    def test_unknown_payout_account_is_unknown_not_a_profitability_verdict(self):
        out = assess_opportunity(CANDIDATE, facts(), actor_context=actor("TN", "Tunisia", payout_methods=("Stripe",)))
        self.assertEqual(out["criteria"]["payout_method"], "UNKNOWN")
        self.assertEqual(out["criteria"]["fees_and_net"], VERIFIED)
        self.assertEqual(out["verdict"], NOT_VERIFIED)


if __name__ == "__main__":
    unittest.main()
