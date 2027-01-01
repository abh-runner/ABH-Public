from __future__ import annotations

import unittest
from datetime import datetime, timezone

from autonomous_bounty_hunter.open_task_verifier import (
    ActorContext, NOT_MET, NOT_VERIFIED, VERIFIED, assess_opportunity, classify_source_page,
    discover_github_bounties, extract_terms_facts, filter_search_results, merge_facts,
    net_economics, parse_rewards, summarize_mission, verify_github_bounty_issue,
)

NOW = datetime(2026, 11, 28, tzinfo=timezone.utc)

# Tunisia is ONE explicit fixture among others; no country is ever a default.
ACTOR = ActorContext(applicant_country_code="TN", applicant_country_name="Tunisia",
                     payout_country_code="TN", payout_country_name="Tunisia",
                     payout_methods=("Stripe",), payout_account_available=True)


def assess(candidate, facts, actor=ACTOR):
    return assess_opportunity(candidate, facts, actor_context=actor)

# Shapes below are trimmed copies of live GitHub API responses observed on 2026-11-28.
ALGORA_BOT = {"user": {"login": "algora-pbc[bot]"}, "html_url": "https://github.com/o/r/issues/916#c1",
              "body": "## \U0001f48e $800 bounty [\u2022 Stacylia](https://algora.io/Stacylia)\n"
                      "### Steps to solve:\n1. **Start working**: Comment `/attempt #916`"}
TRAP_ISSUE = {"state": "open", "assignees": [], "title": "[ Crypto ] Fix MultiSigWallet race",
              "html_url": "https://github.com/UnsafeLabs/Bounty-Hunters/issues/916",
              "created_at": "2026-05-15T00:00:00Z", "updated_at": "2026-11-28T00:00:00Z",
              "labels": [{"name": "\U0001f48e Bounty"}, {"name": "AI Agent friendly"},
                         {"name": "AI only allowed - no humans"}, {"name": "$800"}]}
TRAP_REPO = {"full_name": "UnsafeLabs/Bounty-Hunters", "name": "Bounty-Hunters", "private": False, "stargazers_count": 59,
             "created_at": "2026-05-13T00:00:00Z", "archived": False}
CLEAN_ISSUE = {"state": "open", "assignees": [], "title": "Add retry to client",
               "html_url": "https://github.com/acme/lib/issues/7", "created_at": "2026-11-01T00:00:00Z",
               "updated_at": "2026-11-20T00:00:00Z", "labels": [{"name": "\U0001f48e Bounty"}, {"name": "$100"}],
               "body": "### Requirements\n- Add retry handling to the client when a request times out, and ensure retries are bounded and covered by tests."}
CLEAN_REPO = {"full_name": "acme/lib", "name": "lib", "private": False, "owner": {"login": "acme"}, "stargazers_count": 900,
              "created_at": "2021-01-01T00:00:00Z", "archived": False}
CLEAN_COMMENT = {"user": {"login": "algora-pbc[bot]"}, "body": "## \U0001f48e $100 bounty \u2022 Acme"}

# Historical copy of Algora's payout doc (the live page returned 404 on 2026-11-28).
ALGORA_DOC = ("Payments\nSupported countries/regions\nPayouts to the following countries/regions are supported:\n"
              "Albania\nAlgeria\nTunisia\nTurkey\nContributors always get 100% of the bounty.\n"
              "Algora charges a % fee over your awarded bounty. Withdrawal fee of $3 per payout.\n"
              "Minimum payout $20.\n")
ALGORA_LLMS = ("# Algora\n> Algora is a technical recruiter and hiring platform for software engineers. "
               "Pricing is contingency: 20% of the engineer's first-year salary, paid only when a hire is made.")


class RewardAndPageTests(unittest.TestCase):
    def test_reward_needs_reward_context_and_ignores_plain_prices(self):
        self.assertEqual(parse_rewards("Pro plan costs $49 per month")[0:1], [])
        found = parse_rewards("## \U0001f48e $1,250.50 bounty")
        self.assertEqual((found[0]["amount"], found[0]["currency"]), ("1250.50", "USD"))
        self.assertEqual(parse_rewards("reward 40 USDC")[0]["currency"], "USDC")

    def test_homepage_policy_notfound_and_empty_org_page_are_not_open_tasks(self):
        cases = {
            "PLATFORM_HOMEPAGE": dict(url="https://microtasks.example/", title="Earn money",
                                     text="Join thousands of workers and browse tasks after you register today."),
            "POLICY_PAGE": dict(url="https://algora.io/llms.txt", title="Algora",
                                text=ALGORA_LLMS),
            "NOT_FOUND": dict(url="https://algora.io/bounties", title="404", text="Not found", http_status=404),
            # live Algora org page on 2026-11-28: signal words but no task
            "PLATFORM_PAGE": dict(url="https://algora.io/projectdiscovery", title="ProjectDiscovery",
                                  text="ProjectDiscovery Democratizing cybersecurity No jobs yet "
                                       "Open positions will appear here once created Footer"),
        }
        for expected, kwargs in cases.items():
            result = classify_source_page(**kwargs)
            self.assertEqual(result["kind"], expected, kwargs["url"])
            self.assertFalse(result["is_open_task_evidence"], kwargs["url"])

    def test_listing_with_rewarded_records_is_task_evidence_but_not_a_verdict(self):
        page = classify_source_page(url="https://board.example/open", title="Open tasks",
                                    text="Available tasks: Label images reward: $2.00. Transcribe audio reward: $3.50. "
                                         "Survey pay: $1.20")
        self.assertEqual(page["kind"], "TASK_LISTING")
        self.assertTrue(page["is_open_task_evidence"])

    def test_pricing_page_with_many_prices_is_not_a_task_listing(self):
        page = classify_source_page(
            url="https://market.example/pricing",
            title="Pricing",
            text="Starter plan $10 per month. Pro plan $30 per month. Enterprise plan $100 per month.",
        )
        self.assertEqual(page["kind"], "POLICY_PAGE")
        self.assertFalse(page["is_open_task_evidence"])

    def test_homepage_with_reward_language_is_still_a_homepage(self):
        page = classify_source_page(
            url="https://market.example/",
            title="Earn money",
            text="Open tasks reward $10. Available tasks reward $20. Browse jobs reward $30.",
        )
        self.assertEqual(page["kind"], "PLATFORM_HOMEPAGE")
        self.assertFalse(page["is_open_task_evidence"])

    def test_search_filter_drops_irrelevant_and_unsafe_results_and_records_why(self):
        links = [{"url": "https://www.cisa.gov/resources", "title": "Cyber Security Procurement"},
                 {"url": "https://www.pornhub.com/", "title": "Free videos"},
                 {"url": "http://insecure.example/x", "title": "bounty"},
                 {"url": "https://algora.io/docs", "title": "Algora bounties docs"}]

        def relevance(url, title):
            ok = "algora" in url or "bount" in title.casefold()
            return {"status": "RELEVANT" if ok else "IRRELEVANT"}
        kept, rejected = filter_search_results(links, relevance)
        self.assertEqual([k["url"] for k in kept], ["https://algora.io/docs"])
        self.assertEqual({r["reason"] for r in rejected},
                         {"irrelevant_to_query", "unsafe_or_adult_content", "not_public_https_url"})


class TermsFactsTests(unittest.TestCase):
    HOSTS = ("algora.io", "docs.algora.io")

    def test_applicant_country_is_only_evaluated_when_context_is_supplied(self):
        none = extract_terms_facts(ALGORA_DOC, "https://docs.algora.io/bounties/payments", self.HOSTS)
        self.assertEqual(none["applicant_eligibility"]["status"], "UNKNOWN")
        self.assertEqual(none["payout_country_support"]["status"], "UNKNOWN")
        self.assertEqual(none["fees"]["value"]["worker_share_pct"], "100")
        self.assertEqual(none["withdrawal_fee"]["value"], {"fixed_usd": "3"})
        self.assertEqual(none["minimum_payout"]["value"], {"amount": "20", "currency": "USD"})

    def test_payout_country_list_is_payout_evidence_not_applicant_eligibility(self):
        tn = extract_terms_facts(ALGORA_DOC, "https://docs.algora.io/bounties/payments", self.HOSTS, actor_context=ACTOR)
        self.assertEqual(tn["payout_country_support"]["status"], "VERIFIED_PRIMARY")
        self.assertIn("Tunisia", tn["payout_country_support"]["excerpt"])
        self.assertEqual(tn["applicant_eligibility"]["status"], "UNKNOWN")

    def test_same_text_on_a_third_party_site_is_never_primary(self):
        facts = extract_terms_facts(ALGORA_DOC, "https://reviews.example/algora", self.HOSTS, actor_context=ACTOR)
        self.assertEqual(facts["payout_country_support"]["status"], "SECONDARY_UNVERIFIED")
        self.assertNotIn("VERIFIED_PRIMARY", {f["status"] for f in facts.values()})

    def test_exclusion_applies_only_to_the_named_actor_country(self):
        text = "Payments are not available in Tunisia for workers."
        tn = extract_terms_facts(text, "https://algora.io/terms", self.HOSTS, actor_context=ACTOR)
        self.assertEqual(tn["applicant_eligibility"]["status"], "EXCLUDED")
        fr = extract_terms_facts(text, "https://algora.io/terms", self.HOSTS, actor_context=ActorContext(
            applicant_country_code="FR", applicant_country_name="France"))
        self.assertEqual(fr["applicant_eligibility"]["status"], "UNKNOWN")
        unlisted = extract_terms_facts("Supported countries: France, Spain. Workers from these countries may apply.",
                                       "https://algora.io/terms", self.HOSTS, actor_context=ACTOR)
        self.assertEqual(unlisted["applicant_eligibility"]["status"], "NOT_LISTED")

    def test_live_llms_text_proves_nothing_about_payout_or_country(self):
        facts = extract_terms_facts(ALGORA_LLMS, "https://algora.io/llms.txt", self.HOSTS, actor_context=ACTOR)
        self.assertEqual(facts["applicant_eligibility"]["status"], "UNKNOWN")
        self.assertEqual(facts["payout_country_support"]["status"], "UNKNOWN")
        self.assertEqual(facts["payout_methods"]["status"], "UNKNOWN")

    def test_merge_keeps_exclusion_over_primary(self):
        a = {"country": {"status": "VERIFIED_PRIMARY"}}
        b = {"country": {"status": "EXCLUDED"}}
        self.assertEqual(merge_facts(a, b)["country"]["status"], "EXCLUDED")


class GithubBountyTests(unittest.TestCase):
    def test_agent_targeted_repo_is_flagged_high_risk(self):
        out = verify_github_bounty_issue(TRAP_ISSUE, [ALGORA_BOT], TRAP_REPO, now=NOW)
        self.assertEqual(out["reward"]["amount"], "800")
        self.assertIn("AGENT_TARGETED_BOUNTY_POSSIBLE_TRAP", out["flags"])
        self.assertTrue(out["high_risk"])

    def test_rewarded_label_makes_task_unavailable(self):
        issue = dict(CLEAN_ISSUE, labels=[{"name": "\U0001f48e Bounty"}, {"name": "\U0001f4b0 Rewarded"}])
        self.assertEqual(verify_github_bounty_issue(issue, [CLEAN_COMMENT], CLEAN_REPO, now=NOW)["availability"],
                         "ALREADY_REWARDED")

    def test_arbitrary_commenter_cannot_create_funder_reward(self):
        comment = {"user": {"login": "random-contributor"}, "body": "/bounty $900"}
        out = verify_github_bounty_issue(CLEAN_ISSUE, [comment], CLEAN_REPO, now=NOW)
        self.assertIsNone(out["reward"])
        self.assertIn("NO_FUNDER_REWARD_STATEMENT", out["flags"])

    def test_lookalike_algora_username_cannot_state_funder_reward(self):
        comment = {"user": {"login": "algora-fake"}, "body": "/bounty $900"}
        out = verify_github_bounty_issue(CLEAN_ISSUE, [comment], CLEAN_REPO, now=NOW)
        self.assertIsNone(out["reward"])
        self.assertIsNone(out["funder_platform"])
        self.assertIn("NO_FUNDER_REWARD_STATEMENT", out["flags"])

    def test_repository_owner_can_state_funder_reward(self):
        comment = {"user": {"login": "acme"}, "body": "We offer a $100 bounty for this issue."}
        out = verify_github_bounty_issue(CLEAN_ISSUE, [comment], CLEAN_REPO, now=NOW)
        self.assertEqual(out["reward"]["amount"], "100")
        self.assertEqual(out["reward"]["comment_by"], "acme")

    def test_private_or_unknown_repository_visibility_is_high_risk(self):
        for private_value in (True, None):
            repo = dict(CLEAN_REPO)
            if private_value is None:
                repo.pop("private", None)
            else:
                repo["private"] = True
            out = verify_github_bounty_issue(CLEAN_ISSUE, [CLEAN_COMMENT], repo, now=NOW)
            self.assertTrue(out["high_risk"])
            self.assertIn("REPOSITORY_VISIBILITY_NOT_CONFIRMED_PUBLIC", out["flags"])

    def test_contributor_already_working_means_contested(self):
        comments = [CLEAN_COMMENT, {"user": {"login": "dev"}, "body": "I'd like to pick this up."}]
        out = verify_github_bounty_issue(CLEAN_ISSUE, comments, CLEAN_REPO, now=NOW)
        self.assertEqual(out["availability"], "OPEN_WITH_ATTEMPTS")

    def test_test_repo_without_funder_statement_is_not_a_real_bounty(self):
        issue = dict(CLEAN_ISSUE, title="\U0001f48e Bounty $50: parse_duration", labels=[{"name": "\U0001f48e Bounty"}])
        repo = {"full_name": "x/bounty-pipeline-e2e-verify", "name": "bounty-pipeline-e2e-verify",
                "stargazers_count": 0, "created_at": "2026-11-24T00:00:00Z"}
        out = verify_github_bounty_issue(issue, [], repo, now=NOW)
        self.assertIsNone(out["reward"])
        self.assertTrue(out["high_risk"])
        self.assertIn("NO_FUNDER_REWARD_STATEMENT", out["flags"])

    def test_discovery_skips_private_repository_before_fetching_comments(self):
        urls = []
        def fetch(url):
            urls.append(url)
            if "search/issues" in url:
                return {"items": [dict(CLEAN_ISSUE, comments=2,
                    repository_url="https://api.github.com/repos/acme/lib",
                    comments_url="https://api.github.com/repos/acme/lib/issues/7/comments")]}
            return dict(CLEAN_REPO, private=True)
        self.assertEqual(discover_github_bounties(fetch, limit=3, now=NOW), [])
        self.assertEqual(len(urls), 2)
        self.assertIn("is%3Apublic", urls[0])
        self.assertTrue(urls[1].endswith("/repos/acme/lib"))

    def test_discovery_reads_only_api_github_and_skips_comment_fetch_when_none(self):
        urls = []

        def fetch(url):
            urls.append(url)
            if "search/issues" in url:
                return {"items": [dict(CLEAN_ISSUE, comments=0, repository_url="https://api.github.com/repos/acme/lib",
                                       comments_url="https://api.github.com/repos/acme/lib/issues/7/comments")]}
            return CLEAN_REPO
        out = discover_github_bounties(fetch, limit=3, now=NOW)
        self.assertEqual(len(out), 1)
        self.assertTrue(all(u.startswith("https://api.github.com/") for u in urls))
        self.assertIn("no%3Aassignee", urls[0])
        self.assertIn("is%3Apublic", urls[0])
        self.assertFalse(any("comments" in u for u in urls))


class VerdictTests(unittest.TestCase):
    GOOD_FACTS = {
        "applicant_eligibility": {"status": "VERIFIED_PRIMARY",
                                  "value": {"scope": "ACTOR_COUNTRY", "country_code": "TN", "country_name": "Tunisia"}},
        "payout_country_support": {"status": "VERIFIED_PRIMARY",
                                   "value": {"scope": "ACTOR_PAYOUT_COUNTRY", "country_code": "TN", "country_name": "Tunisia"}},
        "payout_methods": {"status": "VERIFIED_PRIMARY",
                           "value": {"methods": ["Stripe"], "country_specific": True}},
        "fees": {"status": "VERIFIED_PRIMARY", "value": {"worker_share_pct": "100", "fee_pct": None}},
        "withdrawal_fee": {"status": "VERIFIED_PRIMARY", "value": {"fixed_usd": "3"}},
        "minimum_payout": {"status": "VERIFIED_PRIMARY",
                           "value": {"amount": "20", "currency": "USD"}},
    }

    def _candidate(self, **over):
        base = verify_github_bounty_issue(CLEAN_ISSUE, [CLEAN_COMMENT], CLEAN_REPO, now=NOW)
        base.update(over)
        return base

    def test_verified_only_when_every_criterion_is_primary_sourced(self):
        out = assess(self._candidate(), self.GOOD_FACTS)
        self.assertEqual(out["verdict"], VERIFIED)
        self.assertEqual(out["net_economics"]["net_usd"], "97.00")

    def test_original_task_requirements_are_required_for_verified_verdict(self):
        candidate = self._candidate()
        candidate["requirements"] = {"status": "UNKNOWN"}
        self.assertEqual(assess(candidate, self.GOOD_FACTS)["verdict"], NOT_VERIFIED)
        self.assertIn(
            "task_requirements_not_clear_in_original_source",
            assess(candidate, self.GOOD_FACTS)["missing"],
        )

    def test_each_missing_primary_fact_downgrades_to_not_verified(self):
        for key in ("applicant_eligibility", "payout_country_support", "payout_methods", "fees", "withdrawal_fee", "minimum_payout"):
            facts = {k: v for k, v in self.GOOD_FACTS.items() if k != key}
            self.assertEqual(assess(self._candidate(), facts)["verdict"], NOT_VERIFIED, key)

    def test_exclusion_unavailability_and_high_risk_are_not_met(self):
        excluded = dict(self.GOOD_FACTS, applicant_eligibility={"status": "EXCLUDED", "value": {"scope": "ACTOR_COUNTRY", "country_code": "TN", "country_name": "Tunisia"}})
        self.assertEqual(assess(self._candidate(), excluded)["verdict"], NOT_MET)
        self.assertEqual(assess(self._candidate(availability="ASSIGNED"), self.GOOD_FACTS)["verdict"], NOT_MET)
        self.assertEqual(assess(self._candidate(high_risk=True, flags=["X"]), self.GOOD_FACTS)["verdict"], NOT_MET)

    def test_payout_method_must_match_an_available_actor_account_method(self):
        facts = dict(self.GOOD_FACTS)
        facts["payout_methods"] = {
            "status": "VERIFIED_PRIMARY",
            "value": {"methods": ["PayPal"]},
        }
        self.assertEqual(assess(self._candidate(), facts)["verdict"], NOT_VERIFIED)

    def test_reward_below_verified_minimum_payout_is_not_collectible(self):
        economics = net_economics(
            {"amount": "10", "currency": "USD"}, self.GOOD_FACTS
        )
        self.assertFalse(economics["complete"])
        self.assertEqual(economics["reason"], "reward_below_minimum_payout_after_platform_fee")

    def test_minimum_payout_compares_after_platform_fee_not_gross_reward(self):
        facts = dict(self.GOOD_FACTS)
        facts["fees"] = {
            "status": "VERIFIED_PRIMARY",
            "value": {"worker_share_pct": "90", "fee_pct": None},
        }
        economics = net_economics({"amount": "21", "currency": "USD"}, facts)
        self.assertFalse(economics["complete"])
        self.assertEqual(economics["after_platform_fee"], "18.90")
        self.assertEqual(economics["reason"], "reward_below_minimum_payout_after_platform_fee")

    def test_minimum_payout_currency_must_be_comparable(self):
        facts = dict(self.GOOD_FACTS)
        facts["minimum_payout"] = {
            "status": "VERIFIED_PRIMARY",
            "value": {"amount": "20", "currency": "EUR"},
        }
        self.assertEqual(
            net_economics({"amount": "100", "currency": "USD"}, facts)["reason"],
            "minimum_payout_currency_not_comparable",
        )

    def test_non_usd_reward_or_unknown_withdrawal_cost_is_never_complete_economics(self):
        self.assertFalse(net_economics({"amount": "50", "currency": "EUR"}, self.GOOD_FACTS)["complete"])
        facts = {k: v for k, v in self.GOOD_FACTS.items() if k != "withdrawal_fee"}
        self.assertEqual(net_economics({"amount": "50", "currency": "USD"}, facts)["reason"],
                         "withdrawal_or_conversion_cost_unknown")

    def test_mission_is_never_verified_from_platform_pages_alone(self):
        self.assertEqual(summarize_mission([], {"https://x/": "TASK_LISTING"})["mission_verdict"], NOT_MET)
        assessed = [{"candidate": self._candidate(), "assessment": assess(self._candidate(), {})}]
        self.assertEqual(summarize_mission(assessed, {})["mission_verdict"], NOT_VERIFIED)


if __name__ == "__main__":
    unittest.main()
