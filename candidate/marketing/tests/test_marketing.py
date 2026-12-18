import unittest

from autonomous_bounty_hunter.marketing import (
    CampaignOutcome,
    MarketingChannel,
    MarketingOffer,
    build_campaign_draft,
    measure_campaign,
    score_channel,
)


def offer(**overrides):
    values = dict(
        offer_id="relocation-cost",
        name="Relocation Cost Calculator",
        audience="people planning an interstate move",
        problem="Moving costs are hard to estimate.",
        value_proposition="Compare a transparent estimate before planning.",
        landing_url="https://example.test/calculator?lang=en",
        call_to_action="Try the calculator",
        proof_points=("Uses a documented estimation method.",),
        approved_channels=("moving-forum",),
    )
    values.update(overrides)
    return MarketingOffer(**values)


def channel(**overrides):
    values = dict(
        channel_id="moving-forum",
        name="Moving community forum",
        url="https://community.example.test/rules",
        audience_fit=0.9,
        intent_fit=0.95,
        demand_evidence=0.8,
        policy_fit=1.0,
        effort_hours=2,
        estimated_cost_usd=0,
        rules_reviewed=True,
        promotion_allowed=True,
        evidence_urls=("https://community.example.test/thread/42",),
    )
    values.update(overrides)
    return MarketingChannel(**values)


class MarketingEngineTests(unittest.TestCase):
    def test_scores_evidence_backed_zero_cost_channel(self):
        result = score_channel(channel())
        self.assertTrue(result.eligible)
        self.assertGreater(result.score, 70)
        self.assertEqual(result.reasons, ())

    def test_rejects_unreviewed_rules(self):
        result = score_channel(channel(rules_reviewed=False))
        self.assertFalse(result.eligible)
        self.assertIn("COMMUNITY_RULES_NOT_REVIEWED", result.reasons)

    def test_rejects_channels_that_disallow_promotion(self):
        result = score_channel(channel(promotion_allowed=False))
        self.assertFalse(result.eligible)
        self.assertIn("PROMOTION_NOT_ALLOWED", result.reasons)

    def test_rejects_nonzero_cost(self):
        result = score_channel(channel(estimated_cost_usd=0.01))
        self.assertFalse(result.eligible)
        self.assertIn("NON_ZERO_OR_UNKNOWN_COST", result.reasons)

    def test_rejects_missing_demand_evidence(self):
        result = score_channel(channel(evidence_urls=()))
        self.assertFalse(result.eligible)
        self.assertIn("MISSING_DEMAND_EVIDENCE", result.reasons)

    def test_draft_requires_offer_channel_allowlist(self):
        with self.assertRaisesRegex(PermissionError, "CHANNEL_NOT_APPROVED"):
            build_campaign_draft(offer(approved_channels=()), channel(), campaign_name="Pilot")

    def test_draft_requires_eligible_channel(self):
        with self.assertRaisesRegex(PermissionError, "CHANNEL_NOT_ELIGIBLE"):
            build_campaign_draft(offer(), channel(promotion_allowed=False), campaign_name="Pilot")

    def test_builds_draft_with_utm_and_preserves_non_utm_query(self):
        draft = build_campaign_draft(offer(), channel(), campaign_name="Relocation pilot")
        self.assertEqual(draft.publish_status, "DRAFT_ONLY")
        self.assertIn("lang=en", draft.tracked_url)
        self.assertIn("utm_source=moving-forum", draft.tracked_url)
        self.assertIn("utm_campaign=relocation-pilot", draft.tracked_url)
        self.assertEqual(draft.evidence_urls, channel().evidence_urls)

    def test_replaces_old_utm_values(self):
        draft = build_campaign_draft(
            offer(landing_url="https://example.test/?utm_source=old&x=1"),
            channel(),
            campaign_name="Pilot",
        )
        self.assertNotIn("utm_source=old", draft.tracked_url)
        self.assertIn("x=1", draft.tracked_url)

    def test_rejects_invalid_destination_url(self):
        with self.assertRaises(ValueError):
            offer(landing_url="javascript:alert(1)")

    def test_rejects_url_credentials(self):
        with self.assertRaises(ValueError):
            offer(landing_url="https://user:pass@example.test/")

    def test_rejects_invalid_channel_score_values(self):
        with self.assertRaises(ValueError):
            channel(audience_fit=1.1)

    def test_rejects_negative_effort_or_cost(self):
        with self.assertRaises(ValueError):
            channel(effort_hours=-1)
        with self.assertRaises(ValueError):
            channel(estimated_cost_usd=-0.1)

    def test_measures_funnel_without_fabricating_missing_rates(self):
        metrics = measure_campaign(CampaignOutcome(1000, 50, 5, 20.0))
        self.assertEqual(metrics["ctr"], 0.05)
        self.assertEqual(metrics["conversion_rate"], 0.1)
        self.assertEqual(metrics["confirmed_revenue_usd"], 20.0)
        self.assertEqual(metrics["spend_usd"], 0)

    def test_zero_denominators_are_unknown_not_zero(self):
        metrics = measure_campaign(CampaignOutcome(0, 0, 0))
        self.assertIsNone(metrics["ctr"])
        self.assertIsNone(metrics["conversion_rate"])

    def test_rejects_impossible_funnel_counts(self):
        with self.assertRaises(ValueError):
            CampaignOutcome(10, 11, 0)
        with self.assertRaises(ValueError):
            CampaignOutcome(10, 5, 6)

    def test_rejects_marketing_spend(self):
        with self.assertRaisesRegex(ValueError, "spend_usd must remain zero"):
            CampaignOutcome(10, 1, 0, spend_usd=1)

    def test_rejects_negative_confirmed_revenue(self):
        with self.assertRaises(ValueError):
            CampaignOutcome(10, 1, 1, confirmed_revenue_usd=-1)


if __name__ == "__main__":
    unittest.main()
