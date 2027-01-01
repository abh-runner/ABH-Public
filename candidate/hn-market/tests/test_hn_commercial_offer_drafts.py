import unittest

from hn_commercial_offer_drafts import build_hn_commercial_offer_draft, clean_story_text, qualify_hn_problem


STORY = (
    "Our small startup team needs a way to automate weekly CSV reconciliation between "
    "two vendor APIs. We currently do it manually and it takes several hours; we are "
    "looking for a small Python tool with validation and an export."
)


class HNCommercialDraftTests(unittest.TestCase):
    def candidate(self, **overrides):
        value = {
            "hn_id": "12345",
            "canonical_url": "https://news.ycombinator.com/item?id=12345",
            "title": "Ask HN: Help automate weekly vendor reconciliation",
            "signal_type": "ASK_HN",
            "author": "founder_user",
            "story_text": STORY,
            "points": 12,
            "comments_count": 6,
        }
        value.update(overrides)
        return value

    def test_qualifies_specific_technical_pain(self):
        result = qualify_hn_problem(title=self.candidate()["title"], story_text=STORY, signal_type="ASK_HN")
        self.assertTrue(result["qualified"])
        self.assertIn("concrete_action_signal", result["reasons"])
        self.assertIn("buyer_intent_signal", result["reasons"])
        self.assertIn("technical_solution_fit", result["reasons"])


    def test_rejects_opinion_discussion_without_actionable_software_request(self):
        opinion = (
            "For months people have debated AI valuations and productivity. Some say the industry "
            "is a bubble, others believe it will change society, and many people cannot live without AI. "
            "I am interested in hearing what everyone thinks about this cultural shift."
        )
        result = qualify_hn_problem(
            title="Ask HN: What do Americans want? Their thoughts on AI are so confusing",
            story_text=opinion, signal_type="ASK_HN", points=12, comments_count=6,
        )
        self.assertFalse(result["qualified"])
        self.assertNotIn("concrete_action_signal", result["reasons"])

    def test_rejects_personal_learning_request_without_buyer_intent(self):
        story = (
            "I have been offline for years and need to catch up with AI-assisted software "
            "development. Where should I start, and which tools should I learn?"
        )
        result = qualify_hn_problem(
            title="Ask HN: How do I catch up with AI development?",
            story_text=story, signal_type="ASK_HN", points=30, comments_count=20,
        )
        self.assertFalse(result["qualified"])
        self.assertNotIn("buyer_intent_signal", result["reasons"])

    def test_rejects_provider_case_study_without_buyer_intent(self):
        story = (
            "A design company reached out because it needed an internal tool to search its "
            "archive images. We built a local AI image-search server for their employees."
        )
        result = qualify_hn_problem(
            title="Ask HN: SaaS is not dead; this is what we built for a design company",
            story_text=story, signal_type="ASK_HN", points=25, comments_count=10,
        )
        self.assertFalse(result["qualified"])
        self.assertNotIn("buyer_intent_signal", result["reasons"])

    def test_rejects_personal_hardware_research_without_service_buying_intent(self):
        story = (
            "I am considering spending 10-15k on a local AI machine and want advice about "
            "hardware performance and which community to follow."
        )
        result = qualify_hn_problem(
            title="Ask HN: Advice buying a local AI machine",
            story_text=story, signal_type="ASK_HN", points=20, comments_count=8,
        )
        self.assertFalse(result["qualified"])
        self.assertNotIn("buyer_intent_signal", result["reasons"])

    def test_draft_has_source_and_no_price_or_external_authority(self):
        draft = build_hn_commercial_offer_draft(self.candidate())
        self.assertEqual(draft["source"], "hackernews")
        self.assertEqual(draft["author_profile_url"], "https://news.ycombinator.com/user?id=founder_user")
        self.assertEqual(draft["pricing"]["status"], "OWNER_RATE_REQUIRED")
        self.assertIsNone(draft["pricing"]["range"])
        self.assertEqual(draft["status"], "DRAFT_NEEDS_OWNER_REVIEW")
        self.assertFalse(draft["external_action_authorized"])
        self.assertIn("paid", draft["outreach_message_draft"].lower())
        self.assertEqual(draft["lead_id"], "hn-story:12345")

    def test_rejects_generic_ask_without_problem(self):
        candidate = self.candidate(title="Ask HN: What books should I read?", story_text="Looking for recommendations on books and courses.")
        with self.assertRaisesRegex(ValueError, "not_qualified"):
            build_hn_commercial_offer_draft(candidate)

    def test_rejects_show_hn_and_invalid_author(self):
        with self.assertRaisesRegex(ValueError, "not_ask_hn"):
            build_hn_commercial_offer_draft(self.candidate(signal_type="SHOW_HN"))
        with self.assertRaisesRegex(ValueError, "invalid_hn_author"):
            build_hn_commercial_offer_draft(self.candidate(author="invalid name"))

    def test_html_is_removed_and_text_is_bounded(self):
        self.assertEqual(clean_story_text("<p>Hello &amp; world</p>"), "Hello & world")
        self.assertEqual(len(clean_story_text("x" * 5000)), 4000)


if __name__ == "__main__":
    unittest.main()
