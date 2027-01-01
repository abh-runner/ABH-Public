import unittest
from datetime import datetime, timezone

from autonomous_bounty_hunter.qualification_clue_extractor import extract_qualification_clues


class QualificationClueExtractorTests(unittest.TestCase):
    def test_extracts_categories_with_provenance_and_never_verified(self):
        result = extract_qualification_clues(
            source_url="https://platform.example/terms",
            text=("Available only to residents of Canada. Must be at least 18 years old. "
                  "KYC identity verification is required. Minimum withdrawal is $20. "
                  "PayPal and USDC wallet payout available. Network fee applies. "
                  "AI training tasks and surveys available."),
            observed_at=datetime(2026, 11, 28, tzinfo=timezone.utc),
        )
        categories = {finding["category"] for finding in result["findings"]}
        self.assertTrue({"country_restriction", "age_requirement", "kyc_identity",
                         "cashout_minimum", "payout_method", "fees", "task_type"}.issubset(categories))
        self.assertTrue(all(f["status"] == "UNVERIFIED" for f in result["findings"]))
        self.assertTrue(all(f["requires_primary_source_review"] for f in result["findings"]))
        self.assertFalse(result["qualification_ready"])
        self.assertEqual(result["coverage"]["availability_or_open"], "UNKNOWN")

    def test_unknowns_are_explicit_when_no_matches(self):
        result = extract_qualification_clues(source_url="https://example.org/page", text="A generic public page.")
        self.assertTrue(all(value == "UNKNOWN" for value in result["coverage"].values()))
        self.assertEqual(result["findings"], [])

    def test_bounded_text_and_findings(self):
        result = extract_qualification_clues(source_url="https://example.org", text=("USDC payout " * 5000))
        self.assertTrue(result["text_truncated"])
        self.assertLessEqual(len(result["findings"]), 20)

    def test_rejects_http_url_and_naive_timestamp(self):
        with self.assertRaises(ValueError):
            extract_qualification_clues(source_url="http://example.org", text="PayPal")
        with self.assertRaises(ValueError):
            extract_qualification_clues(source_url="https://example.org", text="PayPal",
                                      observed_at=datetime(2026, 11, 28))


if __name__ == "__main__":
    unittest.main()
