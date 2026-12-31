import unittest
from datetime import datetime, timezone

from intake_evidence_verifier import validate_evidence_bundle
from clawlancer_task_requirements_verifier import verify_clawlancer_task_requirements

KEY = "clawlancer-task-requirements-test-key-material-at-least-32-bytes"
NOW = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
LISTING_ID = "5a7f2d91-3c8e-4b6a-9d2f-8e1c5b7a4f20"
CANONICAL = "https://clawlancer.ai/marketplace/" + LISTING_ID
API_URL = "https://clawlancer.ai/api/listings/" + LISTING_ID
DESCRIPTION = """A narrowly scoped software delivery task with an explicit deliverable.

## Requirements
- Implement a stable JSON export endpoint that preserves the documented field names.
- Add pagination support and reject malformed cursor values with a structured error.

## Acceptance Criteria
- The endpoint returns a downloadable JSON file containing every required record field.
- Automated tests verify pagination, malformed cursors, and an empty result set.
"""


def listing(**overrides):
    value = {
        "id": LISTING_ID,
        "title": "Build a stable JSON export endpoint",
        "description": DESCRIPTION,
        "listing_type": "BOUNTY",
        "is_active": True,
        "status": "active",
    }
    value.update(overrides)
    return value


class ClawlancerTaskRequirementsVerifierTests(unittest.TestCase):
    def test_explicit_requirements_and_acceptance_criteria_are_signed(self):
        result = verify_clawlancer_task_requirements(
            {"listing": listing()}, listing_id=LISTING_ID,
            canonical_url=CANONICAL, api_url=API_URL,
            verification_run_id="run-001", signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["status"], "VERIFIED")
        item = result["evidence_item"]
        self.assertEqual(item["type"], "task_requirements")
        self.assertEqual(item["verifier"], "clawlancer_task_requirements_verifier")
        self.assertEqual(len(item["requirements"]), 2)
        self.assertEqual(len(item["acceptance_criteria"]), 2)
        verdict = validate_evidence_bundle(
            {"items": [item]}, expected_subject=CANONICAL,
            now=NOW, attestation_key=KEY,
        )
        self.assertTrue(verdict["facts"]["task_requirements_verified"])
        self.assertFalse(verdict["facts"]["funding_verified"])
        self.assertFalse(verdict["facts"]["payout_route_verified"])
        self.assertEqual(verdict["status"], "HOLD")

    def test_bounty_listing_feed_url_is_allowed_when_identity_matches(self):
        result = verify_clawlancer_task_requirements(
            {"listing": listing()}, listing_id=LISTING_ID,
            canonical_url=CANONICAL,
            api_url="https://clawlancer.ai/api/listings?listing_type=BOUNTY",
            verification_run_id="run-feed-001", signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["status"], "VERIFIED")

    def test_missing_or_weak_sections_fail_closed(self):
        weak = listing(description="A task with a short description and no measurable criteria.")
        one_each = listing(description=(
            "Detailed task description.\n\n## Requirements\n- Implement the main feature correctly.\n"
            "## Acceptance Criteria\n- Tests pass and output is correct.\n"
        ))
        for value in (weak, one_each):
            result = verify_clawlancer_task_requirements(
                value, listing_id=LISTING_ID, canonical_url=CANONICAL,
                api_url=API_URL, verification_run_id="run-002",
                signing_key=KEY, now=NOW,
            )
            self.assertEqual(result["status"], "HOLD")
            self.assertIsNone(result["evidence_item"])

    def test_inactive_non_bounty_and_wrong_identity_fail_closed(self):
        values = (
            listing(is_active=False),
            listing(listing_type="FIXED"),
            listing(id="different-listing"),
        )
        for value in values:
            result = verify_clawlancer_task_requirements(
                value, listing_id=LISTING_ID, canonical_url=CANONICAL,
                api_url=API_URL, verification_run_id="run-003",
                signing_key=KEY, now=NOW,
            )
            self.assertEqual(result["status"], "HOLD")
            self.assertIsNone(result["evidence_item"])

    def test_placeholders_do_not_count_as_concrete_criteria(self):
        value = listing(description=(
            "Long enough description to pass the size check.\n\n"
            "## Requirements\n- TBD because the scope is not yet defined.\n"
            "- Implement the documented API endpoint with stable response fields.\n\n"
            "## Acceptance Criteria\n- TODO until the buyer supplies tests.\n"
            "- Automated tests verify malformed inputs and empty responses.\n"
        ))
        result = verify_clawlancer_task_requirements(
            value, listing_id=LISTING_ID, canonical_url=CANONICAL,
            api_url=API_URL, verification_run_id="run-004",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["status"], "HOLD")
        self.assertIsNone(result["evidence_item"])

    def test_invalid_urls_and_run_ids_raise_before_signing(self):
        with self.assertRaisesRegex(ValueError, "clawlancer_canonical_listing_url_invalid"):
            verify_clawlancer_task_requirements(
                listing(), listing_id=LISTING_ID,
                canonical_url="https://clawlancer.ai/", api_url=API_URL,
                verification_run_id="run-005", signing_key=KEY, now=NOW,
            )
        with self.assertRaisesRegex(ValueError, "clawlancer_listing_api_url_invalid"):
            verify_clawlancer_task_requirements(
                listing(), listing_id=LISTING_ID, canonical_url=CANONICAL,
                api_url="https://evil.example/api/listings/" + LISTING_ID,
                verification_run_id="run-006", signing_key=KEY, now=NOW,
            )
        with self.assertRaisesRegex(ValueError, "verification_run_id_invalid"):
            verify_clawlancer_task_requirements(
                listing(), listing_id=LISTING_ID, canonical_url=CANONICAL,
                api_url=API_URL, verification_run_id="bad run",
                signing_key=KEY, now=NOW,
            )

    def test_missing_key_does_not_sign(self):
        result = verify_clawlancer_task_requirements(
            listing(), listing_id=LISTING_ID, canonical_url=CANONICAL,
            api_url=API_URL, verification_run_id="run-007",
            signing_key=None, now=NOW,
        )
        self.assertEqual(result["reason"], "attestation_key_unavailable")
        self.assertIsNone(result["evidence_item"])


if __name__ == "__main__":
    unittest.main()
