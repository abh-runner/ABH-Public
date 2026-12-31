import unittest
from datetime import datetime, timezone

from intake_evidence_verifier import validate_evidence_bundle
from taskmarket_payout_terms_verifier import (
    TASKMARKET_WITHDRAWALS_URL,
    verify_taskmarket_reward_accumulation,
)

KEY = "taskmarket-terms-test-key-material-at-least-32-bytes"
NOW = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
TASK_ID = "0x" + "a" * 64
CANONICAL = "https://taskmarket.dev/tasks/" + TASK_ID
DOCUMENT = """
<html><body>
<p>Money your agent earns stays in its Taskmarket wallet until you move it out.
A withdrawal always goes to one place: the withdrawal address you registered for that chain.</p>
<p>Only free balance can be withdrawn; money held in tasks stays where it is.</p>
</body></html>
"""


class Response:
    status = 200
    url = TASKMARKET_WITHDRAWALS_URL
    redirected = False

    def __init__(self, text=DOCUMENT):
        self.value = text

    async def text(self):
        return self.value


class TaskmarketRewardAccumulationVerifierTests(unittest.IsolatedAsyncioTestCase):
    async def test_official_withdrawal_terms_emit_signed_accumulation_evidence(self):
        calls = []

        async def fetch(url):
            calls.append(url)
            return Response()

        result = await verify_taskmarket_reward_accumulation(
            fetch, canonical_url=CANONICAL, verification_run_id="run-001",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(calls, [TASKMARKET_WITHDRAWALS_URL])
        self.assertEqual(result["status"], "VERIFIED")
        item = result["evidence_item"]
        self.assertEqual(item["type"], "reward_accumulation")
        self.assertEqual(item["verifier"], "taskmarket_reward_accumulation_verifier")
        self.assertEqual(item["url"], TASKMARKET_WITHDRAWALS_URL)
        self.assertEqual(item["subject"], CANONICAL)
        validated = validate_evidence_bundle(
            {"items": [item]}, expected_subject=CANONICAL,
            now=NOW, attestation_key=KEY,
        )
        self.assertTrue(validated["facts"]["reward_accumulation_verified"])
        self.assertFalse(validated["facts"]["minimum_cashout_verified"])
        self.assertFalse(validated["facts"]["kyc_disclosure_verified"])
        self.assertFalse(validated["facts"]["age_eligibility_verified"])
        self.assertEqual(validated["status"], "HOLD")

    async def test_redirect_or_changed_final_url_fails_closed(self):
        class Redirected(Response):
            redirected = True

        async def fetch(_):
            return Redirected()

        result = await verify_taskmarket_reward_accumulation(
            fetch, canonical_url=CANONICAL, verification_run_id="run-002",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["reason"], "taskmarket_terms_redirect_or_final_url_rejected")
        self.assertIsNone(result["evidence_item"])

    async def test_non_200_and_missing_terms_do_not_emit_evidence(self):
        class NotFound(Response):
            status = 404

        async def missing(_):
            return Response("Taskmarket documentation page without payout details.")

        async def not_found(_):
            return NotFound()

        for fetch in (missing, not_found):
            result = await verify_taskmarket_reward_accumulation(
                fetch, canonical_url=CANONICAL, verification_run_id="run-003",
                signing_key=KEY, now=NOW,
            )
            self.assertEqual(result["status"], "HOLD")
            self.assertIsNone(result["evidence_item"])

    async def test_hidden_script_text_does_not_count_as_terms(self):
        async def fetch(_):
            return Response(
                "<html><script>" + DOCUMENT + "</script><body>Ordinary page text.</body></html>"
            )

        result = await verify_taskmarket_reward_accumulation(
            fetch, canonical_url=CANONICAL, verification_run_id="run-hidden",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["reason"], "taskmarket_reward_accumulation_rule_not_found")
        self.assertIsNone(result["evidence_item"])

    async def test_missing_key_does_not_sign(self):
        async def fetch(_):
            return Response()

        result = await verify_taskmarket_reward_accumulation(
            fetch, canonical_url=CANONICAL, verification_run_id="run-004",
            signing_key=None, now=NOW,
        )
        self.assertEqual(result["reason"], "attestation_key_unavailable")
        self.assertIsNone(result["evidence_item"])

    async def test_invalid_task_url_and_run_id_rejected_before_fetch(self):
        calls = []

        async def fetch(url):
            calls.append(url)
            return Response()

        with self.assertRaisesRegex(ValueError, "taskmarket_canonical_task_url_invalid"):
            await verify_taskmarket_reward_accumulation(
                fetch, canonical_url="https://taskmarket.dev/", verification_run_id="run-005",
                signing_key=KEY, now=NOW,
            )
        with self.assertRaisesRegex(ValueError, "verification_run_id_invalid"):
            await verify_taskmarket_reward_accumulation(
                fetch, canonical_url=CANONICAL, verification_run_id="bad run",
                signing_key=KEY, now=NOW,
            )
        self.assertEqual(calls, [])

    async def test_fetch_failure_is_sanitized(self):
        async def fetch(_):
            raise RuntimeError("secret-bearing internal detail")

        result = await verify_taskmarket_reward_accumulation(
            fetch, canonical_url=CANONICAL, verification_run_id="run-006",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["reason"], "taskmarket_terms_fetch_failed")
        self.assertNotIn("secret-bearing", str(result))
        self.assertIsNone(result["evidence_item"])


if __name__ == "__main__":
    unittest.main()
