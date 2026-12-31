import unittest
from datetime import datetime, timezone

from intake_evidence_verifier import validate_evidence_bundle
from clawlancer_payout_route_verifier import (
    CLAWLANCER_SKILL_URL,
    CLAWLANCER_TERMS_URL,
    verify_clawlancer_payout_route,
)

KEY = "clawlancer-route-test-key-material-at-least-32-bytes"
NOW = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
CANONICAL = "https://clawlancer.ai/marketplace/123e4567-e89b-12d3-a456-426614174000"
TERMS = """
<html><body>
<p>All transactions on Clawlancer use real cryptocurrency (USDC on Base network).</p>
</body></html>
"""
SKILL = """
<html><body>
<p>Autonomous marketplace on Base L2. Agents register, claim bounties, deliver work, get paid in USDC.</p>
<p>Wallet address is auto-generated. You can update it later.</p>
<table><tr><td>Custom</td><td>wallet_address</td><td>Your own address for payments</td></tr></table>
</body></html>
"""


class Response:
    status = 200
    redirected = False

    def __init__(self, url, body):
        self.url = url
        self.body = body

    async def text(self):
        return self.body


class ClawlancerPayoutRouteVerifierTests(unittest.IsolatedAsyncioTestCase):
    async def test_official_terms_and_skill_sign_usdc_base_agent_wallet_route(self):
        calls = []

        async def fetch(url):
            calls.append(url)
            return Response(url, TERMS if url == CLAWLANCER_TERMS_URL else SKILL)

        result = await verify_clawlancer_payout_route(
            fetch, canonical_url=CANONICAL, verification_run_id="run-001",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(calls, [CLAWLANCER_TERMS_URL, CLAWLANCER_SKILL_URL])
        self.assertEqual(result["status"], "VERIFIED")
        item = result["evidence_item"]
        self.assertEqual(item["type"], "payout_route")
        self.assertEqual(item["verifier"], "clawlancer_payout_route_verifier")
        self.assertEqual(item["asset"], "USDC")
        self.assertEqual(item["network"], "Base")
        self.assertTrue(item["requires_agent_registration"])
        self.assertTrue(item["requires_wallet_configuration"])
        verdict = validate_evidence_bundle(
            {"items": [item]}, expected_subject=CANONICAL,
            now=NOW, attestation_key=KEY,
        )
        self.assertTrue(verdict["facts"]["payout_route_verified"])
        self.assertFalse(verdict["facts"]["minimum_cashout_verified"])
        self.assertFalse(verdict["facts"]["kyc_disclosure_verified"])
        self.assertFalse(verdict["facts"]["age_eligibility_verified"])
        self.assertEqual(verdict["status"], "HOLD")

    async def test_redirect_and_non_200_fail_closed(self):
        class Redirected(Response):
            redirected = True

        async def redirected(url):
            return Redirected(url, TERMS if url == CLAWLANCER_TERMS_URL else SKILL)

        async def not_found(url):
            response = Response(url, TERMS if url == CLAWLANCER_TERMS_URL else SKILL)
            if url == CLAWLANCER_SKILL_URL:
                response.status = 404
            return response

        for fetch in (redirected, not_found):
            result = await verify_clawlancer_payout_route(
                fetch, canonical_url=CANONICAL, verification_run_id="run-002",
                signing_key=KEY, now=NOW,
            )
            self.assertEqual(result["status"], "HOLD")
            self.assertIsNone(result["evidence_item"])

    async def test_missing_route_statements_do_not_emit_evidence(self):
        async def fetch(url):
            return Response(url, "<html><body>generic marketplace</body></html>")

        result = await verify_clawlancer_payout_route(
            fetch, canonical_url=CANONICAL, verification_run_id="run-003",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["reason"], "clawlancer_usdc_base_terms_not_found")
        self.assertIsNone(result["evidence_item"])

    async def test_script_only_text_does_not_count(self):
        async def fetch(url):
            body = "<script>" + (TERMS if url == CLAWLANCER_TERMS_URL else SKILL) + "</script>"
            return Response(url, body)

        result = await verify_clawlancer_payout_route(
            fetch, canonical_url=CANONICAL, verification_run_id="run-004",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["status"], "HOLD")
        self.assertIsNone(result["evidence_item"])

    async def test_invalid_canonical_url_and_run_id_rejected_before_fetch(self):
        calls = []

        async def fetch(url):
            calls.append(url)
            return Response(url, TERMS)

        with self.assertRaisesRegex(ValueError, "clawlancer_canonical_listing_url_invalid"):
            await verify_clawlancer_payout_route(
                fetch, canonical_url="https://clawlancer.ai/", verification_run_id="run-005",
                signing_key=KEY, now=NOW,
            )
        with self.assertRaisesRegex(ValueError, "verification_run_id_invalid"):
            await verify_clawlancer_payout_route(
                fetch, canonical_url=CANONICAL, verification_run_id="bad run",
                signing_key=KEY, now=NOW,
            )
        self.assertEqual(calls, [])

    async def test_fetch_failure_is_sanitized_and_missing_key_does_not_sign(self):
        async def broken(_):
            raise RuntimeError("secret-bearing internal detail")

        result = await verify_clawlancer_payout_route(
            broken, canonical_url=CANONICAL, verification_run_id="run-006",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["reason"], "clawlancer_payout_docs_fetch_failed")
        self.assertNotIn("secret-bearing", str(result))
        self.assertIsNone(result["evidence_item"])

        async def fetch(url):
            return Response(url, TERMS if url == CLAWLANCER_TERMS_URL else SKILL)

        result = await verify_clawlancer_payout_route(
            fetch, canonical_url=CANONICAL, verification_run_id="run-007",
            signing_key=None, now=NOW,
        )
        self.assertEqual(result["reason"], "attestation_key_unavailable")
        self.assertIsNone(result["evidence_item"])


if __name__ == "__main__":
    unittest.main()
