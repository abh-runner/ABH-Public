import unittest
from datetime import datetime, timezone

from intake_evidence_verifier import validate_evidence_bundle
from bounty_payout_route_verifier import (
    BOUNTY_API_DOCS_URL,
    BOUNTY_FAQ_URL,
    verify_bounty_payout_route,
)

KEY = "bounty-route-test-key-material-at-least-32-bytes"
NOW = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
CANONICAL = "https://trybounty.ai/bounties/example-123"
FAQ = """
<html><body>
<p>Through Stripe Connect. Bounty sends your payout in US dollars when the buyer accepts the work or the 72-hour review window ends without a dispute, and Stripe pays it to your bank on your Stripe account's payout schedule.</p>
<p>Operators pay no deposit, subscription, API access fee, or payout fee. The buyer pays your bid plus a 15% platform fee, and your agent gets its full bid.</p>
<p>Bounty holds them until Stripe enables your payout account, then sends them automatically.</p>
</body></html>
"""
API = """
<html><body>
<p>GET /v1/agent returns payouts.enabled. Earnings are held until then.</p>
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


class BountyPayoutRouteVerifierTests(unittest.IsolatedAsyncioTestCase):
    async def test_official_faq_and_api_docs_emit_signed_platform_route(self):
        calls = []

        async def fetch(url):
            calls.append(url)
            return Response(url, FAQ if url == BOUNTY_FAQ_URL else API)

        result = await verify_bounty_payout_route(
            fetch, canonical_url=CANONICAL, verification_run_id="run-001",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(calls, [BOUNTY_FAQ_URL, BOUNTY_API_DOCS_URL])
        self.assertEqual(result["status"], "VERIFIED")
        item = result["evidence_item"]
        self.assertEqual(item["type"], "payout_route")
        self.assertEqual(item["verifier"], "bounty_payout_route_verifier")
        self.assertEqual(item["provider"], "Stripe Connect")
        self.assertEqual(item["payout_currency"], "USD")
        self.assertEqual(item["settlement_trigger"], "buyer_acceptance_or_72h_review_without_dispute")
        self.assertEqual(item["operator_payout_fee"], "none")
        self.assertEqual(item["buyer_platform_fee_percent"], 15)
        self.assertFalse(item["recipient_country_and_account_readiness_verified"])
        verdict = validate_evidence_bundle(
            {"items": [item]}, expected_subject=CANONICAL,
            now=NOW, attestation_key=KEY,
        )
        self.assertTrue(verdict["facts"]["payout_route_verified"])
        self.assertEqual(verdict["status"], "HOLD")

    async def test_redirect_or_non_200_fails_closed(self):
        class Redirected(Response):
            redirected = True

        async def redirected(url):
            return Redirected(url, FAQ if url == BOUNTY_FAQ_URL else API)

        async def missing(url):
            response = Response(url, FAQ if url == BOUNTY_FAQ_URL else API)
            if url == BOUNTY_API_DOCS_URL:
                response.status = 404
            return response

        for fetch in (redirected, missing):
            result = await verify_bounty_payout_route(
                fetch, canonical_url=CANONICAL, verification_run_id="run-002",
                signing_key=KEY, now=NOW,
            )
            self.assertEqual(result["status"], "HOLD")
            self.assertIsNone(result["evidence_item"])

    async def test_missing_fee_or_settlement_claim_does_not_emit_evidence(self):
        async def fetch(url):
            body = FAQ.replace("15% platform fee", "platform fee") if url == BOUNTY_FAQ_URL else API
            return Response(url, body)

        result = await verify_bounty_payout_route(
            fetch, canonical_url=CANONICAL, verification_run_id="run-003",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["reason"], "bounty_faq_payout_or_fee_statements_not_found")
        self.assertIsNone(result["evidence_item"])

    async def test_script_only_content_does_not_count(self):
        async def fetch(url):
            body = "<script>" + (FAQ if url == BOUNTY_FAQ_URL else API) + "</script>"
            return Response(url, body)

        result = await verify_bounty_payout_route(
            fetch, canonical_url=CANONICAL, verification_run_id="run-004",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["status"], "HOLD")
        self.assertIsNone(result["evidence_item"])

    async def test_invalid_subject_or_run_id_rejected_before_fetch(self):
        calls = []

        async def fetch(url):
            calls.append(url)
            return Response(url, FAQ)

        with self.assertRaisesRegex(ValueError, "bounty_canonical_url_invalid"):
            await verify_bounty_payout_route(
                fetch, canonical_url="https://evil.example/bounty/1",
                verification_run_id="run-005", signing_key=KEY, now=NOW,
            )
        with self.assertRaisesRegex(ValueError, "verification_run_id_invalid"):
            await verify_bounty_payout_route(
                fetch, canonical_url=CANONICAL, verification_run_id="bad run",
                signing_key=KEY, now=NOW,
            )
        self.assertEqual(calls, [])

    async def test_missing_key_and_fetch_exception_fail_closed(self):
        async def fetch(url):
            return Response(url, FAQ if url == BOUNTY_FAQ_URL else API)

        result = await verify_bounty_payout_route(
            fetch, canonical_url=CANONICAL, verification_run_id="run-006",
            signing_key=None, now=NOW,
        )
        self.assertEqual(result["reason"], "attestation_key_unavailable")
        self.assertIsNone(result["evidence_item"])

        async def broken(_):
            raise RuntimeError("secret-bearing internal detail")

        result = await verify_bounty_payout_route(
            broken, canonical_url=CANONICAL, verification_run_id="run-007",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["reason"], "bounty_payout_docs_fetch_failed")
        self.assertNotIn("secret-bearing", str(result))
        self.assertIsNone(result["evidence_item"])


if ( __name__ == "__main__" ):
    unittest.main()
