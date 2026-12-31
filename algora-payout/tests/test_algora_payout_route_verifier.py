import unittest
from datetime import datetime, timezone

from intake_evidence_verifier import validate_evidence_bundle
from algora_payout_route_verifier import (
    ALGORA_PAYMENTS_URL,
    verify_algora_payout_route,
)

KEY = "algora-route-test-key-material-at-least-32-bytes"
NOW = datetime(2026, 12, 31, 22, 0, tzinfo=timezone.utc)
CANONICAL = "https://algora.io/challenges/example"
PAYMENTS = """
# Payments
## Stripe integration
Algora partners with Stripe to help you pay collaborators around the world fast & securely.
Contributors receive payouts typically 1-3 business days after a payment is completed.
## Supported countries/regions
Through Stripe Connect, Algora offers the most comprehensive country coverage available.
Payouts to the following countries/regions are supported:
France
Morocco
Tunisia
United States
## Compliance
If a contributor does not have all the necessary credentials and authorizations required to receive international payments in their country, Stripe will not process payments to them and Algora will notify those individuals accordingly during their onboarding.
"""


class Response:
    status = 200
    redirected = False

    def __init__(self, url, body):
        self.url = url
        self.body = body

    async def text(self):
        return self.body


class AlgoraPayoutRouteVerifierTests(unittest.IsolatedAsyncioTestCase):
    async def test_official_payments_doc_emits_signed_platform_route(self):
        calls = []

        async def fetch(url):
            calls.append(url)
            return Response(url, PAYMENTS)

        result = await verify_algora_payout_route(
            fetch, canonical_url=CANONICAL, verification_run_id="run-001",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(calls, [ALGORA_PAYMENTS_URL])
        self.assertEqual(result["status"], "VERIFIED")
        item = result["evidence_item"]
        self.assertEqual(item["type"], "payout_route")
        self.assertEqual(item["verifier"], "algora_payout_route_verifier")
        self.assertEqual(item["provider"], "Stripe Connect")
        self.assertEqual(item["indicative_payout_timing"], "typically_1_to_3_business_days_after_payment_completion")
        self.assertEqual(item["platform_listed_country"], "Tunisia")
        self.assertTrue(item["stripe_credentials_and_authorizations_required"])
        self.assertFalse(item["recipient_country_and_account_readiness_verified"])
        self.assertFalse(item["bounty_marketplace_current_availability_verified"])
        self.assertFalse(item["payout_currency_verified"])
        verdict = validate_evidence_bundle(
            {"items": [item]}, expected_subject=CANONICAL,
            now=NOW, attestation_key=KEY,
        )
        self.assertTrue(verdict["facts"]["payout_route_verified"])
        self.assertEqual(verdict["status"], "HOLD")

    async def test_missing_country_or_compliance_statement_fails_closed(self):
        for body in (
            PAYMENTS.replace("Tunisia\n", ""),
            PAYMENTS.replace("Stripe will not process payments to them", "payments may be delayed"),
        ):
            async def fetch(url, body=body):
                return Response(url, body)
            result = await verify_algora_payout_route(
                fetch, canonical_url=CANONICAL, verification_run_id="run-002",
                signing_key=KEY, now=NOW,
            )
            self.assertEqual(result["status"], "HOLD")
            self.assertIsNone(result["evidence_item"])

    async def test_redirect_non_200_and_oversized_document_fail_closed(self):
        class Redirected(Response):
            redirected = True

        async def redirected(url):
            return Redirected(url, PAYMENTS)

        async def missing(url):
            response = Response(url, PAYMENTS)
            response.status = 404
            return response

        async def oversized(url):
            return Response(url, PAYMENTS + ("x" * 500_001))

        for fetch in (redirected, missing, oversized):
            result = await verify_algora_payout_route(
                fetch, canonical_url=CANONICAL, verification_run_id="run-003",
                signing_key=KEY, now=NOW,
            )
            self.assertEqual(result["status"], "HOLD")
            self.assertIsNone(result["evidence_item"])

    async def test_invalid_subject_or_run_id_rejected_before_fetch(self):
        calls = []

        async def fetch(url):
            calls.append(url)
            return Response(url, PAYMENTS)

        with self.assertRaisesRegex(ValueError, "algora_canonical_url_invalid"):
            await verify_algora_payout_route(
                fetch, canonical_url="https://evil.example/bounty/1",
                verification_run_id="run-004", signing_key=KEY, now=NOW,
            )
        with self.assertRaisesRegex(ValueError, "verification_run_id_invalid"):
            await verify_algora_payout_route(
                fetch, canonical_url=CANONICAL, verification_run_id="bad run",
                signing_key=KEY, now=NOW,
            )
        self.assertEqual(calls, [])

    async def test_missing_key_and_fetch_exception_fail_closed(self):
        async def fetch(url):
            return Response(url, PAYMENTS)

        result = await verify_algora_payout_route(
            fetch, canonical_url=CANONICAL, verification_run_id="run-005",
            signing_key=None, now=NOW,
        )
        self.assertEqual(result["reason"], "attestation_key_unavailable")
        self.assertIsNone(result["evidence_item"])

        async def broken(_):
            raise RuntimeError("secret-bearing internal detail")

        result = await verify_algora_payout_route(
            broken, canonical_url=CANONICAL, verification_run_id="run-006",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["reason"], "algora_payments_doc_fetch_failed")
        self.assertNotIn("secret-bearing", str(result))
        self.assertIsNone(result["evidence_item"])


if __name__ == "__main__":
    unittest.main()
