import unittest
from datetime import datetime, timezone

from intake_evidence_verifier import validate_evidence_bundle
from algora_payout_route_verifier import (
    ALGORA_PAYMENTS_URL,
    verify_algora_payout_route,
)

KEY = "algora-payout-route-test-key-material-at-least-32-bytes"
NOW = datetime(2026, 12, 31, 12, 0, tzinfo=timezone.utc)
CANONICAL = "https://github.com/example/repo/issues/123"
COUNTRIES = [
    "Albania", "Algeria", "Angola", "Antigua & Barbuda", "Argentina",
    "Armenia", "Australia", "Austria", "Azerbaijan", "Bahamas",
    "Bahrain", "Bangladesh", "Belgium", "Benin", "Bhutan",
    "Bolivia", "Bosnia & Herzegovina", "Botswana", "Brunei", "Bulgaria",
    "Canada", "Chile", "Colombia", "Costa Rica", "Tunisia",
    "United Arab Emirates", "United States",
]
DOCUMENT = """---
title: "Payments"
---
# Payments
## Stripe integration
Algora partners with Stripe to help you pay collaborators around the world fast & securely.
Payment methods include debit/credit card, ACH & SEPA Direct Debit.
Contributors receive payouts typically 1-3 business days after a payment is completed.
## Supported countries/regions
Through Stripe Connect, Algora offers the most comprehensive country coverage available.
In some countries, such as India & UAE, receiving international payments is limited to sole proprietors, limited liability partnerships and companies (e.g. not available to individuals).
Payouts to the following countries/regions are supported:
""" + "\n\n".join(COUNTRIES) + """
## Compliance
Using Stripe, Algora ensures that all international laws & regulations are followed when you pay your collaborators.
If a contributor does not have all the necessary credentials and authorizations required to receive international payments in their country, Stripe will not process payments to them and Algora will notify those individuals accordingly during their onboarding.
"""


class Response:
    status = 200
    url = ALGORA_PAYMENTS_URL
    redirected = False

    def __init__(self, text=DOCUMENT):
        self.value = text

    async def text(self):
        return self.value


class AlgoraPayoutRouteVerifierTests(unittest.IsolatedAsyncioTestCase):
    async def test_official_docs_emit_stripe_connect_route_and_country_catalogue(self):
        calls = []

        async def fetch(url):
            calls.append(url)
            return Response()

        result = await verify_algora_payout_route(
            fetch, canonical_url=CANONICAL, verification_run_id="run-001",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(calls, [ALGORA_PAYMENTS_URL])
        self.assertEqual(result["status"], "VERIFIED")
        item = result["evidence_item"]
        self.assertEqual(item["type"], "payout_route")
        self.assertEqual(item["verifier"], "algora_payout_route_verifier")
        self.assertEqual(item["payout_provider"], "Stripe Connect")
        self.assertEqual(item["typical_payout_timing"], "1-3 business days after payment completion")
        self.assertIn("Tunisia", item["supported_countries"])
        self.assertIn("United Arab Emirates", item["supported_countries"])
        self.assertTrue(item["country_eligibility_requires_actor_and_entity_context"])
        verdict = validate_evidence_bundle(
            {"items": [item]}, expected_subject=CANONICAL,
            now=NOW, attestation_key=KEY,
        )
        self.assertTrue(verdict["facts"]["payout_route_verified"])
        self.assertFalse(verdict["facts"]["country_eligibility_verified"])
        self.assertFalse(verdict["facts"]["kyc_disclosure_verified"])
        self.assertFalse(verdict["facts"]["minimum_cashout_verified"])
        self.assertFalse(verdict["facts"]["age_eligibility_verified"])
        self.assertEqual(verdict["status"], "HOLD")

    async def test_redirect_or_non_200_fails_closed(self):
        class Redirected(Response):
            redirected = True

        class NotFound(Response):
            status = 404

        async def redirected(_):
            return Redirected()

        async def not_found(_):
            return NotFound()

        for fetch in (redirected, not_found):
            result = await verify_algora_payout_route(
                fetch, canonical_url=CANONICAL, verification_run_id="run-002",
                signing_key=KEY, now=NOW,
            )
            self.assertEqual(result["status"], "HOLD")
            self.assertIsNone(result["evidence_item"])

    async def test_missing_stripe_terms_and_invalid_country_catalogue_fail_closed(self):
        async def missing(_):
            return Response("Payments are processed by an unknown provider.")

        duplicate = DOCUMENT.replace("Algeria\n\nAngola", "Algeria\n\nAlgeria")
        async def bad_catalogue(_):
            return Response(duplicate)

        for fetch in (missing, bad_catalogue):
            result = await verify_algora_payout_route(
                fetch, canonical_url=CANONICAL, verification_run_id="run-003",
                signing_key=KEY, now=NOW,
            )
            self.assertEqual(result["status"], "HOLD")
            self.assertIsNone(result["evidence_item"])

    async def test_missing_key_and_fetch_failure_do_not_sign(self):
        async def broken(_):
            raise RuntimeError("secret-bearing fetch detail")

        result = await verify_algora_payout_route(
            broken, canonical_url=CANONICAL, verification_run_id="run-004",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["reason"], "algora_payments_fetch_failed")
        self.assertNotIn("secret-bearing", str(result))
        self.assertIsNone(result["evidence_item"])

        async def fetch(_):
            return Response()

        result = await verify_algora_payout_route(
            fetch, canonical_url=CANONICAL, verification_run_id="run-005",
            signing_key=None, now=NOW,
        )
        self.assertEqual(result["reason"], "attestation_key_unavailable")
        self.assertIsNone(result["evidence_item"])

    async def test_invalid_issue_url_and_run_id_rejected_before_fetch(self):
        calls = []

        async def fetch(url):
            calls.append(url)
            return Response()

        with self.assertRaisesRegex(ValueError, "algora_canonical_issue_url_invalid"):
            await verify_algora_payout_route(
                fetch, canonical_url="https://algora.io/", verification_run_id="run-006",
                signing_key=KEY, now=NOW,
            )
        with self.assertRaisesRegex(ValueError, "verification_run_id_invalid"):
            await verify_algora_payout_route(
                fetch, canonical_url=CANONICAL, verification_run_id="bad run",
                signing_key=KEY, now=NOW,
            )
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
