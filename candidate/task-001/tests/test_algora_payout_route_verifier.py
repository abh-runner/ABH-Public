import json
import unittest
from datetime import datetime, timedelta, timezone

from intake_evidence_verifier import validate_evidence_bundle
from algora_payout_route_verifier import (
    ALGORA_PAYMENTS_COMMIT_URL,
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
HTML_DOCUMENT = DOCUMENT.replace(
    "\n\n".join(COUNTRIES),
    "<div>" + "".join(
        f'<div><span class="font-medium text-base">{name}</span></div>'
        for name in COUNTRIES
    ) + "</div>",
)


def commit_response(stamp=None):
    date = stamp or (NOW - timedelta(days=1))
    return json.dumps([{
        "sha": "a" * 40,
        "commit": {"committer": {"date": date.isoformat().replace("+00:00", "Z")}},
    }])


class Response:
    status = 200
    redirected = False

    def __init__(self, url, body, status=200, redirected=False):
        self.url = url
        self.body = body
        self.status = status
        self.redirected = redirected

    async def text(self):
        return self.body


def make_fetcher(document=DOCUMENT, commit=None):
    calls = []

    async def fetch(url):
        calls.append(url)
        if url == ALGORA_PAYMENTS_URL:
            return Response(url, document)
        if url == ALGORA_PAYMENTS_COMMIT_URL:
            return Response(url, commit or commit_response())
        raise AssertionError("unexpected URL")

    return fetch, calls


class AlgoraPayoutRouteVerifierTests(unittest.IsolatedAsyncioTestCase):
    async def test_recent_official_docs_emit_signed_stripe_connect_route(self):
        fetch, calls = make_fetcher()
        result = await verify_algora_payout_route(
            fetch, canonical_url=CANONICAL, verification_run_id="run-001",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(calls, [ALGORA_PAYMENTS_URL, ALGORA_PAYMENTS_COMMIT_URL])
        self.assertEqual(result["status"], "VERIFIED")
        item = result["evidence_item"]
        self.assertEqual(item["type"], "payout_route")
        self.assertEqual(item["verifier"], "algora_payout_route_verifier")
        self.assertEqual(item["payout_provider"], "Stripe Connect")
        self.assertEqual(item["typical_payout_timing"], "1-3 business days after payment completion")
        self.assertEqual(item["source_commit_sha"], "a" * 40)
        self.assertEqual(item["source_age_days"], 1)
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

    async def test_actual_html_country_cards_are_parsed(self):
        fetch, _ = make_fetcher(document=HTML_DOCUMENT)
        result = await verify_algora_payout_route(
            fetch, canonical_url=CANONICAL, verification_run_id="run-html",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["status"], "VERIFIED")
        self.assertEqual(result["evidence_item"]["supported_countries"], COUNTRIES)

    async def test_stale_payment_document_does_not_emit_route_evidence(self):
        stale = datetime(2025, 4, 15, 17, 48, 53, tzinfo=timezone.utc)
        fetch, _ = make_fetcher(commit=commit_response(stale))
        result = await verify_algora_payout_route(
            fetch, canonical_url=CANONICAL, verification_run_id="run-stale",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(
            result["reason"],
            "algora_payments_document_stale_or_commit_metadata_invalid",
        )
        self.assertIsNone(result["evidence_item"])

    async def test_redirect_or_non_200_on_either_document_fails_closed(self):
        class NotFound(Response):
            def __init__(self, url):
                super().__init__(url, "not found", status=404)

        class Redirected(Response):
            def __init__(self, url):
                super().__init__(url, DOCUMENT, redirected=True)

        for bad_url in (ALGORA_PAYMENTS_URL, ALGORA_PAYMENTS_COMMIT_URL):
            for bad_response in (NotFound, Redirected):
                async def fetch(url, target=bad_url, response_type=bad_response):
                    if url == target:
                        return response_type(url)
                    return Response(
                        url,
                        DOCUMENT if url == ALGORA_PAYMENTS_URL else commit_response(),
                    )
                result = await verify_algora_payout_route(
                    fetch, canonical_url=CANONICAL, verification_run_id="run-http",
                    signing_key=KEY, now=NOW,
                )
                self.assertEqual(result["status"], "HOLD")
                self.assertIsNone(result["evidence_item"])

    async def test_missing_stripe_terms_and_invalid_country_catalogue_fail_closed(self):
        fetch, _ = make_fetcher(document="Payments are processed by an unknown provider.")
        result = await verify_algora_payout_route(
            fetch, canonical_url=CANONICAL, verification_run_id="run-missing",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["reason"], "algora_stripe_connect_payout_terms_not_found")
        self.assertIsNone(result["evidence_item"])

        duplicate = DOCUMENT.replace("Algeria\n\nAngola", "Algeria\n\nAlgeria")
        fetch, _ = make_fetcher(document=duplicate)
        result = await verify_algora_payout_route(
            fetch, canonical_url=CANONICAL, verification_run_id="run-duplicate",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["reason"], "algora_supported_country_catalogue_invalid")
        self.assertIsNone(result["evidence_item"])

    async def test_missing_key_and_fetch_failure_do_not_sign(self):
        fetch, _ = make_fetcher()
        result = await verify_algora_payout_route(
            fetch, canonical_url=CANONICAL, verification_run_id="run-key",
            signing_key=None, now=NOW,
        )
        self.assertEqual(result["reason"], "attestation_key_unavailable")
        self.assertIsNone(result["evidence_item"])

        async def broken(_):
            raise RuntimeError("secret-bearing fetch detail")

        result = await verify_algora_payout_route(
            broken, canonical_url=CANONICAL, verification_run_id="run-fetch",
            signing_key=KEY, now=NOW,
        )
        self.assertEqual(result["reason"], "algora_payments_fetch_failed")
        self.assertNotIn("secret-bearing", str(result))
        self.assertIsNone(result["evidence_item"])

    async def test_invalid_issue_url_and_run_id_rejected_before_fetch(self):
        calls = []

        async def fetch(url):
            calls.append(url)
            return Response(url, DOCUMENT)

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
