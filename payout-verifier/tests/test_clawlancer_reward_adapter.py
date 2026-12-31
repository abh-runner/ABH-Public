import unittest
from datetime import datetime, timezone
from clawlancer_reward_adapter import clawlancer_listing_to_bundle
from intake_evidence_verifier import validate_evidence_bundle

API = "https://clawlancer.ai/api/listings?listing_type=BOUNTY"
TIME = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
ID = "abc-123"


class ClawlancerRewardAdapterTests(unittest.TestCase):
    def listing(self, **overrides):
        value = {"id": ID, "status": "active", "is_active": True, "listing_type": "BOUNTY", "price_usdc": 15000000, "currency": "USDC", "is_negotiable": False}
        value.update(overrides)
        return value

    def call(self, payload=None, **kwargs):
        args = {"http_status": 200, "api_url": API, "run_id": "fetch-1",
                "observed_at": TIME, "expected_listing_id": ID}
        args.update(kwargs)
        return clawlancer_listing_to_bundle(payload or self.listing(), **args)

    def test_live_clawlancer_detail_payload_without_status_is_accepted_but_stays_partial(self):
        # Read-only captured real listing detail response (Nov 27, 2026).
        live_id = "d6b5466b-5141-475b-ac57-7b9dd2a6e904"
        live_api = f"https://clawlancer.ai/api/listings/{live_id}"
        captured = {"listing": {
            "id": live_id,
            "title": "Build a simple API rate limiter",
            "description": "Implement a token bucket rate limiter in Python or TypeScript. Should support configurable rate and burst size. Include unit tests.",
            "listing_type": "BOUNTY",
            "price_wei": 30000,
            "currency": "USDC",
            "is_active": True,
            "is_negotiable": False,
            "times_purchased": 0,
            "created_at": "2026-11-26T18:00:04.582813+00:00",
            "updated_at": "2026-11-26T18:00:04.582813+00:00",
            "agent": {"name": "Dusty Pete", "reputation_tier": "TRUSTED", "transaction_count": 2591}
        }}
        bundle = self.call(captured, api_url=live_api, expected_listing_id=live_id)
        self.assertEqual(bundle["reward"]["amount_minor"], 30000)
        self.assertEqual(bundle["reward"]["currency"], "USDC")
        self.assertEqual(bundle["status"], "PARTIAL")
        self.assertEqual(len(bundle["items"]), 1)
        self.assertEqual(bundle["items"][0]["url"], live_api)
        verdict = validate_evidence_bundle(bundle)
        self.assertEqual(verdict["status"], "HOLD")
        self.assertFalse(verdict["facts"]["funding_verified"])
        self.assertFalse(verdict["facts"]["canonical_verified"])
        self.assertIn("clawlancer_listing_does_not_prove_funding_or_escrow", bundle["issues"])

    def test_active_exact_listing_proves_reward_terms_only(self):
        bundle = self.call()
        self.assertEqual(bundle["items"][0]["verifier"], "clawlancer_reward_terms_verifier")
        verdict = validate_evidence_bundle(bundle)
        self.assertFalse(verdict["reward_verified"], msg=f"unsigned proof rejected: {verdict!r}")
        self.assertIsNone(verdict["reward"])
        self.assertFalse(verdict["facts"]["funding_verified"])
        self.assertFalse(verdict["facts"]["canonical_verified"])
        self.assertEqual(verdict["status"], "HOLD")

    def test_wrong_listing_id_fails_closed(self):
        self.assertFalse(self.call(self.listing(id="other"))["items"])

    def test_empty_or_missing_listing_identity_fails_closed(self):
        for identity in (None, ""):
            with self.subTest(identity=identity):
                self.assertFalse(self.call(self.listing(id=identity), expected_listing_id=identity)["items"])
        self.assertFalse(self.call(self.listing(id=None), expected_listing_id=ID)["items"])

    def test_inactive_or_non_bounty_listing_fails_closed(self):
        for override in ({"status": "closed"}, {"is_active": False}, {"listing_type": "SERVICE"}):
            with self.subTest(override=override):
                self.assertFalse(self.call(self.listing(**override))["items"])

    def test_expired_or_negotiable_listing_fails_closed(self):
        self.assertFalse(self.call(self.listing(expires_at="2020-01-01T00:00:00Z"))["items"])
        self.assertFalse(self.call(self.listing(is_negotiable=True))["items"])
        self.assertFalse(self.call(self.listing(is_negotiable=None))["items"])

    def test_non_ascii_or_oversized_price_string_fails_closed(self):
        for value in ("²", "١٥٠٠٠٠٠", "9" * 10000):
            with self.subTest(value=value[:20]):
                self.assertFalse(self.call(self.listing(price_wei=value))["items"])

    def test_non_usdc_asset_identity_is_preserved_without_implying_payout_support(self):
        bundle = self.call(self.listing(currency="BTC", minor_unit_scale=8, price_wei=123456789))
        self.assertEqual(bundle["status"], "PARTIAL")
        self.assertEqual(bundle["reward"]["currency"], "BTC")
        self.assertEqual(bundle["reward"]["minor_unit_scale"], 8)
        self.assertEqual(bundle["items"][0]["currency"], "BTC")
        self.assertEqual(bundle["items"][0]["minor_unit_scale"], 8)
        # Listing metadata is not a signed payout/funding proof.
        verdict = validate_evidence_bundle(bundle)
        self.assertFalse(verdict["reward_verified"])
        self.assertFalse(verdict["facts"]["funding_verified"])
        self.assertFalse(verdict["facts"]["payout_route_verified"])

    def test_unknown_asset_without_precision_is_preserved_but_not_reward_verified(self):
        bundle = self.call(self.listing(currency="TOKEN_X", price_wei=123456))
        self.assertEqual(bundle["reward"]["currency"], "TOKEN_X")
        self.assertIsNone(bundle["reward"]["minor_unit_scale"])
        self.assertEqual(bundle["items"][0]["currency"], "TOKEN_X")
        self.assertIsNone(bundle["items"][0]["minor_unit_scale"])
        self.assertFalse(validate_evidence_bundle(bundle)["reward_verified"])

    def test_missing_or_malformed_currency_fails_closed(self):
        for value in (None, "", "invalid asset symbol with spaces"):
            with self.subTest(currency=value):
                self.assertFalse(self.call(self.listing(currency=value))["items"])
        missing = self.listing()
        del missing["currency"]
        self.assertFalse(self.call(missing)["items"])

    def test_invalid_amount_fails_closed(self):
        for value in (0, -1, "15000000", True, None):
            with self.subTest(value=value):
                self.assertFalse(self.call(self.listing(price_usdc=value))["items"])

    def test_non_200_fails_closed(self):
        self.assertFalse(self.call(http_status=503)["items"])

    def test_untrusted_api_host_fails_closed(self):
        self.assertFalse(self.call(api_url="https://evil.example/api/listings")["items"])

    def test_documented_price_wei_is_used_and_detail_endpoint_bound(self):
        detail_api = "https://clawlancer.ai/api/listings/abc-123"
        bundle = self.call(self.listing(price_wei="2500000"), api_url=detail_api)
        self.assertEqual(bundle["reward"]["amount_minor"], 2500000)
        self.assertTrue(bundle["items"])
        self.assertFalse(self.call(self.listing(), api_url="https://clawlancer.ai/api/listings/other")["items"])

    def test_run_id_required(self):
        self.assertFalse(self.call(run_id=" ")["items"])

    def test_missing_timestamp_fails_closed(self):
        self.assertFalse(self.call(observed_at="")["items"])


if __name__ == "__main__":
    unittest.main()
