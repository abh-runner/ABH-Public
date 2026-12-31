"""Tests for signed, subject-bound payout routing evidence."""
import unittest
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from autonomous_bounty_hunter.payout_routing import (
    PayoutEvidence,
    PayoutMethod,
    select_payout_method,
    sign_payout_evidence,
    verify_payout_evidence,
)

KEY = "payout-evidence-signing-key-material-at-least-32-bytes"
NOW = datetime(2026, 12, 31, 21, 0, tzinfo=timezone.utc)
SOURCE = {
    "binance": "https://www.binance.com/en/support/faq",
    "payoneer": "https://www.payoneer.com/receiving-accounts/",
    "paypal": "https://developer.paypal.com/payouts/supported-features",
}


def evidence(provider="paypal", **overrides):
    values = {
        "evidence_id": "route-evidence-001",
        "platform_id": "algora",
        "provider": provider,
        "account_alias": provider + "-primary",
        "payout_country": "TN",
        "asset_kind": "fiat",
        "platform_provider_supported": True,
        "country_supported": True,
        "account_ready": True,
        "accepted_currencies": ("USD",),
        "minimum_payout": Decimal("1"),
        "minimum_payout_currency": "USD",
        "fee_amount": Decimal("0.50"),
        "fee_currency": "USD",
        "accepted_networks": (),
        "observed_at": NOW - timedelta(hours=1),
        "source_uri": SOURCE[provider],
        "source_sha256": "a" * 64,
    }
    values.update(overrides)
    return sign_payout_evidence(PayoutEvidence(**values), KEY)


def method(provider="paypal", *, enabled=True, proof=None, evidence_overrides=None):
    signed = proof if proof is not None else evidence(provider, **(evidence_overrides or {}))
    return PayoutMethod(provider, provider + "-primary", enabled, signed)


class PayoutRoutingTests(unittest.TestCase):
    def select(self, methods, **overrides):
        values = {
            "reward_amount": Decimal("20"),
            "reward_currency": "USD",
            "reward_asset_kind": "fiat",
            "payout_country": "TN",
            "platform_id": "algora",
            "attestation_key": KEY,
            "now": NOW,
        }
        values.update(overrides)
        return select_payout_method(methods, **values)

    def test_selects_lowest_fee_among_verified_routes(self):
        result = self.select([
            method("paypal", evidence_overrides={"fee_amount": Decimal("1")}),
            method("payoneer", evidence_overrides={"fee_amount": Decimal("0.25")}),
        ])
        self.assertEqual(result.method.provider, "payoneer")

    def test_platform_provider_support_must_be_signed_true(self):
        result = self.select([method(evidence_overrides={"platform_provider_supported": False})])
        self.assertIsNone(result.method)
        self.assertIn("provider_not_supported_by_platform", result.reason_codes)

    def test_country_must_be_signed_true(self):
        result = self.select([method(evidence_overrides={"country_supported": False})])
        self.assertIsNone(result.method)
        self.assertIn("country_support_not_verified", result.reason_codes)

    def test_account_readiness_must_be_signed_true(self):
        result = self.select([method(evidence_overrides={"account_ready": False})])
        self.assertIsNone(result.method)
        self.assertIn("receiving_account_not_verified_ready", result.reason_codes)

    def test_stale_evidence_blocks_route(self):
        result = self.select([method(evidence_overrides={"observed_at": NOW - timedelta(days=2)})])
        self.assertIsNone(result.method)
        self.assertIn("provider_evidence_stale_or_future_dated", result.reason_codes)

    def test_future_evidence_blocks_route(self):
        result = self.select([method(evidence_overrides={"observed_at": NOW + timedelta(minutes=2)})])
        self.assertIsNone(result.method)
        self.assertIn("provider_evidence_stale_or_future_dated", result.reason_codes)

    def test_binance_requires_exact_network(self):
        candidate = method(
            "binance",
            evidence_overrides={
                "asset_kind": "crypto",
                "accepted_currencies": ("USDC",),
                "minimum_payout_currency": "USDC",
                "fee_currency": "USDC",
                "accepted_networks": ("BASE",),
            },
        )
        result = self.select(
            [candidate], reward_currency="USDC", reward_asset_kind="crypto", reward_network="ETHEREUM",
        )
        self.assertIsNone(result.method)
        self.assertIn("binance_network_not_exactly_verified", result.reason_codes)

    def test_binance_selects_when_currency_and_network_match(self):
        candidate = method(
            "binance",
            evidence_overrides={
                "asset_kind": "crypto",
                "accepted_currencies": ("USDC",),
                "minimum_payout_currency": "USDC",
                "fee_currency": "USDC",
                "accepted_networks": ("BASE",),
            },
        )
        result = self.select(
            [candidate], reward_currency="USDC", reward_asset_kind="crypto", reward_network="BASE",
        )
        self.assertEqual(result.method.provider, "binance")

    def test_fiat_provider_does_not_implicitly_convert_crypto(self):
        result = self.select([method()], reward_asset_kind="crypto", reward_network="BASE")
        self.assertIsNone(result.method)
        self.assertIn("crypto_reward_requires_explicit_conversion_route", result.reason_codes)

    def test_crypto_reward_without_network_is_rejected(self):
        candidate = method("binance", evidence_overrides={
            "asset_kind": "crypto", "accepted_currencies": ("USDC",),
            "minimum_payout_currency": "USDC", "fee_currency": "USDC",
            "accepted_networks": ("BASE",),
        })
        result = self.select([candidate], reward_currency="USDC", reward_asset_kind="crypto")
        self.assertIsNone(result.method)
        self.assertIn("crypto_reward_network_required", result.reason_codes)

    def test_fiat_reward_cannot_include_chain_network(self):
        result = self.select([method()], reward_network="BASE")
        self.assertIsNone(result.method)
        self.assertIn("fiat_reward_network_not_allowed", result.reason_codes)

    def test_crypto_evidence_requires_binance_and_an_explicit_network(self):
        with self.assertRaisesRegex(ValueError, "provider_must_be_binance"):
            evidence("payoneer", asset_kind="crypto", accepted_networks=("BASE",))
        with self.assertRaisesRegex(ValueError, "requires_network"):
            evidence("binance", asset_kind="crypto", accepted_networks=())

    def test_below_minimum_is_rejected(self):
        result = self.select([
            method(evidence_overrides={
                "minimum_payout": Decimal("10"), "fee_amount": Decimal("1"),
            })
        ], reward_amount=Decimal("10"))
        self.assertIsNone(result.method)
        self.assertIn("net_reward_below_provider_minimum", result.reason_codes)

    def test_minimum_and_fee_must_use_reward_currency(self):
        candidate = method(evidence_overrides={
            "accepted_currencies": ("USD", "EUR"),
            "minimum_payout_currency": "USD",
            "fee_currency": "USD",
        })
        result = self.select([candidate], reward_currency="EUR")
        self.assertIsNone(result.method)
        self.assertIn("minimum_or_fee_currency_not_verified", result.reason_codes)

    def test_missing_or_weak_attestation_key_fails_closed(self):
        candidate = method()
        for key in (None, "short"):
            result = self.select([candidate], attestation_key=key)
            self.assertIsNone(result.method)
            self.assertIn("provider_evidence_not_verified", result.reason_codes)

    def test_unsigned_evidence_fails_closed(self):
        unsigned = replace(evidence(), attestation_hmac_sha256=None)
        self.assertFalse(verify_payout_evidence(unsigned, KEY))
        result = self.select([method(proof=unsigned)])
        self.assertIsNone(result.method)
        self.assertIn("provider_evidence_not_verified", result.reason_codes)

    def test_tampered_evidence_is_rejected(self):
        original = evidence()
        tampered = replace(original, fee_amount=Decimal("0.01"))
        self.assertFalse(verify_payout_evidence(tampered, KEY))
        result = self.select([method(proof=tampered)])
        self.assertIsNone(result.method)
        self.assertIn("provider_evidence_not_verified", result.reason_codes)

    def test_tampered_source_digest_is_rejected(self):
        original = evidence()
        tampered = replace(original, source_sha256="b" * 64)
        self.assertFalse(verify_payout_evidence(tampered, KEY))
        result = self.select([method(proof=tampered)])
        self.assertIsNone(result.method)
        self.assertIn("provider_evidence_not_verified", result.reason_codes)

    def test_evidence_is_bound_to_platform_provider_and_account_alias(self):
        cases = (
            evidence(platform_id="clawlancer"),
            evidence(provider="payoneer", account_alias="payoneer-other"),
            evidence(provider="payoneer"),
        )
        for proof in cases:
            candidate = method("paypal", proof=proof)
            result = self.select([candidate])
            self.assertIsNone(result.method)
            self.assertIn("payout_evidence_binding_mismatch", result.reason_codes)

    def test_evidence_country_is_bound_to_requested_country(self):
        candidate = method(evidence_overrides={"payout_country": "MA"})
        result = self.select([candidate], payout_country="TN")
        self.assertIsNone(result.method)
        self.assertIn("payout_country_mismatch", result.reason_codes)

    def test_source_uri_must_match_provider_trust_registry(self):
        with self.assertRaisesRegex(ValueError, "source_uri_not_trusted"):
            evidence(source_uri="https://evil.example/attestation")

    def test_evidence_max_age_cannot_exceed_24_hour_policy(self):
        with self.assertRaisesRegex(ValueError, "exceeds_24_hour"):
            self.select([method()], evidence_max_age=timedelta(days=2))

    def test_disabled_method_is_rejected(self):
        result = self.select([method(enabled=False)])
        self.assertIsNone(result.method)
        self.assertIn("method_disabled", result.reason_codes)

    def test_signing_rejects_weak_keys(self):
        with self.assertRaisesRegex(ValueError, "at_least_32_bytes"):
            sign_payout_evidence(PayoutEvidence(
                evidence_id="route-1", platform_id="algora", provider="paypal",
                account_alias="paypal-primary", payout_country="TN", asset_kind="fiat",
                platform_provider_supported=True, country_supported=True, account_ready=True,
                accepted_currencies=("USD",), minimum_payout=Decimal("1"),
                minimum_payout_currency="USD", fee_amount=Decimal("0.5"),
                fee_currency="USD", accepted_networks=(), observed_at=NOW,
                source_uri=SOURCE["paypal"], source_sha256="a" * 64,
            ), "weak")

    def test_method_contract_contains_no_credentials_or_unverified_boolean(self):
        fields = PayoutMethod.__dataclass_fields__
        self.assertEqual(set(fields), {"provider", "account_alias", "enabled", "evidence"})
        self.assertNotIn("password", fields)
        self.assertNotIn("api_key", fields)
        self.assertNotIn("wallet_private_key", fields)
        self.assertNotIn("evidence_verified", fields)
        self.assertNotIn("account_ready", fields)


if __name__ == "__main__":
    unittest.main()
