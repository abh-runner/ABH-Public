"""Tests for signed-evidence-gated inbound payout routing."""
import hashlib
import hmac
import json
import unittest
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from autonomous_bounty_hunter.payout_routing import (
    PayoutEvidenceEnvelope,
    PayoutMethod,
    select_payout_method,
)

KEY = "payout-router-snapshot-test-key-material-at-least-32-bytes"
BASE_USDC_ASSET = "eip155:8453/erc20:0x1111111111111111111111111111111111111111"
SYNTHETIC_BASE_USDC_ASSET = "eip155:8453/erc20:0x1111111111111111111111111111111111111111"  # Synthetic test fixture only; not a live token contract.
NOW = datetime(2026, 12, 31, 20, 0, tzinfo=timezone.utc)


def _sign(item):
    unsigned = {key: value for key, value in item.items() if key != "attestation_hmac_sha256"}
    payload = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    signed = dict(unsigned)
    signed["attestation_hmac_sha256"] = hmac.new(KEY.encode(), payload, hashlib.sha256).hexdigest()
    return signed


def snapshot(provider="paypal", **overrides):
    provider_urls = {
        "paypal": ["https://developer.paypal.com/"],
        "payoneer": ["https://www.payoneer.com/"],
        "binance": ["https://www.binance.com/"],
    }[provider]
    item = {
        "type": "payout_method_snapshot",
        "verifier": "payout_method_snapshot_verifier",
        "verification_run_id": "payout-run-001",
        "url": provider_urls[0],
        "observed_at": (NOW - timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
        "verified": True,
        "subject": "",
        "platform_id": "taskmarket",
        "provider": provider,
        "account_alias": provider + "-primary",
        "platform_supported": True,
        "enabled": True,
        "payout_country": "TN",
        "country_supported": True,
        "account_ready": True,
        "account_owner_verified": True,
        "accepted_currencies": ["USD"],
        "terms_currency": "USD",
        "asset_id": BASE_USDC_ASSET if provider == "binance" else "USD",
        "minimum_payout": "1",
        "fee_amount": "0.50",
        "accepted_networks": ["BASE"] if provider == "binance" else [],
        "provider_source_urls": provider_urls,
        "platform_source_urls": ["https://platform.example/"],
    }
    item.update(overrides)
    item["subject"] = (
        f"payout-method:{item['platform_id']}:{item['provider']}:"
        f"{item['account_alias']}:{item['payout_country']}"
    )
    if "url" not in overrides:
        item["url"] = item["provider_source_urls"][0]
    return _sign(item)


def method(provider="paypal", **overrides):
    return PayoutMethod.from_signed_evidence(
        snapshot(provider, **overrides), attestation_key=KEY, now=NOW,
    )


class PayoutRoutingTests(unittest.TestCase):
    def select(self, methods, **overrides):
        values = {
            "reward_amount": Decimal("20"),
            "reward_currency": "USD",
            "reward_asset_id": "USD",
            "payout_country": "TN",
            "platform_id": "taskmarket",
            "attestation_key": KEY,
            "now": NOW,
        }
        values.update(overrides)
        return select_payout_method(methods, **values)

    def test_selects_lowest_fee_among_fresh_signed_routes(self):
        result = self.select([
            method("paypal", fee_amount="1"),
            method("payoneer", fee_amount="0.25"),
        ])
        self.assertEqual(result.method.provider, "payoneer")
        self.assertEqual(result.method.account_alias, "payoneer-primary")

    def test_platform_support_is_part_of_signed_evidence(self):
        result = self.select([method(platform_supported=False)])
        self.assertIsNone(result.method)
        self.assertIn("provider_not_supported_by_platform", result.reason_codes)

    def test_country_and_account_readiness_are_required(self):
        for changes, expected in (
            ({"country_supported": None}, "country_support_not_verified"),
            ({"country_supported": False}, "country_support_not_verified"),
            ({"account_ready": None}, "receiving_account_not_verified_ready"),
            ({"account_ready": False}, "receiving_account_not_verified_ready"),
            ({"account_owner_verified": None}, "receiving_account_owner_not_verified"),
            ({"account_owner_verified": False}, "receiving_account_owner_not_verified"),
        ):
            result = self.select([method(**changes)])
            self.assertIsNone(result.method)
            self.assertIn(expected, result.reason_codes)

    def test_platform_and_country_are_bound_to_the_snapshot(self):
        result = self.select([method()], platform_id="algora")
        self.assertIsNone(result.method)
        self.assertIn("platform_evidence_mismatch", result.reason_codes)
        result = self.select([method()], payout_country="US")
        self.assertIsNone(result.method)
        self.assertIn("payout_country_mismatch", result.reason_codes)

    def test_stale_and_future_dated_evidence_block_route(self):
        stale_item = snapshot(observed_at=(NOW - timedelta(days=2)).isoformat())
        stale = PayoutMethod(PayoutEvidenceEnvelope(json.dumps(stale_item)))
        result = self.select([stale])
        self.assertIsNone(result.method)
        self.assertIn("provider_evidence_stale_or_future_dated", result.reason_codes)

        future_item = snapshot(observed_at=(NOW + timedelta(minutes=2)).isoformat())
        future = PayoutMethod(PayoutEvidenceEnvelope(json.dumps(future_item)))
        result = self.select([future])
        self.assertIsNone(result.method)
        self.assertIn("provider_evidence_stale_or_future_dated", result.reason_codes)

    def test_binance_requires_an_exact_asset_network_match(self):
        candidate = method("binance", accepted_currencies=["USDC"], terms_currency="USDC")
        result = self.select([candidate], reward_currency="USDC", reward_asset_id=BASE_USDC_ASSET, reward_network="ETHEREUM")
        self.assertIsNone(result.method)
        self.assertIn("binance_network_not_exactly_verified", result.reason_codes)
        result = self.select([candidate], reward_currency="USDC", reward_asset_id=BASE_USDC_ASSET, reward_network="BASE")
        self.assertEqual(result.method.provider, "binance")

    def test_binance_asset_chain_id_must_match_the_signed_network(self):
        wrong_chain = "eip155:1/erc20:0x1111111111111111111111111111111111111111"
        item = snapshot("binance", asset_id=wrong_chain)
        with self.assertRaisesRegex(ValueError, "provider_evidence_asset_network_mismatch"):
            PayoutMethod.from_signed_evidence(item, attestation_key=KEY, now=NOW)

    def test_fiat_provider_snapshot_cannot_claim_a_crypto_asset(self):
        item = snapshot("paypal", asset_id=BASE_USDC_ASSET)
        with self.assertRaisesRegex(ValueError, "provider_evidence_asset_currency_mismatch"):
            PayoutMethod.from_signed_evidence(item, attestation_key=KEY, now=NOW)

    def test_crypto_asset_contract_is_bound_exactly_even_when_symbol_and_network_match(self):
        candidate = method("binance", accepted_currencies=["USDC"], terms_currency="USDC")
        wrong_contract = "eip155:8453/erc20:0x2222222222222222222222222222222222222222"
        result = self.select([candidate], reward_currency="USDC", reward_asset_id=wrong_contract, reward_network="BASE")
        self.assertIsNone(result.method)
        self.assertIn("reward_asset_not_exactly_verified", result.reason_codes)

    def test_fiat_providers_do_not_implicitly_convert_crypto(self):
        result = self.select([method()], reward_network="BASE")
        self.assertIsNone(result.method)
        self.assertIn("crypto_reward_requires_explicit_conversion_route", result.reason_codes)

    def test_fee_and_minimum_are_bound_to_one_exact_currency(self):
        candidate = method(accepted_currencies=["USD", "EUR"], terms_currency="USD")
        result = self.select([candidate], reward_currency="EUR")
        self.assertIsNone(result.method)
        self.assertIn("payout_terms_currency_mismatch", result.reason_codes)

    def test_net_reward_must_meet_signed_minimum_after_signed_fee(self):
        candidate = method(minimum_payout="10", fee_amount="1")
        result = self.select([candidate], reward_amount=Decimal("10"))
        self.assertIsNone(result.method)
        self.assertIn("net_reward_below_provider_minimum", result.reason_codes)

    def test_account_alias_is_bound_to_the_signed_subject(self):
        item = snapshot()
        item["account_alias"] = "paypal-secondary"
        with self.assertRaisesRegex(ValueError, "provider_evidence_subject_mismatch"):
            PayoutMethod.from_signed_evidence(item, attestation_key=KEY, now=NOW)

    def test_tampered_signed_payload_is_rejected(self):
        item = snapshot()
        item["fee_amount"] = "0"
        method_with_tampered_item = PayoutMethod(PayoutEvidenceEnvelope(json.dumps(item)))
        result = self.select([method_with_tampered_item])
        self.assertIsNone(result.method)
        self.assertIn("provider_evidence_signature_invalid", result.reason_codes)

    def test_provider_source_host_must_match_the_receiving_provider(self):
        item = snapshot("paypal", provider_source_urls=["https://www.binance.com/en/support/faq"])
        with self.assertRaisesRegex(ValueError, "provider_source_url_host_rejected"):
            PayoutMethod.from_signed_evidence(item, attestation_key=KEY, now=NOW)

    def test_platform_sources_must_be_https_and_provider_primary_must_be_listed(self):
        item = snapshot(platform_source_urls=["http://docs.taskmarket.dev/payouts"])
        with self.assertRaisesRegex(ValueError, "platform_source_url_invalid"):
            PayoutMethod.from_signed_evidence(item, attestation_key=KEY, now=NOW)
        item = snapshot(url="https://developer.paypal.com/other", provider_source_urls=["https://developer.paypal.com/payouts/supported-features"])
        with self.assertRaisesRegex(ValueError, "provider_evidence_primary_source_invalid"):
            PayoutMethod.from_signed_evidence(item, attestation_key=KEY, now=NOW)

    def test_unknown_fields_are_rejected_to_prevent_secret_smuggling(self):
        item = snapshot(account_number="do-not-store")
        with self.assertRaisesRegex(ValueError, "provider_evidence_schema_invalid"):
            PayoutMethod.from_signed_evidence(item, attestation_key=KEY, now=NOW)

    def test_missing_or_weak_attestation_key_is_rejected(self):
        item = snapshot()
        for key in (None, "short"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                PayoutMethod.from_signed_evidence(item, attestation_key=key, now=NOW)
            with self.subTest(selector_key=key), self.assertRaisesRegex(ValueError, "attestation_key_missing_or_weak"):
                select_payout_method(
                    [], reward_amount=Decimal("10"), reward_currency="USD", reward_asset_id="USD",
                    payout_country="TN", platform_id="taskmarket",
                    attestation_key=key, now=NOW,
                )

    def test_naive_timestamps_and_invalid_max_age_are_rejected(self):
        item = snapshot(observed_at="2026-12-31T19:00:00")
        with self.assertRaisesRegex(ValueError, "provider_evidence_timestamp_invalid"):
            PayoutMethod.from_signed_evidence(item, attestation_key=KEY, now=NOW)
        with self.assertRaisesRegex(ValueError, "evidence_max_age_must_be_positive"):
            select_payout_method(
                [], reward_amount=Decimal("10"), reward_currency="USD", reward_asset_id="USD",
                payout_country="TN", platform_id="taskmarket",
                attestation_key=KEY, now=NOW, evidence_max_age=timedelta(0),
            )

    def test_method_has_no_raw_account_or_secret_fields(self):
        self.assertEqual(set(PayoutMethod.__dataclass_fields__), {"evidence"})
        self.assertNotIn("password", PayoutEvidenceEnvelope.__dataclass_fields__)
        self.assertNotIn("api_key", PayoutEvidenceEnvelope.__dataclass_fields__)
        self.assertNotIn("wallet_private_key", PayoutEvidenceEnvelope.__dataclass_fields__)


    def test_source_digest_is_required_and_signature_bound(self):
        item = snapshot()
        item["source_sha256"] = "not-a-sha256"
        with self.assertRaisesRegex(ValueError, "provider_evidence_source_digest_invalid"):
            PayoutMethod.from_signed_evidence(item, attestation_key=KEY, now=NOW)
        item = snapshot()
        item["source_sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "provider_evidence_signature_invalid"):
            PayoutMethod.from_signed_evidence(item, attestation_key=KEY, now=NOW)

    def test_evidence_max_age_is_capped_at_24_hours(self):
        with self.assertRaisesRegex(ValueError, "cannot_exceed_24_hours"):
            self.select([method()], evidence_max_age=timedelta(hours=25))
        with self.assertRaisesRegex(ValueError, "cannot_exceed_24_hours"):
            PayoutEvidenceEnvelope.from_signed_item(
                snapshot(), attestation_key=KEY, now=NOW,
                evidence_max_age=timedelta(hours=25),
            )

    def test_selector_rejects_malformed_input_and_method_collections(self):
        valid = method()
        for overrides in (
            {"reward_currency": "US$"},
            {"reward_asset_id": "USDC token"},
            {"payout_country": "T1"},
            {"platform_id": "Task Market"},
            {"reward_network": "base"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                self.select([valid], **overrides)
        with self.assertRaisesRegex(ValueError, "methods_must_contain_only_payout_methods"):
            self.select(["not-a-method"])
        with self.assertRaisesRegex(TypeError, "payout_method_requires_signed_evidence_envelope"):
            PayoutMethod("raw-values")

    def test_invalid_signature_and_snapshot_identity_fail_closed(self):
        item = snapshot()
        item["verifier"] = "untrusted_verifier"
        # Signatures cover verifier identity; a changed identity cannot be reused.
        with self.assertRaisesRegex(ValueError, "provider_evidence_identity_invalid"):
            PayoutMethod.from_signed_evidence(item, attestation_key=KEY, now=NOW)
        item = snapshot()
        item["attestation_hmac_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "provider_evidence_signature_invalid"):
            PayoutMethod.from_signed_evidence(item, attestation_key=KEY, now=NOW)


if __name__ == "__main__":
    unittest.main()
