"""Tests for evidence-gated inbound payout routing."""
import unittest
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from autonomous_bounty_hunter.payout_routing import PayoutMethod, select_payout_method

NOW = datetime(2026, 11, 22, 12, 0, tzinfo=timezone.utc)


def method(provider="paypal", **overrides):
    values = {
        "provider": provider,
        "account_alias": provider + "-primary",
        "enabled": True,
        "payout_country": "TN",
        "country_supported": True,
        "account_ready": True,
        "accepted_currencies": ("USD",),
        "minimum_payout": Decimal("1"),
        "fee_amount": Decimal("0.50"),
        "minimum_payout_currency": "USD",
        "fee_currency": "USD",
        "evidence_verified": True,
        "evidence_observed_at": NOW - timedelta(hours=1),
        "accepted_networks": (),
    }
    values.update(overrides)
    return PayoutMethod(**values)


class PayoutRoutingTests(unittest.TestCase):
    def select(self, methods, **overrides):
        values = {
            "reward_amount": Decimal("20"),
            "reward_currency": "USD",
            "payout_country": "TN",
            "platform_supported_providers": ("paypal", "payoneer", "binance"),
            "now": NOW,
        }
        values.update(overrides)
        return select_payout_method(methods, **values)

    def test_selects_lowest_fee_among_verified_routes(self):
        result = self.select([
            method("paypal", fee_amount=Decimal("1")),
            method("payoneer", fee_amount=Decimal("0.25")),
        ])
        self.assertEqual(result.method.provider, "payoneer")

    def test_platform_support_is_mandatory(self):
        result = self.select([method()], platform_supported_providers=("payoneer",))
        self.assertIsNone(result.method)
        self.assertIn("provider_not_supported_by_platform", result.reason_codes)

    def test_country_must_be_verified(self):
        result = self.select([method(country_supported=None)])
        self.assertIsNone(result.method)
        self.assertIn("country_support_not_verified", result.reason_codes)

    def test_account_must_be_ready(self):
        result = self.select([method(account_ready=False)])
        self.assertIsNone(result.method)

    def test_stale_evidence_blocks_route(self):
        result = self.select([method(evidence_observed_at=NOW - timedelta(days=2))])
        self.assertIsNone(result.method)
        self.assertIn("provider_evidence_stale_or_future_dated", result.reason_codes)

    def test_binance_requires_exact_network(self):
        candidate = method(
            "binance",
            accepted_currencies=("USDC",),
            minimum_payout_currency="USDC",
            fee_currency="USDC",
            accepted_networks=("BASE",),
        )
        result = self.select(
            [candidate],
            reward_currency="USDC",
            reward_network="ETHEREUM",
        )
        self.assertIsNone(result.method)
        self.assertIn("binance_network_not_exactly_verified", result.reason_codes)

    def test_binance_selects_when_currency_and_network_match(self):
        candidate = method(
            "binance",
            accepted_currencies=("USDC",),
            minimum_payout_currency="USDC",
            fee_currency="USDC",
            accepted_networks=("BASE",),
        )
        result = self.select(
            [candidate],
            reward_currency="USDC",
            reward_network="BASE",
        )
        self.assertEqual(result.method.provider, "binance")

    def test_fiat_provider_does_not_implicitly_convert_crypto(self):
        result = self.select([method()], reward_network="BASE")
        self.assertIsNone(result.method)
        self.assertIn("crypto_reward_requires_explicit_conversion_route", result.reason_codes)

    def test_below_minimum_is_rejected(self):
        result = self.select(
            [method(minimum_payout=Decimal("10"), fee_amount=Decimal("1"))],
            reward_amount=Decimal("10"),
        )
        self.assertIsNone(result.method)
        self.assertIn("net_reward_below_provider_minimum", result.reason_codes)

    def test_minimum_and_fee_must_use_reward_currency(self):
        candidate = method(
            "payoneer",
            accepted_currencies=("USD", "EUR"),
            minimum_payout_currency="USD",
            fee_currency="USD",
        )
        result = self.select([candidate], reward_currency="EUR")
        self.assertIsNone(result.method)
        self.assertIn("minimum_or_fee_currency_not_verified", result.reason_codes)

    def test_missing_minimum_or_fee_currency_fails_closed(self):
        candidate = method("payoneer", minimum_payout_currency=None)
        result = self.select([candidate])
        self.assertIsNone(result.method)
        self.assertIn("minimum_or_fee_currency_not_verified", result.reason_codes)

    def test_evidence_max_age_cannot_exceed_24_hour_policy(self):
        with self.assertRaisesRegex(ValueError, "cannot exceed"):
            self.select([method()], evidence_max_age=timedelta(days=2))

    def test_invalid_naive_clock_is_rejected(self):
        with self.assertRaises(ValueError):
            self.select([method()], now=datetime(2026, 11, 22, 12, 0))

    def test_secrets_are_not_part_of_method_contract(self):
        self.assertNotIn("password", PayoutMethod.__dataclass_fields__)
        self.assertNotIn("api_key", PayoutMethod.__dataclass_fields__)
        self.assertNotIn("wallet_private_key", PayoutMethod.__dataclass_fields__)


    def test_method_rejects_non_boolean_policy_flags(self):
        for field, value in (
            ("enabled", 1),
            ("country_supported", "yes"),
            ("account_ready", 0),
            ("evidence_verified", "true"),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                method(**{field: value})

    def test_method_rejects_malformed_currency_country_and_network(self):
        for field, value in (
            ("accepted_currencies", ("US$",)),
            ("accepted_currencies", ("usd",)),
            ("minimum_payout_currency", "usd"),
            ("fee_currency", "USD!"),
            ("payout_country", "T1"),
            ("accepted_networks", ("base",)),
        ):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                method(**{field: value})

    def test_method_rejects_duplicate_or_non_string_sequences(self):
        with self.assertRaises(ValueError):
            method(accepted_currencies=("USD", "USD"))
        with self.assertRaises(ValueError):
            method(accepted_networks=("BASE", "BASE"))
        with self.assertRaises(ValueError):
            method(accepted_currencies="USD")
        with self.assertRaises(ValueError):
            method(accepted_networks=("BASE", 1))

    def test_method_rejects_non_opaque_account_alias(self):
        with self.assertRaises(ValueError):
            method(account_alias="owner@email.example")

    def test_method_normalizes_evidence_timestamp_to_utc(self):
        local = timezone(timedelta(hours=2))
        candidate = method(evidence_observed_at=datetime(2026, 11, 22, 11, 0, tzinfo=local))
        self.assertEqual(candidate.evidence_observed_at, datetime(2026, 11, 22, 9, 0, tzinfo=timezone.utc))

    def test_selector_rejects_malformed_currency_country_and_provider_list(self):
        for overrides in (
            {"reward_currency": "US$"},
            {"payout_country": "T1"},
            {"platform_supported_providers": "paypal"},
            {"platform_supported_providers": ("pay pal",)},
            {"platform_supported_providers": ("paypal", 1)},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                self.select([method()], **overrides)

    def test_selector_rejects_invalid_method_collection_and_age(self):
        with self.assertRaises(ValueError):
            self.select("not-a-method-list")
        with self.assertRaises(ValueError):
            self.select([object()])
        with self.assertRaises(ValueError):
            self.select([method()], evidence_max_age=1)


if __name__ == "__main__":
    unittest.main()
