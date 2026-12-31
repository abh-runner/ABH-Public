"""Tests for signed task/reward and recipient payout evidence."""
import hashlib
import hmac
import inspect
import json
import unittest
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from autonomous_bounty_hunter.payout_routing import (
    PayoutEvidenceEnvelope,
    PayoutMethod,
    TaskRewardEvidenceEnvelope,
    select_payout_method,
)

KEY = "payout-router-snapshot-test-key-material-at-least-32-bytes"
NOW = datetime(2026, 12, 31, 20, 0, tzinfo=timezone.utc)
BASE_ASSET = "eip155:8453/erc20:0x1111111111111111111111111111111111111111"
ETH_ASSET = "eip155:1/erc20:0x2222222222222222222222222222222222222222"
TASK_ID = "0x" + "a" * 64


def _sign(item):
    unsigned = {key: value for key, value in item.items() if key != "attestation_hmac_sha256"}
    payload = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    signed = dict(unsigned)
    signed["attestation_hmac_sha256"] = hmac.new(KEY.encode(), payload, hashlib.sha256).hexdigest()
    return signed


def task_snapshot(platform_id="taskmarket", **overrides):
    if platform_id == "taskmarket":
        task_id = TASK_ID
        url = f"https://taskmarket.dev/tasks/{task_id}"
        supporting_url = "https://basescan.org/tx/0x" + "b" * 64
        evidence_type = "taskmarket_task_reward_snapshot"
        verifier = "taskmarket_task_reward_verifier"
        defaults = {
            "reward_amount_minor": 20_000_000,
            "gross_reward_amount_minor": 20_000_000,
            "platform_fee_amount_minor": 0,
            "currency": "USDC",
            "minor_unit_scale": 6,
            "asset_kind": "crypto",
            "asset_id": BASE_ASSET,
            "network": "BASE",
        }
    elif platform_id == "bounty":
        task_id = "acme/repo#17"
        url = "https://github.com/acme/repo/issues/17"
        supporting_url = "https://trybounty.ai/faq/agents"
        evidence_type = "bounty_task_reward_snapshot"
        verifier = "bounty_task_reward_verifier"
        defaults = {
            "reward_amount_minor": 2_000,
            "gross_reward_amount_minor": 2_000,
            "platform_fee_amount_minor": 0,
            "currency": "USD",
            "minor_unit_scale": 2,
            "asset_kind": "fiat",
            "asset_id": "USD",
            "network": None,
        }
    elif platform_id == "clawlancer":
        task_id = "listing-17"
        url = "https://clawlancer.ai/marketplace/listing-17"
        supporting_url = "https://basescan.org/tx/0x" + "c" * 64
        evidence_type = "clawlancer_task_reward_snapshot"
        verifier = "clawlancer_task_reward_verifier"
        defaults = {
            "reward_amount_minor": 5_000_000,
            "gross_reward_amount_minor": 5_000_000,
            "platform_fee_amount_minor": 0,
            "currency": "USDC",
            "minor_unit_scale": 6,
            "asset_kind": "crypto",
            "asset_id": BASE_ASSET,
            "network": "BASE",
        }
    else:
        task_id = "acme/repo#19"
        url = "https://github.com/acme/repo/issues/19"
        supporting_url = "https://algora.io/"
        evidence_type = "algora_task_reward_snapshot"
        verifier = "algora_task_reward_verifier"
        defaults = {
            "reward_amount_minor": 3_000,
            "gross_reward_amount_minor": 3_000,
            "platform_fee_amount_minor": 0,
            "currency": "USD",
            "minor_unit_scale": 2,
            "asset_kind": "fiat",
            "asset_id": "USD",
            "network": None,
        }
    item = {
        "type": evidence_type,
        "verifier": verifier,
        "verification_run_id": "task-reward-run-001",
        "url": url,
        "observed_at": (NOW - timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
        "verified": True,
        "subject": url,
        "platform_id": platform_id,
        "task_id": task_id,
        "task_state": "open",
        "claim_state": "open_for_submission",
        "funding_state": "verified_escrowed",
        "source_urls": [url, supporting_url],
        "source_sha256": {url: "a" * 64, supporting_url: "b" * 64},
    }
    item.update(defaults)
    item.update(overrides)
    return _sign(item)


def task_evidence(platform_id="taskmarket", **overrides):
    return TaskRewardEvidenceEnvelope.from_signed_item(
        task_snapshot(platform_id, **overrides), attestation_key=KEY, now=NOW,
    )


def payout_snapshot(provider="binance", **overrides):
    provider_urls = {
        "paypal": ["https://developer.paypal.com/"],
        "payoneer": ["https://www.payoneer.com/"],
        "binance": ["https://www.binance.com/"],
    }[provider]
    platform_id = overrides.get("platform_id", "taskmarket")
    platform_urls = {
        "taskmarket": ["https://taskmarket.dev/"],
        "bounty": ["https://trybounty.ai/"],
        "clawlancer": ["https://clawlancer.ai/"],
        "algora": ["https://algora.io/"],
    }[platform_id]
    asset_kind = "crypto" if provider == "binance" else "fiat"
    currency = "USDC" if provider == "binance" else "USD"
    item = {
        "type": "payout_method_snapshot",
        "verifier": "payout_method_snapshot_verifier",
        "verification_run_id": "payout-run-001",
        "url": provider_urls[0],
        "observed_at": (NOW - timedelta(hours=1)).isoformat().replace("+00:00", "Z"),
        "verified": True,
        "subject": "",
        "platform_id": platform_id,
        "provider": provider,
        "account_alias": provider + "-primary",
        "platform_supported": True,
        "enabled": True,
        "payout_country": "TN",
        "country_supported": True,
        "account_ready": True,
        "account_owner_verified": True,
        "accepted_currencies": [currency],
        "terms_currency": currency,
        "asset_kind": asset_kind,
        "asset_id": BASE_ASSET if provider == "binance" else currency,
        "minimum_payout": "1",
        "fee_amount": "0.50",
        "accepted_networks": ["BASE"] if provider == "binance" else [],
        "provider_source_urls": provider_urls,
        "platform_source_urls": platform_urls,
        "source_sha256": "c" * 64,
    }
    item.update(overrides)
    item["subject"] = (
        f"payout-method:{item['platform_id']}:{item['provider']}:"
        f"{item['account_alias']}:{item['payout_country']}"
    )
    if "url" not in overrides:
        item["url"] = item["provider_source_urls"][0]
    return _sign(item)


def method(provider="binance", **overrides):
    return PayoutMethod.from_signed_evidence(
        payout_snapshot(provider, **overrides), attestation_key=KEY, now=NOW,
    )


class PayoutRoutingTests(unittest.TestCase):
    def select(self, methods, task=None, **overrides):
        values = {
            "task_reward_evidence": task or task_evidence(),
            "payout_country": "TN",
            "attestation_key": KEY,
            "now": NOW,
        }
        values.update(overrides)
        return select_payout_method(methods, **values)

    def test_selects_lowest_fee_among_matching_fresh_signed_routes(self):
        result = self.select([
            method("binance", fee_amount="1", account_alias="binance-secondary"),
            method("binance", fee_amount="0.25", account_alias="binance-primary"),
        ])
        self.assertEqual(result.method.provider, "binance")
        self.assertEqual(result.method.account_alias, "binance-primary")

    def test_fiat_task_can_only_use_a_matching_fiat_provider(self):
        task = task_evidence("bounty")
        result = self.select([
            method("paypal", platform_id="bounty", fee_amount="1"),
            method("payoneer", platform_id="bounty", fee_amount="0.25"),
        ], task=task)
        self.assertEqual(result.method.provider, "payoneer")

    def test_platform_support_is_part_of_signed_provider_evidence(self):
        result = self.select([method(platform_supported=False)])
        self.assertIsNone(result.method)
        self.assertIn("provider_not_supported_by_platform", result.reason_codes)

    def test_country_and_account_readiness_and_ownership_are_required(self):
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

    def test_platform_and_country_are_bound_to_signed_snapshots(self):
        result = self.select([method(platform_id="bounty")])
        self.assertIsNone(result.method)
        self.assertIn("platform_evidence_mismatch", result.reason_codes)
        result = self.select([method(payout_country="US")])
        self.assertIsNone(result.method)
        self.assertIn("payout_country_mismatch", result.reason_codes)

    def test_task_must_be_open_unclaimed_and_escrow_funded(self):
        for changes, expected in (
            ({"task_state": "closed"}, "task_not_open"),
            ({"claim_state": "claimed"}, "task_not_available_or_already_claimed"),
            ({"funding_state": "direct_sponsor_promise"}, "task_funding_not_verified_escrowed"),
            ({"funding_state": "unknown"}, "task_funding_not_verified_escrowed"),
        ):
            task = TaskRewardEvidenceEnvelope(
                json.dumps(task_snapshot(**changes), sort_keys=True, separators=(",", ":"))
            )
            result = self.select([method()], task=task)
            self.assertIsNone(result.method)
            self.assertIn(expected, result.reason_codes)

    def test_stale_task_or_provider_evidence_blocks_route(self):
        stale_task = TaskRewardEvidenceEnvelope(json.dumps(
            task_snapshot(observed_at=(NOW - timedelta(days=2)).isoformat())
        ))
        result = self.select([method()], task=stale_task)
        self.assertIsNone(result.method)
        self.assertIn("task_reward_evidence_stale_or_future_dated", result.reason_codes)

        stale_provider = PayoutMethod(PayoutEvidenceEnvelope(json.dumps(
            payout_snapshot(observed_at=(NOW - timedelta(days=2)).isoformat())
        )))
        result = self.select([stale_provider])
        self.assertIsNone(result.method)
        self.assertIn("provider_evidence_stale_or_future_dated", result.reason_codes)

    def test_future_dated_task_and_provider_evidence_block_route(self):
        future_task = TaskRewardEvidenceEnvelope(json.dumps(
            task_snapshot(observed_at=(NOW + timedelta(minutes=2)).isoformat())
        ))
        result = self.select([method()], task=future_task)
        self.assertIsNone(result.method)
        self.assertIn("task_reward_evidence_stale_or_future_dated", result.reason_codes)

        future_provider = PayoutMethod(PayoutEvidenceEnvelope(json.dumps(
            payout_snapshot(observed_at=(NOW + timedelta(minutes=2)).isoformat())
        )))
        result = self.select([future_provider])
        self.assertIsNone(result.method)
        self.assertIn("provider_evidence_stale_or_future_dated", result.reason_codes)

    def test_exact_crypto_asset_contract_must_match(self):
        other_asset = "eip155:8453/erc20:0x2222222222222222222222222222222222222222"
        result = self.select([method(asset_id=other_asset)])
        self.assertIsNone(result.method)
        self.assertIn("payout_asset_id_mismatch", result.reason_codes)

    def test_crypto_asset_chain_id_must_match_network_in_both_envelopes(self):
        wrong_provider_asset = ETH_ASSET
        with self.assertRaisesRegex(ValueError, "provider_evidence_asset_network_mismatch"):
            method(asset_id=wrong_provider_asset, accepted_networks=["BASE"])
        wrong_task = task_snapshot(asset_id=ETH_ASSET, network="BASE")
        with self.assertRaisesRegex(ValueError, "task_reward_asset_network_mismatch"):
            TaskRewardEvidenceEnvelope.from_signed_item(wrong_task, attestation_key=KEY, now=NOW)

    def test_provider_asset_kind_is_explicit_and_must_match_task(self):
        fiat_provider = method("paypal", platform_id="taskmarket", accepted_currencies=["USDC"], terms_currency="USDC", asset_id="USDC")
        result = self.select([fiat_provider])
        self.assertIsNone(result.method)
        self.assertIn("payout_asset_kind_mismatch", result.reason_codes)
        with self.assertRaisesRegex(ValueError, "provider_evidence_asset_kind_mismatch"):
            method("paypal", asset_kind="crypto")

    def test_fiat_asset_id_must_equal_currency_and_have_no_network(self):
        with self.assertRaisesRegex(ValueError, "provider_evidence_asset_currency_mismatch"):
            method("paypal", asset_id="EUR")
        with self.assertRaisesRegex(ValueError, "provider_evidence_asset_currency_mismatch"):
            method("paypal", accepted_networks=["BASE"])

    def test_crypto_network_is_required_and_exactly_verified(self):
        task = task_evidence(asset_id=ETH_ASSET, network="ETHEREUM")
        provider = method(asset_id=ETH_ASSET, accepted_networks=["ETHEREUM"])
        result = self.select([provider], task=task)
        self.assertEqual(result.method.provider, "binance")
        result = self.select([method()], task=task)
        self.assertIsNone(result.method)
        self.assertIn("payout_asset_id_mismatch", result.reason_codes)

    def test_reward_currency_must_match_provider_terms(self):
        task = task_evidence(currency="USDT")
        provider = method(accepted_currencies=["USDC", "USDT"], terms_currency="USDC")
        result = self.select([provider], task=task)
        self.assertIsNone(result.method)
        self.assertIn("payout_terms_currency_mismatch", result.reason_codes)

    def test_reward_must_cover_provider_fee_and_minimum(self):
        task = task_evidence(
            reward_amount_minor=10_000_000,
            gross_reward_amount_minor=11_000_000,
            platform_fee_amount_minor=1_000_000,
        )
        provider = method(minimum_payout="10", fee_amount="1")
        result = self.select([provider], task=task)
        self.assertIsNone(result.method)
        self.assertIn("net_reward_below_provider_minimum", result.reason_codes)

    def test_reward_amount_is_derived_from_signed_minor_units(self):
        task = task_evidence(reward_amount_minor=2_500_000, gross_reward_amount_minor=3_000_000, platform_fee_amount_minor=500_000)
        provider = method(minimum_payout="2", fee_amount="0.25")
        result = self.select([provider], task=task)
        self.assertEqual(result.method.provider, "binance")

    def test_task_reward_source_hosts_and_digest_map_are_required(self):
        item = task_snapshot()
        item["source_urls"][1] = "https://evil.example/tx/123"
        item["source_sha256"]["https://evil.example/tx/123"] = item["source_sha256"].pop("https://basescan.org/tx/0x" + "b" * 64)
        with self.assertRaisesRegex(ValueError, "task_reward_source_host_rejected"):
            TaskRewardEvidenceEnvelope.from_signed_item(_sign(item), attestation_key=KEY, now=NOW)

        item = task_snapshot()
        item["source_sha256"].pop(item["source_urls"][1])
        with self.assertRaisesRegex(ValueError, "task_reward_source_digest_set_invalid"):
            TaskRewardEvidenceEnvelope.from_signed_item(_sign(item), attestation_key=KEY, now=NOW)

    def test_task_subject_and_task_id_are_bound(self):
        item = task_snapshot()
        item["subject"] = "https://taskmarket.dev/tasks/other"
        with self.assertRaisesRegex(ValueError, "task_reward_subject_mismatch"):
            TaskRewardEvidenceEnvelope.from_signed_item(_sign(item), attestation_key=KEY, now=NOW)
        item = task_snapshot()
        item["task_id"] = "not-a-taskmarket-id"
        with self.assertRaisesRegex(ValueError, "task_reward_task_id_invalid"):
            TaskRewardEvidenceEnvelope.from_signed_item(_sign(item), attestation_key=KEY, now=NOW)

    def test_task_reward_amount_arithmetic_and_asset_kind_are_validated(self):
        item = task_snapshot(platform_fee_amount_minor=1)
        with self.assertRaisesRegex(ValueError, "task_reward_amount_arithmetic_invalid"):
            TaskRewardEvidenceEnvelope.from_signed_item(item, attestation_key=KEY, now=NOW)
        item = task_snapshot(asset_kind="fiat")
        with self.assertRaisesRegex(ValueError, "task_reward_fiat_asset_mismatch"):
            TaskRewardEvidenceEnvelope.from_signed_item(item, attestation_key=KEY, now=NOW)

    def test_task_reward_platform_verifier_and_hosts_are_platform_specific(self):
        for platform_id in ("taskmarket", "clawlancer", "bounty", "algora"):
            with self.subTest(platform_id=platform_id):
                envelope = task_evidence(platform_id)
                self.assertIsInstance(envelope, TaskRewardEvidenceEnvelope)
        item = task_snapshot("bounty")
        item["verifier"] = "taskmarket_task_reward_verifier"
        with self.assertRaisesRegex(ValueError, "task_reward_evidence_identity_invalid"):
            TaskRewardEvidenceEnvelope.from_signed_item(_sign(item), attestation_key=KEY, now=NOW)

    def test_taskmarket_worker_hmac_fixture_is_accepted_by_python_router(self):
        task_id = "0x" + "11" * 32
        tx_hash = "0x" + "22" * 32
        url = f"https://taskmarket.dev/tasks/{task_id}"
        explorer = f"https://basescan.org/tx/{tx_hash}"
        item = {
            "type": "taskmarket_task_reward_snapshot",
            "verifier": "taskmarket_task_reward_verifier",
            "verification_run_id": "taskmarket-test-run-001",
            "url": url,
            "observed_at": "2026-12-31T20:00:00.000Z",
            "verified": True,
            "subject": url,
            "platform_id": "taskmarket",
            "task_id": task_id,
            "task_state": "open",
            "claim_state": "open_for_submission",
            "funding_state": "verified_escrowed",
            "reward_amount_minor": 4_625_000,
            "gross_reward_amount_minor": 5_000_000,
            "platform_fee_amount_minor": 375_000,
            "currency": "USDC",
            "minor_unit_scale": 6,
            "asset_kind": "crypto",
            "asset_id": "eip155:8453/erc20:0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
            "network": "BASE",
            "source_urls": [url, explorer],
            "source_sha256": {
                url: "dbd7f57510a04c8d1deeaa1778c39486dde9a73f137d75d921c14a14101d7340",
                explorer: "b" * 64,
            },
            "attestation_hmac_sha256": "5413bb6c8fd4bb2ada85a9bbf7fa784cec8e2ec3bf4740be77639a7f7988795e",
        }
        envelope = TaskRewardEvidenceEnvelope.from_signed_item(
            item, attestation_key=KEY, now=NOW,
        )
        self.assertEqual(envelope.to_signed_item()["platform_id"], "taskmarket")
        self.assertEqual(envelope.to_signed_item()["reward_amount_minor"], 4_625_000)

    def test_tampered_task_or_provider_payload_is_rejected(self):
        task = task_snapshot()
        task["task_state"] = "closed"
        with self.assertRaisesRegex(ValueError, "task_reward_evidence_signature_invalid"):
            TaskRewardEvidenceEnvelope.from_signed_item(task, attestation_key=KEY, now=NOW)
        provider = payout_snapshot()
        provider["fee_amount"] = "0"
        with self.assertRaisesRegex(ValueError, "provider_evidence_signature_invalid"):
            PayoutMethod.from_signed_evidence(provider, attestation_key=KEY, now=NOW)

    def test_unknown_fields_are_rejected_to_prevent_secret_smuggling(self):
        item = payout_snapshot(account_number="do-not-store")
        with self.assertRaisesRegex(ValueError, "provider_evidence_schema_invalid"):
            PayoutMethod.from_signed_evidence(item, attestation_key=KEY, now=NOW)
        task = task_snapshot(private_key="do-not-store")
        with self.assertRaisesRegex(ValueError, "task_reward_evidence_schema_invalid"):
            TaskRewardEvidenceEnvelope.from_signed_item(task, attestation_key=KEY, now=NOW)

    def test_missing_or_weak_attestation_key_is_rejected(self):
        with self.assertRaises(ValueError):
            TaskRewardEvidenceEnvelope.from_signed_item(task_snapshot(), attestation_key=None, now=NOW)
        with self.assertRaises(ValueError):
            PayoutMethod.from_signed_evidence(payout_snapshot(), attestation_key="short", now=NOW)
        with self.assertRaisesRegex(ValueError, "attestation_key_missing_or_weak"):
            self.select([method()], attestation_key=None)

    def test_naive_timestamps_and_invalid_max_age_are_rejected(self):
        item = task_snapshot(observed_at="2026-12-31T19:00:00")
        with self.assertRaisesRegex(ValueError, "task_reward_timestamp_invalid"):
            TaskRewardEvidenceEnvelope.from_signed_item(item, attestation_key=KEY, now=NOW)
        with self.assertRaisesRegex(ValueError, "evidence_max_age_cannot_exceed_24_hours"):
            self.select([method()], evidence_max_age=timedelta(days=2))

    def test_selector_requires_typed_task_evidence_and_valid_method_collection(self):
        with self.assertRaisesRegex(ValueError, "task_reward_evidence_required"):
            select_payout_method([method()], task_reward_evidence={}, payout_country="TN", attestation_key=KEY, now=NOW)
        with self.assertRaisesRegex(ValueError, "methods_must_contain_only_payout_methods"):
            self.select(["not-a-method"])
        with self.assertRaisesRegex(ValueError, "payout_country_invalid"):
            self.select([method()], payout_country="T1")
        with self.assertRaisesRegex(TypeError, "payout_method_requires_signed_evidence_envelope"):
            PayoutMethod("raw-values")

    def test_router_no_longer_accepts_caller_supplied_reward_facts(self):
        parameters = inspect.signature(select_payout_method).parameters
        for forbidden in ("reward_amount", "reward_currency", "reward_asset_id", "reward_network", "platform_id"):
            self.assertNotIn(forbidden, parameters)
        self.assertIn("task_reward_evidence", parameters)

    def test_method_has_no_raw_account_or_secret_fields(self):
        self.assertEqual(set(PayoutMethod.__dataclass_fields__), {"evidence"})
        self.assertEqual(set(PayoutEvidenceEnvelope.__dataclass_fields__), {"signed_item_json"})
        self.assertEqual(set(TaskRewardEvidenceEnvelope.__dataclass_fields__), {"signed_item_json"})
        self.assertNotIn("password", PayoutEvidenceEnvelope.__dataclass_fields__)
        self.assertNotIn("api_key", PayoutEvidenceEnvelope.__dataclass_fields__)
        self.assertNotIn("wallet_private_key", TaskRewardEvidenceEnvelope.__dataclass_fields__)


if __name__ == "__main__":
    unittest.main()
