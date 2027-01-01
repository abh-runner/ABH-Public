"""Tests for signed marketplace reward and receiving-provider evidence."""
import hashlib
import hmac
import json
import unittest
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from autonomous_bounty_hunter.payout_routing import PayoutEvidenceEnvelope, PayoutMethod, select_payout_method
from autonomous_bounty_hunter.reward_evidence import RewardEvidenceEnvelope, reward_evidence_rejection_reason

KEY = "payout-router-snapshot-test-key-material-at-least-32-bytes"
NOW = datetime(2027, 1, 1, 2, 0, tzinfo=timezone.utc)
BASE_USDC = "eip155:8453/erc20:0x1111111111111111111111111111111111111111"


def sign(item):
    unsigned = {key: value for key, value in item.items() if key != "attestation_hmac_sha256"}
    payload = json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return {**unsigned, "attestation_hmac_sha256": hmac.new(KEY.encode(), payload, hashlib.sha256).hexdigest()}


def reward(**overrides):
    item = {
        "type": "marketplace_reward_evidence",
        "verifier": "marketplace_reward_evidence_verifier",
        "verification_run_id": "reward-run-001",
        "subject": "marketplace-reward:taskmarket:task-123",
        "platform_id": "taskmarket",
        "canonical_task_id": "task-123",
        "task_state": "open",
        "reward_funded": True,
        "reward_amount": "20",
        "reward_currency": "USD",
        "asset_kind": "fiat",
        "asset_id": "USD",
        "network": None,
        "source_urls": ["https://market.example/tasks/task-123"],
        "source_sha256": "a" * 64,
        "observed_at": (NOW - timedelta(minutes=10)).isoformat().replace("+00:00", "Z"),
    }
    item.update(overrides)
    if item["asset_kind"] == "fiat" and "reward_currency" in overrides and "asset_id" not in overrides:
        item["asset_id"] = item["reward_currency"]
    return sign(item)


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
        "observed_at": (NOW - timedelta(minutes=10)).isoformat().replace("+00:00", "Z"),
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
        "asset_id": BASE_USDC if provider == "binance" else "USD",
        "minimum_payout": "1",
        "fee_amount": "0.50",
        "accepted_networks": ["BASE"] if provider == "binance" else [],
        "provider_source_urls": provider_urls,
        "platform_source_urls": ["https://market.example/payouts"],
        "source_sha256": "b" * 64,
    }
    item.update(overrides)
    item["subject"] = f"payout-method:{item['platform_id']}:{item['provider']}:{item['account_alias']}:{item['payout_country']}"
    if "url" not in overrides:
        item["url"] = item["provider_source_urls"][0]
    return sign(item)


def method(provider="paypal", **overrides):
    return PayoutMethod.from_signed_evidence(snapshot(provider, **overrides), attestation_key=KEY, now=NOW)


def envelope(item):
    return RewardEvidenceEnvelope.from_signed_item(item, attestation_key=KEY, now=NOW)


class PayoutRoutingTests(unittest.TestCase):
    def select(self, methods, **overrides):
        values = {
            "reward_evidence": envelope(reward()),
            "canonical_task_id": "task-123",
            "payout_country": "TN",
            "platform_id": "taskmarket",
            "attestation_key": KEY,
            "now": NOW,
        }
        values.update(overrides)
        return select_payout_method(methods, **values)

    def test_selects_lowest_fee_from_signed_reward_and_provider_evidence(self):
        result = self.select([method("paypal", fee_amount="1"), method("payoneer", fee_amount="0.25")])
        self.assertEqual(result.method.provider, "payoneer")

    def test_reward_amount_currency_asset_and_network_are_not_raw_selector_arguments(self):
        with self.assertRaises(TypeError):
            select_payout_method(
                [method()], reward_amount=Decimal("20"), reward_currency="USD",
                reward_asset_id="USD", payout_country="TN", platform_id="taskmarket",
                attestation_key=KEY, now=NOW,
            )

    def test_signed_reward_amount_drives_minimum_and_fee_check(self):
        low = envelope(reward(reward_amount="1"))
        result = self.select([method(minimum_payout="2")], reward_evidence=low)
        self.assertIsNone(result.method)
        self.assertIn("net_reward_below_provider_minimum", result.reason_codes)

    def test_closed_task_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "reward_task_not_open"):
            envelope(reward(task_state="closed"))

    def test_unfunded_task_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "reward_not_verified_funded"):
            envelope(reward(reward_funded=False))

    def test_reward_task_and_platform_are_bound_to_selector_context(self):
        result = self.select([method()], canonical_task_id="task-other")
        self.assertIsNone(result.method)
        self.assertIn("reward_evidence_task_mismatch", result.reason_codes)
        result = self.select([method()], platform_id="algora")
        self.assertIsNone(result.method)
        self.assertIn("reward_evidence_platform_mismatch", result.reason_codes)

    def test_reward_evidence_subject_must_bind_platform_and_task(self):
        with self.assertRaisesRegex(ValueError, "reward_evidence_subject_mismatch"):
            envelope(reward(subject="marketplace-reward:taskmarket:other-task"))

    def test_reward_evidence_signature_tampering_fails_closed(self):
        item = reward()
        item["reward_amount"] = "200"
        forged = RewardEvidenceEnvelope(json.dumps(item))
        result = self.select([method()], reward_evidence=forged)
        self.assertIsNone(result.method)
        self.assertIn("reward_evidence_signature_invalid", result.reason_codes)

    def test_reward_evidence_unknown_fields_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "reward_evidence_schema_invalid"):
            envelope(reward(account_number="must-not-be-stored"))

    def test_reward_evidence_source_digest_and_https_sources_are_required(self):
        with self.assertRaisesRegex(ValueError, "reward_evidence_source_digest_invalid"):
            envelope(reward(source_sha256="bad"))
        with self.assertRaisesRegex(ValueError, "reward_evidence_sources_invalid"):
            envelope(reward(source_urls=["http://market.example/task"]))

    def test_stale_and_future_reward_evidence_are_rejected(self):
        stale = reward(observed_at=(NOW - timedelta(days=2)).isoformat())
        with self.assertRaisesRegex(ValueError, "reward_evidence_stale_or_future_dated"):
            envelope(stale)
        with self.assertRaisesRegex(ValueError, "reward_evidence_stale_or_future_dated"):
            envelope(reward(observed_at=(NOW + timedelta(minutes=2)).isoformat()))

    def test_crypto_reward_requires_exact_caip19_asset_and_network(self):
        item = reward(
            reward_currency="USDC", asset_kind="crypto", asset_id=BASE_USDC, network="BASE",
        )
        candidate = method("binance", accepted_currencies=["USDC"], terms_currency="USDC")
        result = self.select([candidate], reward_evidence=envelope(item))
        self.assertEqual(result.method.provider, "binance")
        with self.assertRaisesRegex(ValueError, "reward_evidence_asset_network_mismatch"):
            envelope(reward(
                reward_currency="USDC", asset_kind="crypto", asset_id=BASE_USDC, network="ETHEREUM",
            ))

    def test_crypto_asset_chain_id_must_match_network(self):
        with self.assertRaisesRegex(ValueError, "reward_evidence_asset_network_mismatch"):
            envelope(reward(
                reward_currency="USDC", asset_kind="crypto",
                asset_id="eip155:1/erc20:0x1111111111111111111111111111111111111111",
                network="BASE",
            ))

    def test_fiat_reward_cannot_claim_a_chain_or_crypto_provider(self):
        with self.assertRaisesRegex(ValueError, "reward_evidence_fiat_asset_mismatch"):
            envelope(reward(network="BASE"))
        crypto_method = method("binance", accepted_currencies=["USD"], terms_currency="USD")
        result = self.select([crypto_method])
        self.assertIsNone(result.method)
        self.assertIn("reward_asset_not_exactly_verified", result.reason_codes)

    def test_provider_support_and_account_readiness_remain_required(self):
        for changes, expected in (
            ({"platform_supported": False}, "provider_not_supported_by_platform"),
            ({"country_supported": False}, "country_support_not_verified"),
            ({"account_ready": False}, "receiving_account_not_verified_ready"),
            ({"account_owner_verified": False}, "receiving_account_owner_not_verified"),
        ):
            result = self.select([method(**changes)])
            self.assertIsNone(result.method)
            self.assertIn(expected, result.reason_codes)

    def test_provider_evidence_tampering_is_rejected(self):
        item = snapshot()
        item["fee_amount"] = "0"
        result = self.select([PayoutMethod(PayoutEvidenceEnvelope(json.dumps(item)))])
        self.assertIsNone(result.method)
        self.assertIn("provider_evidence_signature_invalid", result.reason_codes)

    def test_provider_evidence_platform_and_country_are_bound(self):
        result = self.select([method()], platform_id="algora")
        self.assertIn("reward_evidence_platform_mismatch", result.reason_codes)
        result = self.select([method()], payout_country="US")
        self.assertIn("payout_country_mismatch", result.reason_codes)

    def test_provider_fee_currency_and_minimum_are_exact(self):
        candidate = method(accepted_currencies=["USD", "EUR"], terms_currency="USD", minimum_payout="10", fee_amount="1")
        result = self.select([candidate], reward_evidence=envelope(reward(reward_amount="10", reward_currency="EUR")))
        self.assertIsNone(result.method)
        self.assertIn("payout_terms_currency_mismatch", result.reason_codes)

    def test_missing_or_weak_key_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "attestation_key_missing_or_weak"):
            RewardEvidenceEnvelope.from_signed_item(reward(), attestation_key="short", now=NOW)
        with self.assertRaisesRegex(ValueError, "attestation_key_missing_or_weak"):
            self.select([], attestation_key="short")

    def test_malformed_reward_envelope_and_selector_arguments_fail_closed(self):
        with self.assertRaisesRegex(ValueError, "signed_reward_evidence_required"):
            self.select([method()], reward_evidence={"raw": "values"})
        with self.assertRaisesRegex(ValueError, "canonical_task_id_required"):
            self.select([method()], canonical_task_id="")
        with self.assertRaisesRegex(ValueError, "methods_must_contain_only_payout_methods"):
            self.select(["not-a-method"])

    def test_naive_time_and_invalid_max_age_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "now_must_be_timezone_aware"):
            RewardEvidenceEnvelope.from_signed_item(reward(), attestation_key=KEY, now=datetime(2027, 1, 1))
        with self.assertRaisesRegex(ValueError, "evidence_max_age_invalid"):
            RewardEvidenceEnvelope.from_signed_item(reward(), attestation_key=KEY, now=NOW, evidence_max_age=timedelta(0))


    def test_provider_snapshot_stale_and_future_timestamps_are_rejected(self):
        stale = snapshot(observed_at=(NOW - timedelta(days=2)).isoformat())
        result = self.select([PayoutMethod(PayoutEvidenceEnvelope(json.dumps(stale)))])
        self.assertIn("provider_evidence_stale_or_future_dated", result.reason_codes)
        future = snapshot(observed_at=(NOW + timedelta(minutes=2)).isoformat())
        result = self.select([PayoutMethod(PayoutEvidenceEnvelope(json.dumps(future)))])
        self.assertIn("provider_evidence_stale_or_future_dated", result.reason_codes)

    def test_provider_asset_contract_and_chain_are_exact(self):
        candidate = method("binance", accepted_currencies=["USDC"], terms_currency="USDC")
        wrong_contract = "eip155:8453/erc20:0x2222222222222222222222222222222222222222"
        crypto_reward = envelope(reward(
            reward_currency="USDC", asset_kind="crypto", asset_id=wrong_contract, network="BASE",
        ))
        result = self.select([candidate], reward_evidence=crypto_reward)
        self.assertIsNone(result.method)
        self.assertIn("reward_asset_not_exactly_verified", result.reason_codes)
        wrong_chain = "eip155:1/erc20:0x1111111111111111111111111111111111111111"
        with self.assertRaisesRegex(ValueError, "provider_evidence_asset_network_mismatch"):
            PayoutMethod.from_signed_evidence(
                snapshot("binance", asset_id=wrong_chain), attestation_key=KEY, now=NOW,
            )

    def test_provider_source_hosts_platform_urls_and_primary_url_are_checked(self):
        with self.assertRaisesRegex(ValueError, "provider_source_url_host_rejected"):
            PayoutMethod.from_signed_evidence(
                snapshot("paypal", provider_source_urls=["https://www.binance.com/en/support"]),
                attestation_key=KEY, now=NOW,
            )
        with self.assertRaisesRegex(ValueError, "platform_source_url_invalid"):
            PayoutMethod.from_signed_evidence(
                snapshot(platform_source_urls=["http://market.example/payouts"]),
                attestation_key=KEY, now=NOW,
            )
        with self.assertRaisesRegex(ValueError, "provider_evidence_primary_source_invalid"):
            PayoutMethod.from_signed_evidence(
                snapshot(url="https://developer.paypal.com/other"),
                attestation_key=KEY, now=NOW,
            )

    def test_provider_unknown_fields_and_subject_tampering_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "provider_evidence_schema_invalid"):
            PayoutMethod.from_signed_evidence(
                snapshot(account_number="never-store"), attestation_key=KEY, now=NOW,
            )
        item = snapshot()
        item["account_alias"] = "paypal-secondary"
        with self.assertRaisesRegex(ValueError, "provider_evidence_subject_mismatch"):
            PayoutMethod.from_signed_evidence(item, attestation_key=KEY, now=NOW)

    def test_provider_identity_signature_and_key_are_checked(self):
        item = snapshot()
        item["verifier"] = "untrusted_verifier"
        with self.assertRaisesRegex(ValueError, "provider_evidence_identity_invalid"):
            PayoutMethod.from_signed_evidence(item, attestation_key=KEY, now=NOW)
        item = snapshot()
        item["attestation_hmac_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "provider_evidence_signature_invalid"):
            PayoutMethod.from_signed_evidence(item, attestation_key=KEY, now=NOW)
        with self.assertRaises(ValueError):
            PayoutMethod.from_signed_evidence(snapshot(), attestation_key="short", now=NOW)

    def test_fiat_provider_does_not_implicitly_convert_crypto_reward(self):
        crypto_reward = envelope(reward(
            reward_currency="USDC", asset_kind="crypto", asset_id=BASE_USDC, network="BASE",
        ))
        fiat_candidate = method(
            "paypal", accepted_currencies=["USDC"], terms_currency="USDC", asset_id="USDC",
        )
        result = self.select([fiat_candidate], reward_evidence=crypto_reward)
        self.assertIsNone(result.method)
        self.assertIn("reward_asset_not_exactly_verified", result.reason_codes)

    def test_provider_selector_validates_country_platform_and_method_type(self):
        with self.assertRaises(ValueError):
            self.select([method()], payout_country="T1")
        with self.assertRaises(ValueError):
            self.select([method()], platform_id="Task Market")
        with self.assertRaisesRegex(TypeError, "payout_method_requires_signed_evidence_envelope"):
            PayoutMethod("raw-values")

    def test_method_wrapper_contains_no_account_or_secret_material(self):
        self.assertEqual(set(PayoutMethod.__dataclass_fields__), {"evidence"})
        self.assertEqual(set(PayoutEvidenceEnvelope.__dataclass_fields__), {"signed_item_json"})
        self.assertNotIn("password", PayoutEvidenceEnvelope.__dataclass_fields__)
        self.assertNotIn("api_key", PayoutEvidenceEnvelope.__dataclass_fields__)
        self.assertNotIn("wallet_private_key", PayoutEvidenceEnvelope.__dataclass_fields__)



    def test_reward_rejection_helper_enforces_its_own_age_policy(self):
        item = reward()
        self.assertEqual(
            reward_evidence_rejection_reason(
                item, KEY, now=NOW, evidence_max_age=timedelta(days=2),
            ),
            "reward_evidence_age_policy_invalid",
        )
        self.assertEqual(
            reward_evidence_rejection_reason(item, KEY, now=datetime(2027, 1, 1)),
            "reward_evidence_timestamp_invalid",
        )



if __name__ == "__main__":
    unittest.main()
