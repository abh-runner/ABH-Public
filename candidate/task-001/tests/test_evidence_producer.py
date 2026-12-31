import unittest
import json
from types import SimpleNamespace
from datetime import datetime, timezone

from evidence_producer import build_signed_clawlancer_bundle, build_signed_taskmarket_bundle, run_evidence_batch
from intake_evidence_verifier import validate_evidence_bundle

KEY = "k" * 32
NOW = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)
URL = "https://clawlancer.ai/listings/abc123"
API = "https://clawlancer.ai/api/listings"


class EvidenceProducerTests(unittest.TestCase):
    def listing(self, **overrides):
        value = {"id": "abc123", "status": "active", "is_active": True, "listing_type": "BOUNTY", "price_usdc": 15000000, "currency": "USDC", "is_negotiable": False}
        value.update(overrides)
        return value

    def build(self, listing=None, **kwargs):
        return build_signed_clawlancer_bundle(
            listing or self.listing(), http_status=200, api_url=API,
            listing_id="abc123", canonical_url=URL, signing_key=KEY,
            observed_at=NOW, run_id="test-run", **kwargs,
        )

    def test_signed_reward_item_validates_and_subject_is_canonical_url(self):
        bundle = self.build()
        result = validate_evidence_bundle(bundle, expected_subject=URL,
                                         now=NOW, attestation_key=KEY)
        self.assertTrue(result["reward_verified"])
        self.assertEqual(result["reward"]["amount_minor"], 15000000)
        self.assertEqual(result["verified_gates"], [])
        self.assertEqual(bundle["items"][0]["subject"], URL)

    def test_bundle_does_not_claim_funding_or_other_gates(self):
        bundle = self.build()
        result = validate_evidence_bundle(bundle, expected_subject=URL,
                                         now=NOW, attestation_key=KEY)
        for gate in ("canonical_verified", "funding_verified",
                     "payout_route_verified", "platform_policy_allowed",
                     "scope_clear", "acceptance_criteria_clear",
                     "capability_match", "independent_qa_available"):
            self.assertFalse(result["facts"][gate], gate)

    def test_wrong_listing_identity_emits_no_signed_reward(self):
        bundle = self.build(self.listing(id="different"))
        result = validate_evidence_bundle(bundle, expected_subject=URL,
                                         now=NOW, attestation_key=KEY)
        self.assertFalse(result["reward_verified"])
        self.assertEqual(bundle["items"], [])

    def test_closed_listing_emits_no_reward_proof(self):
        bundle = self.build(self.listing(status="closed"))
        result = validate_evidence_bundle(bundle, expected_subject=URL,
                                         now=NOW, attestation_key=KEY)
        self.assertFalse(result["reward_verified"])

    def test_invalid_key_rejected(self):
        with self.assertRaises(ValueError):
            build_signed_clawlancer_bundle(
                self.listing(), http_status=200, api_url=API,
                listing_id="abc123", canonical_url=URL, signing_key="weak",
                observed_at=NOW, run_id="test-run",
            )


class TaskmarketEvidenceProducerTests(unittest.TestCase):
    TASK_ID = "0x" + "a" * 64
    API_URL = "https://api.taskmarket.dev/api/tasks/" + TASK_ID
    CANONICAL_URL = "https://taskmarket.dev/tasks/" + TASK_ID

    def task(self, **overrides):
        value = {
            "id": self.TASK_ID, "chainId": 8453, "reward": "5000000",
            "status": "open", "phase": "active", "mode": "bounty",
            "taskVisibility": "public", "hasAccessPassword": False,
            "stakeRequired": False, "submissionWindowOpen": True,
            "expiryTime": "2026-12-30T12:00:00Z",
        }
        value.update(overrides)
        return value

    def build(self, payload=None, **kwargs):
        return build_signed_taskmarket_bundle(
            payload or self.task(), http_status=200, api_url=self.API_URL,
            task_id=self.TASK_ID, canonical_url=self.CANONICAL_URL, signing_key=KEY,
            observed_at=NOW, run_id="taskmarket-test-run", **kwargs,
        )

    def test_exact_live_task_reward_is_signed_and_validated(self):
        bundle = self.build()
        result = validate_evidence_bundle(bundle, expected_subject=self.CANONICAL_URL,
                                         now=NOW, attestation_key=KEY)
        self.assertTrue(result["reward_verified"])
        self.assertEqual(result["reward"], {
            "amount_minor": 5000000, "currency": "USDC",
            "minor_unit_scale": 6, "chain_id": 8453, "source_listing_id": self.TASK_ID,
        })
        self.assertEqual(result["verified_gates"], [])

    def test_reward_does_not_claim_funding_or_payout(self):
        result = validate_evidence_bundle(self.build(), expected_subject=self.CANONICAL_URL,
                                         now=NOW, attestation_key=KEY)
        self.assertFalse(result["facts"]["funding_verified"])
        self.assertFalse(result["facts"]["payout_route_verified"])

    def test_tempo_open_task_reward_is_signed_as_ousd_without_funding_claim(self):
        tempo_id = "0x" + "c" * 64
        tempo_url = "https://api.taskmarket.dev/api/tasks/" + tempo_id
        tempo_canonical_url = "https://taskmarket.dev/tasks/" + tempo_id
        task = self.task(id=tempo_id, chainId=4217, reward="240000")
        bundle = build_signed_taskmarket_bundle(
            task, http_status=200, api_url=tempo_url, task_id=tempo_id,
            canonical_url=tempo_canonical_url, signing_key=KEY, observed_at=NOW,
            run_id="tempo-taskmarket-test",
        )
        result = validate_evidence_bundle(
            bundle, expected_subject=tempo_canonical_url, now=NOW, attestation_key=KEY,
        )
        self.assertTrue(result["reward_verified"])
        self.assertEqual(result["reward"]["amount_minor"], 240000)
        self.assertEqual(result["reward"]["currency"], "OUSD")
        self.assertEqual(result["reward"]["chain_id"], 4217)
        self.assertFalse(result["facts"]["funding_verified"])
        self.assertFalse(result["facts"]["payout_route_verified"])

    def test_tempo_testnet_is_not_accepted_as_production_reward_evidence(self):
        task = self.task(chainId=42431)
        bundle = self.build(task)
        result = validate_evidence_bundle(
            bundle, expected_subject=self.CANONICAL_URL, now=NOW, attestation_key=KEY,
        )
        self.assertFalse(result["reward_verified"])

    def test_wrong_identity_closed_or_expired_task_emits_no_proof(self):
        for changed in (
            {"id": "0x" + "b" * 64}, {"status": "closed"},
            {"expiryTime": "2026-11-01T00:00:00Z"},
        ):
            bundle = self.build(self.task(**changed))
            self.assertFalse(validate_evidence_bundle(
                bundle, expected_subject=self.CANONICAL_URL, now=NOW,
                attestation_key=KEY)["reward_verified"])

    def test_live_task_failure_reports_specific_safe_gate_reasons(self):
        task = self.task(status="closed", phase="awaiting_settlement", reward="0")
        bundle = self.build(task)
        self.assertEqual(bundle["items"], [])
        self.assertIsNone(bundle["reward"])
        self.assertIn("taskmarket_status_not_open", bundle["issues"])
        self.assertIn("taskmarket_phase_not_active", bundle["issues"])
        self.assertIn("taskmarket_reward_invalid", bundle["issues"])
        self.assertNotIn("taskmarket_live_identity_status_reward_or_expiry_invalid", bundle["issues"])

    def test_stake_private_task_and_wrong_endpoint_emit_no_proof(self):
        for changed in ({"stakeRequired": True}, {"taskVisibility": "private"}):
            bundle = self.build(self.task(**changed))
            self.assertFalse(validate_evidence_bundle(
                bundle, expected_subject=self.CANONICAL_URL, now=NOW,
                attestation_key=KEY)["reward_verified"])
        bundle = build_signed_taskmarket_bundle(
            self.task(), http_status=200, api_url="https://api.taskmarket.dev/api/tasks/other",
            task_id=self.TASK_ID, canonical_url=self.CANONICAL_URL, signing_key=KEY,
            observed_at=NOW, run_id="wrong-endpoint",
        )
        self.assertFalse(validate_evidence_bundle(
            bundle, expected_subject=self.CANONICAL_URL, now=NOW,
            attestation_key=KEY)["reward_verified"])

    def test_api_endpoint_is_not_accepted_as_canonical_task_url(self):
        bundle = build_signed_taskmarket_bundle(
            self.task(), http_status=200, api_url=self.API_URL,
            task_id=self.TASK_ID, canonical_url=self.API_URL, signing_key=KEY,
            observed_at=NOW, run_id="wrong-canonical-url",
        )
        self.assertEqual(bundle["items"], [])
        self.assertIn("taskmarket_canonical_url_mismatch", bundle["issues"])

    def test_invalid_reward_and_weak_key_rejected(self):
        bundle = self.build(self.task(reward="1.25"))
        self.assertFalse(validate_evidence_bundle(
            bundle, expected_subject=self.CANONICAL_URL, now=NOW,
            attestation_key=KEY)["reward_verified"])
        with self.assertRaises(ValueError):
            build_signed_taskmarket_bundle(
                self.task(), http_status=200, api_url=self.API_URL,
                task_id=self.TASK_ID, canonical_url=self.CANONICAL_URL, signing_key="weak",
                observed_at=NOW, run_id="weak-key",
            )


if __name__ == "__main__":
    unittest.main()
