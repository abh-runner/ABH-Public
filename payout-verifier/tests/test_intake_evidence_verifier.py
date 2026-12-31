import unittest
from datetime import datetime, timezone
from evidence_attestation import sign_evidence_item
from intake_evidence_verifier import validate_evidence_bundle

NOW = "2026-11-26T20:00:00Z"
URL = "https://github.com/acme/repo/issues/17"


def bundle():
    verifiers = {
        "canonical_open": "github_issue_verifier", "funding_proof": "marketplace_funding_verifier",
        "payout_route": "marketplace_payout_verifier", "platform_policy": "platform_policy_verifier",
        "scope_document": "task_scope_verifier", "acceptance_criteria": "task_scope_verifier",
        "capability_assessment": "abh_capability_verifier", "qa_plan": "abh_qa_verifier",
        "reward_terms": "marketplace_reward_verifier",
    }
    return {
        "items": [{"type": typ, "verifier": verifiers[typ], "verification_run_id": "verify-run-001",
                   "url": URL if typ == "canonical_open" else "https://clawlancer.ai/api/listings", "observed_at": NOW, "verified": True, "subject": URL, **({"amount_minor": 15000, "currency": "USDC", "minor_unit_scale": 2} if typ == "reward_terms" else {})} for typ in verifiers],
        "reward": {"amount_minor": 15000, "currency": "USDC", "minor_unit_scale": 2},
    }


class IntakeEvidenceVerifierTests(unittest.TestCase):
    def test_unimplemented_verifiers_fail_closed(self):
        result = validate_evidence_bundle(bundle())
        self.assertEqual(result["status"], "HOLD")
        self.assertFalse(all(result["facts"].values()))
        self.assertFalse(result["reward_verified"])

    def test_qualification_gates_are_registered_but_unimplemented_verifiers_fail_closed(self):
        result = validate_evidence_bundle(bundle())
        expected = (
            "country_eligibility_verified", "age_eligibility_verified",
            "task_requirements_verified", "kyc_disclosure_verified",
            "minimum_cashout_verified", "reward_accumulation_verified",
        )
        for gate in expected:
            self.assertIn(gate, result["facts"])
            self.assertFalse(result["facts"][gate])
        self.assertEqual(result["status"], "HOLD")

    def test_signed_qualification_claims_without_trusted_verifier_hosts_are_rejected(self):
        key = "test-evidence-signing-key-material-32-bytes"
        observed = datetime.now(timezone.utc)
        subject = "https://clawlancer.ai/task/1"
        items = []
        for evidence_type, verifier in (
            ("country_eligibility", "marketplace_eligibility_verifier"),
            ("age_eligibility", "marketplace_eligibility_verifier"),
            ("task_requirements", "marketplace_terms_verifier"),
            ("kyc_requirement_disclosure", "marketplace_terms_verifier"),
            ("minimum_cashout", "marketplace_payout_verifier"),
            ("reward_accumulation", "marketplace_payout_verifier"),
        ):
            items.append(sign_evidence_item({
                "type": evidence_type, "verifier": verifier,
                "verification_run_id": "qualification-test-run",
                "url": "https://clawlancer.ai/task/1",
                "observed_at": observed.isoformat(), "verified": True,
                "subject": subject,
            }, key))
        result = validate_evidence_bundle(
            {"items": items}, expected_subject=subject,
            now=observed, attestation_key=key,
        )
        self.assertTrue(all(not passed for passed in result["facts"].values()))
        self.assertEqual(result["status"], "HOLD")
        self.assertEqual(result["validated_item_count"], 0)

    def test_signed_task_reward_snapshot_sets_its_gate(self):
        key = "task-reward-evidence-signing-key-material-32-bytes"
        observed = datetime.now(timezone.utc)
        task_id = "0x" + "a" * 64
        subject = f"https://taskmarket.dev/tasks/{task_id}"
        explorer = "https://basescan.org/tx/0x" + "b" * 64
        item = sign_evidence_item({
            "type": "taskmarket_task_reward_snapshot",
            "verifier": "taskmarket_task_reward_verifier",
            "verification_run_id": "task-reward-run-001",
            "url": subject,
            "observed_at": observed.isoformat(),
            "verified": True,
            "subject": subject,
            "platform_id": "taskmarket",
            "task_id": task_id,
            "task_state": "open",
            "claim_state": "open_for_submission",
            "funding_state": "verified_escrowed",
            "reward_amount_minor": 5_000_000,
            "gross_reward_amount_minor": 5_000_000,
            "platform_fee_amount_minor": 0,
            "currency": "USDC",
            "minor_unit_scale": 6,
            "asset_kind": "crypto",
            "asset_id": "eip155:8453/erc20:0x1111111111111111111111111111111111111111",
            "network": "BASE",
            "source_urls": [subject, explorer],
            "source_sha256": {subject: "a" * 64, explorer: "b" * 64},
        }, key)
        result = validate_evidence_bundle(
            {"items": [item]}, expected_subject=subject,
            now=observed, attestation_key=key,
        )
        self.assertTrue(result["facts"]["task_reward_verified"])
        self.assertEqual(result["validated_item_count"], 1)

    def test_task_reward_verifier_cannot_sign_for_an_untrusted_host(self):
        key = "task-reward-evidence-signing-key-material-32-bytes"
        observed = datetime.now(timezone.utc)
        subject = "https://evil.example/task/1"
        item = sign_evidence_item({
            "type": "taskmarket_task_reward_snapshot",
            "verifier": "taskmarket_task_reward_verifier",
            "verification_run_id": "task-reward-run-002",
            "url": subject,
            "observed_at": observed.isoformat(),
            "verified": True,
            "subject": subject,
        }, key)
        result = validate_evidence_bundle(
            {"items": [item]}, expected_subject=subject,
            now=observed, attestation_key=key,
        )
        self.assertFalse(result["facts"]["task_reward_verified"])
        self.assertEqual(result["validated_item_count"], 0)

    def test_missing_bundle_fails_closed(self):
        result = validate_evidence_bundle(None)
        self.assertEqual(result["status"], "HOLD")
        self.assertFalse(any(result["facts"].values()))

    def test_evidence_without_registered_verifier_identity_rejected(self):
        b = bundle()
        del b["items"][0]["verifier"]
        result = validate_evidence_bundle(b)
        self.assertFalse(result["facts"]["canonical_verified"])

    def test_evidence_requires_run_id(self):
        b = bundle()
        del b["items"][1]["verification_run_id"]
        result = validate_evidence_bundle(b)
        self.assertFalse(result["facts"]["funding_verified"])

    def test_claim_without_provenance_does_not_pass(self):
        result = validate_evidence_bundle({"items": [{"type": "funding_proof", "verified": True}]})
        self.assertFalse(result["facts"]["funding_verified"])

    def test_reward_requires_reward_terms_proof(self):
        b = bundle()
        b["items"] = [x for x in b["items"] if x["type"] != "reward_terms"]
        result = validate_evidence_bundle(b)
        self.assertFalse(result["reward_verified"])
        self.assertIsNone(result["reward"])

    def test_reward_and_funding_are_distinct(self):
        b = bundle()
        b["items"] = [x for x in b["items"] if x["type"] != "funding_proof"]
        result = validate_evidence_bundle(b)
        self.assertFalse(result["reward_verified"])
        self.assertFalse(result["facts"]["funding_verified"])

    def test_invalid_url_and_timestamp_rejected(self):
        b = bundle()
        b["items"][0]["url"] = "http://example.org/proof"
        b["items"][1]["observed_at"] = "invalid"
        result = validate_evidence_bundle(b)
        self.assertFalse(result["facts"]["canonical_verified"])
        self.assertFalse(result["facts"]["funding_verified"])

    def test_malformed_asset_code_fails_reward(self):
        b = bundle()
        b["reward"]["currency"] = "BTC TOKEN"
        self.assertFalse(validate_evidence_bundle(b)["reward_verified"])

    def test_signed_unknown_asset_and_eight_decimal_precision_are_preserved(self):
        key = "test-evidence-signing-key-material-32-bytes"
        observed = datetime.fromisoformat(NOW.replace("Z", "+00:00"))
        item = sign_evidence_item({
            "type": "reward_terms",
            "verifier": "marketplace_reward_verifier",
            "verification_run_id": "btc-run-1",
            "url": "https://clawlancer.ai/api/listings/btc-1",
            "observed_at": NOW,
            "verified": True,
            "subject": URL,
            "amount_minor": 123456789,
            "currency": "BTC",
            "minor_unit_scale": 8,
        }, key)
        result = validate_evidence_bundle({
            "items": [item],
            "reward": {"amount_minor": 123456789, "currency": "BTC", "minor_unit_scale": 8},
        }, expected_subject=URL, now=observed, attestation_key=key)
        self.assertTrue(result["reward_verified"])
        self.assertEqual(result["reward"]["currency"], "BTC")
        self.assertEqual(result["reward"]["minor_unit_scale"], 8)
        # Reward terms do not imply funding, escrow, or a verified payout route.
        self.assertFalse(result["facts"]["funding_verified"])
        self.assertFalse(result["facts"]["payout_route_verified"])
        self.assertEqual(result["status"], "HOLD")

    def test_boolean_reward_amount_invalid(self):
        b = bundle()
        b["reward"]["amount_minor"] = True
        self.assertFalse(validate_evidence_bundle(b)["reward_verified"])

    def test_untrusted_hosts_rejected(self):
        b = bundle()
        b["items"][0]["url"] = "https://evil.example/proof"
        self.assertFalse(validate_evidence_bundle(b)["facts"]["canonical_verified"])

    def test_stale_and_future_evidence_rejected(self):
        b = bundle()
        b["items"][0]["observed_at"] = "1970-01-01T00:00:00Z"
        self.assertFalse(validate_evidence_bundle(b)["facts"]["canonical_verified"])
        b = bundle()
        b["items"][0]["observed_at"] = "9999-01-01T00:00:00Z"
        self.assertFalse(validate_evidence_bundle(b)["facts"]["canonical_verified"])

    def test_subject_mismatch_rejects_replayed_proof(self):
        b = bundle()
        result = validate_evidence_bundle(b, expected_subject="https://github.com/acme/repo/issues/99")
        self.assertFalse(result["facts"]["canonical_verified"])
        self.assertFalse(result["reward_verified"])

    def test_missing_subject_rejected(self):
        b = bundle()
        del b["items"][0]["subject"]
        self.assertFalse(validate_evidence_bundle(b)["facts"]["canonical_verified"])

    def test_reward_must_match_reward_evidence(self):
        b = bundle()
        b["reward"]["amount_minor"] = 10**15
        self.assertFalse(validate_evidence_bundle(b)["reward_verified"])
        b = bundle()
        b["reward"]["amount_minor"] = 25000
        self.assertFalse(validate_evidence_bundle(b)["reward_verified"])


if __name__ == "__main__":
    unittest.main()
