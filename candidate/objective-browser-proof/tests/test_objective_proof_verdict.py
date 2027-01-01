import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "objective_browser_proof.py"
spec = importlib.util.spec_from_file_location("objective_browser_proof_verdict", SCRIPT)
proof = importlib.util.module_from_spec(spec)
spec.loader.exec_module(proof)


class ProofVerdictTests(unittest.TestCase):
    def test_technical_completion_without_verified_task_is_not_verified(self):
        report = {"technical_status": "COMPLETED"}
        self.assertEqual(proof.finalize_proof_status(report), 0)
        self.assertEqual(report["status"], "NOT_VERIFIED")

    def test_only_explicit_mission_acceptance_can_report_pass(self):
        report = {"mission_acceptance": "PASS"}
        self.assertEqual(proof.finalize_proof_status(report), 0)
        self.assertEqual(report["status"], "PASS")

    def test_platform_page_without_task_specific_facts_never_passes(self):
        verdict = proof.determine_mission_acceptance(
            {"classification": "PLATFORM_PAGE_ONLY"}, {}
        )
        self.assertEqual(verdict, "NOT_VERIFIED")

    def test_verified_mission_requires_all_task_specific_primary_facts(self):
        facts = {
            field: {"status": "VERIFIED", "value": True if field == "availability" else "verified"}
            for field in proof.REQUIRED_VERIFIED_TASK_FIELDS
        }
        facts["net_economics"]["value"] = "1.00"
        self.assertEqual(
            proof.determine_mission_acceptance(
                {"classification": "VERIFIED_OPEN_TASK"}, facts
            ),
            "PASS",
        )
        del facts["fees"]
        self.assertEqual(
            proof.determine_mission_acceptance(
                {"classification": "VERIFIED_OPEN_TASK"}, facts
            ),
            "NOT_VERIFIED",
        )


if __name__ == "__main__":
    unittest.main()
