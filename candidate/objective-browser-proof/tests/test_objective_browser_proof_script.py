import ast
import importlib.util
import unittest
from pathlib import Path


class LiveBrowserProofScriptTests(unittest.TestCase):
    def test_proof_declares_the_report_artifact_capability(self):
        script = Path(__file__).resolve().parents[1] / "scripts" / "objective_browser_proof.py"
        spec = importlib.util.spec_from_file_location("objective_browser_proof", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertIn("artifact_output", module.PROOF_CAPABILITIES)

    def test_platform_page_does_not_count_as_open_opportunity(self):
        script = Path(__file__).resolve().parents[1] / "scripts" / "objective_browser_proof.py"
        spec = importlib.util.spec_from_file_location("objective_browser_proof", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        result = module.classify_live_opportunity_page({
            "title": "Microtask platform homepage",
            "text": "Join the platform and browse microtasks after sign in.",
        })
        self.assertEqual(result["classification"], "PLATFORM_PAGE_ONLY")
        self.assertEqual(result["availability"], "UNKNOWN")
        self.assertFalse(result["qualification_ready"])

    def test_task_listing_signal_still_requires_verification(self):
        script = Path(__file__).resolve().parents[1] / "scripts" / "objective_browser_proof.py"
        spec = importlib.util.spec_from_file_location("objective_browser_proof", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        result = module.classify_live_opportunity_page({
            "title": "Open tasks",
            "text": "Task board: available tasks, available now, reward: $1, task id 123",
        })
        self.assertEqual(result["classification"], "POTENTIAL_LISTING_UNVERIFIED")
        self.assertEqual(result["availability"], "UNKNOWN")
        self.assertTrue(result["task_id_detected"])
        self.assertTrue(result["reward_amount_detected"])
        self.assertTrue(result["open_status_detected"])
        self.assertFalse(result["qualification_ready"])

    def test_task_listing_words_without_task_specific_record_remain_homepage(self):
        script = Path(__file__).resolve().parents[1] / "scripts" / "objective_browser_proof.py"
        spec = importlib.util.spec_from_file_location("objective_browser_proof", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        result = module.classify_live_opportunity_page({
            "title": "Browse available tasks",
            "text": "Join the platform. Tasks are available to registered users.",
        })
        self.assertEqual(result["classification"], "PLATFORM_PAGE_ONLY")
        self.assertFalse(result["task_id_detected"])
        self.assertFalse(result["reward_amount_detected"])

    def test_mission_acceptance_is_not_verified_without_primary_source_facts(self):
        script = Path(__file__).resolve().parents[1] / "scripts" / "objective_browser_proof.py"
        spec = importlib.util.spec_from_file_location("objective_browser_proof", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        page = {"classification": "POTENTIAL_LISTING_UNVERIFIED"}
        self.assertEqual(module.determine_mission_acceptance(page, {}), "NOT_VERIFIED")

    def test_mission_acceptance_requires_all_verified_economic_and_eligibility_fields(self):
        script = Path(__file__).resolve().parents[1] / "scripts" / "objective_browser_proof.py"
        spec = importlib.util.spec_from_file_location("objective_browser_proof", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fields = {
            "task_id": "task-123",
            "availability": True,
            "reward": "10 USD",
            "requirements": "Python and English",
            "payout_method": "PayPal",
            "fees": "1 USD",
            "net_economics": 9,
        }
        verified = {key: {"status": "VERIFIED", "value": value} for key, value in fields.items()}
        self.assertEqual(module.determine_mission_acceptance(
            {"classification": "VERIFIED_OPEN_TASK"}, verified), "PASS")
        verified["country_eligibility"] = {"status": "VERIFIED", "value": False}
        self.assertEqual(module.determine_mission_acceptance(
            {"classification": "VERIFIED_OPEN_TASK"}, verified,
            actor_country_context_supplied=True), "NOT_VERIFIED")
        self.assertEqual(module.determine_mission_acceptance(
            {"classification": "VERIFIED_OPEN_TASK"}, {
                key: value for key, value in verified.items() if key != "country_eligibility"
            }), "PASS")

    def test_nonpositive_net_economics_never_passes(self):
        script = Path(__file__).resolve().parents[1] / "scripts" / "objective_browser_proof.py"
        spec = importlib.util.spec_from_file_location("objective_browser_proof", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fields = {
            "task_id": "task-123", "availability": True, "reward": "10 USD",
            "requirements": "Python",
            "payout_method": "USDT", "fees": "10 USD", "net_economics": 0,
        }
        verified = {key: {"status": "VERIFIED", "value": value} for key, value in fields.items()}
        self.assertEqual(module.determine_mission_acceptance(
            {"classification": "VERIFIED_OPEN_TASK"}, verified), "NOT_VERIFIED")

    def test_closed_task_never_passes_even_with_other_verified_fields(self):
        script = Path(__file__).resolve().parents[1] / "scripts" / "objective_browser_proof.py"
        spec = importlib.util.spec_from_file_location("objective_browser_proof", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fields = {
            "task_id": "task-123", "availability": False, "reward": "10 USD",
            "requirements": "Python",
            "payout_method": "USDT", "fees": "1 USD", "net_economics": 9,
        }
        verified = {key: {"status": "VERIFIED", "value": value} for key, value in fields.items()}
        self.assertEqual(module.determine_mission_acceptance(
            {"classification": "VERIFIED_OPEN_TASK"}, verified), "NOT_VERIFIED")

    def test_unverified_mission_completes_technical_proof_without_false_pass(self):
        script = Path(__file__).resolve().parents[1] / "scripts" / "objective_browser_proof.py"
        spec = importlib.util.spec_from_file_location("objective_browser_proof", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        report = {"mission_acceptance": "NOT_VERIFIED", "status": "STARTED"}
        exit_code = module.finalize_proof_status(report)
        self.assertEqual(exit_code, 0)
        self.assertEqual(report["technical_status"], "COMPLETED")
        self.assertEqual(report["status"], "NOT_VERIFIED")

    def test_mission_not_met_never_becomes_overall_pass(self):
        script = Path(__file__).resolve().parents[1] / "scripts" / "objective_browser_proof.py"
        spec = importlib.util.spec_from_file_location("objective_browser_proof", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        report = {"mission_acceptance": "NOT_MET", "status": "STARTED"}
        self.assertEqual(module.finalize_proof_status(report), 0)
        self.assertNotEqual(report["status"], "PASS")
        self.assertEqual(report["status"], "NOT_VERIFIED")

    def test_proof_script_is_syntactically_valid(self):
        script = Path(__file__).resolve().parents[1] / "scripts" / "objective_browser_proof.py"
        ast.parse(script.read_text(encoding="utf-8"), filename=str(script))


if __name__ == "__main__":
    unittest.main()
