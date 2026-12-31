import unittest

from autonomous_bounty_hunter.non_ai_worker import DEFAULT_INVENTORY


class ObjectiveRuntimeInventoryTests(unittest.TestCase):
    def test_current_objective_and_provider_modules_are_in_read_only_inventory(self):
        expected = {
            "objective_runtime": "src/autonomous_bounty_hunter/objective_runtime.py",
            "objective_runtime_tests": "tests/test_objective_runtime.py",
            "objective_planner": "src/autonomous_bounty_hunter/objective_planner.py",
            "objective_planner_tests": "tests/test_objective_planner.py",
            "skill_registry": "src/autonomous_bounty_hunter/skill_registry.py",
            "skill_registry_tests": "tests/test_skill_registry.py",
            "objective_browser_worker": "src/autonomous_bounty_hunter/objective_browser_worker.py",
            "objective_browser_worker_tests": "tests/test_objective_browser_worker.py",
            "open_task_verifier": "src/autonomous_bounty_hunter/open_task_verifier.py",
            "open_task_verifier_tests": "tests/test_open_task_verifier.py",
            "public_web_browser": "src/autonomous_bounty_hunter/public_web_browser.py",
            "public_web_browser_tests": "tests/test_public_web_browser.py",
            "opportunity_candidate_pipeline": "src/autonomous_bounty_hunter/opportunity_candidate_pipeline.py",
            "opportunity_candidate_pipeline_tests": "tests/test_opportunity_candidate_pipeline.py",
            "qualification_clue_extractor": "src/autonomous_bounty_hunter/qualification_clue_extractor.py",
            "qualification_clue_extractor_tests": "tests/test_qualification_clue_extractor.py",
            "blocker_recovery": "src/autonomous_bounty_hunter/blocker_recovery.py",
            "blocker_recovery_tests": "tests/test_blocker_recovery.py",
            "opportunity_qualification": "src/autonomous_bounty_hunter/opportunity_qualification.py",
            "opportunity_qualification_tests": "tests/test_opportunity_qualification.py",
            "provider_ui_bridge": "src/autonomous_bounty_hunter/web_session_provider.py",
            "provider_ui_bridge_tests": "tests/test_web_session_provider.py",
            "objective_runtime_foundation_docs": "docs/OBJECTIVE_RUNTIME_FOUNDATION.md",
        }
        for key, path in expected.items():
            with self.subTest(key=key):
                self.assertEqual(DEFAULT_INVENTORY.get(key), path)


if __name__ == "__main__":
    unittest.main()
