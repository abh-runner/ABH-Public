import unittest

from autonomous_bounty_hunter.objective_planner import (
    ObjectivePlanningError,
    compile_objective,
    render_objective_plan,
)


class ObjectivePlannerTests(unittest.TestCase):
    def test_creates_deterministic_plan_and_task_id(self):
        first = compile_objective("Research a legitimate open opportunity")
        second = compile_objective("Research a legitimate open opportunity")
        self.assertEqual(first["task_id"], second["task_id"])
        self.assertEqual(first["steps"], second["steps"])
        self.assertEqual([step["stage"] for step in first["steps"]],
                         ["understand", "discover", "plan", "execute", "verify", "deliver"])
        self.assertFalse(first["execution_enabled"])

    def test_default_acceptance_criteria_are_verifiable(self):
        result = compile_objective("Find and compare options")
        self.assertGreaterEqual(len(result["acceptance_criteria"]), 3)
        self.assertIn("independent verification", result["acceptance_criteria"][-1])

    def test_declared_capabilities_do_not_enable_execution(self):
        result = compile_objective(
            "Research and report",
            available_capabilities=["objective_planner", "research", "verification", "task_execution", "artifact_output"],
        )
        execute = next(step for step in result["steps"] if step["stage"] == "execute")
        self.assertEqual(execute["status"], "BLOCKED")
        self.assertFalse(result["execution_enabled"])
        self.assertFalse(result["external_actions_enabled"])
        self.assertEqual(result["capability_assessment"],
                         "Input declarations only; capability availability is not independently tested.")

    def test_public_browser_capabilities_satisfy_research_step(self):
        result = compile_objective("Search public websites",
            available_capabilities=["objective_planner", "public_web_search", "public_web_read", "verification"])
        discover = next(step for step in result["steps"] if step["stage"] == "discover")
        self.assertTrue(discover["capability_available"])
        self.assertNotIn("research_or_browser_read", result["missing_capabilities"])

    def test_missing_capability_is_explicit(self):
        result = compile_objective("Explore a public topic")
        self.assertIn("research_or_browser_read", result["missing_capabilities"])
        discover = next(step for step in result["steps"] if step["stage"] == "discover")
        self.assertEqual(discover["status"], "BLOCKED")
        self.assertEqual(discover["blocker"], "required_capability_missing")

    def test_missing_artifact_output_is_explicit_and_blocks_delivery(self):
        result = compile_objective(
            "Research and report",
            available_capabilities=[
                "objective_planner", "public_web_search", "public_web_read", "verification"
            ],
        )
        self.assertIn("artifact_output", result["missing_capabilities"])
        deliver = next(step for step in result["steps"] if step["stage"] == "deliver")
        self.assertFalse(deliver["capability_available"])
        self.assertEqual(deliver["status"], "BLOCKED")
        self.assertEqual(result["status"], "PLANNED_WITH_BLOCKERS")

    def test_artifact_output_capability_unblocks_delivery_only(self):
        result = compile_objective(
            "Research and report",
            available_capabilities=[
                "objective_planner", "public_web_search", "public_web_read",
                "verification", "artifact_output", "task_execution",
            ],
        )
        deliver = next(step for step in result["steps"] if step["stage"] == "deliver")
        execute = next(step for step in result["steps"] if step["stage"] == "execute")
        self.assertTrue(deliver["capability_available"])
        self.assertEqual(deliver["status"], "READY")
        self.assertEqual(execute["status"], "BLOCKED")
        self.assertFalse(result["execution_enabled"])

    def test_sensitive_action_creates_owner_gate(self):
        result = compile_objective("Apply to this opportunity and submit the proposal")
        self.assertEqual(result["approval_gates"][0]["gate"], "owner_approval")
        self.assertFalse(result["approval_gates"][0]["approved"])
        execute = next(step for step in result["steps"] if step["stage"] == "execute")
        self.assertEqual(execute["blocker"], "owner_approval_required")

    def test_deterministic_id_does_not_include_plain_objective(self):
        result = compile_objective("Objective with private context")
        self.assertNotIn("Objective with private context", result["task_id"])

    def test_objective_empty_or_too_long_rejected(self):
        with self.assertRaises(ObjectivePlanningError):
            compile_objective(" ")
        with self.assertRaises(ObjectivePlanningError):
            compile_objective("x" * 2001)

    def test_budget_and_step_bounds_rejected(self):
        with self.assertRaises(ObjectivePlanningError):
            compile_objective("x", budget_seconds=0)
        with self.assertRaises(ObjectivePlanningError):
            compile_objective("x", budget_seconds=True)
        with self.assertRaises(ObjectivePlanningError):
            compile_objective("x", max_steps=2)
        with self.assertRaises(ObjectivePlanningError):
            compile_objective("x", max_steps=9)

    def test_criteria_and_capability_limits_rejected(self):
        with self.assertRaises(ObjectivePlanningError):
            compile_objective("x", acceptance_criteria=["c"] * 21)
        with self.assertRaises(ObjectivePlanningError):
            compile_objective("x", available_capabilities=["c"] * 51)

    def test_markdown_renderer_escapes_htmlish_objective(self):
        plan = compile_objective("Research <script>alert(1)</script>")
        rendered = render_objective_plan(plan)
        self.assertNotIn("<script>", rendered)
        self.assertIn("&lt;script&gt;", rendered)
        self.assertIn("Execution:** disabled", rendered)


if __name__ == "__main__":
    unittest.main()
