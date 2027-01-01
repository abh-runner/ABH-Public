"""Integration tests for candidate-builder and sandbox evidence wiring."""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from autonomous_bounty_hunter.candidate_builder import IsolatedCandidateBuilder
from autonomous_bounty_hunter.candidate_pipeline import (
    CandidatePipelineError, CandidateSandboxPipeline, create_ui_session_runtime_adapters,
)
from autonomous_bounty_hunter.self_improvement_runtime import RuntimeStore, SelfImprovementRuntime


PATCH = """diff --git a/src/capability.py b/src/capability.py
--- a/src/capability.py
+++ b/src/capability.py
@@ -1 +1 @@
-def capability(): return 'old'
+def capability(): return 'improved'
"""


class FakeSandbox:
    def __init__(self, passed=True):
        self.passed = passed
        self.calls = []
        self.image = 'fake-pinned-image@sha256:' + 'a' * 64

    def run(self, workspace, profile):
        self.calls.append((workspace, profile))
        output = b"fixture sandbox output"
        return {
            "passed": self.passed,
            "profile": profile,
            "stdout": "Ran 4 tests" + chr(10) + chr(10) + "OK" + chr(10) if self.passed else "Ran 4 tests FAILED",
            "stderr": "",
            "output_sha256": hashlib.sha256(output).hexdigest(),
            "image": self.image,
        }


@unittest.skipUnless(shutil.which("git"), "git is required")
class CandidatePipelineIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "ABH Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        (self.repo / "src").mkdir()
        (self.repo / "src" / "capability.py").write_text(
            "def capability(): return 'old'" + chr(10), encoding="utf-8"
        )
        self.git("add", ".")
        self.git("commit", "-qm", "fixture")
        self.base = self.git("rev-parse", "HEAD")
        self.builder = IsolatedCandidateBuilder(
            repo_path=self.repo, workspace_parent=self.root / "ws"
        )
        self.sandbox = FakeSandbox()
        self.pipeline = CandidateSandboxPipeline(
            builder=self.builder, sandbox=self.sandbox, patch_provider=lambda payload: PATCH
        )

    def tearDown(self):
        self.tmp.cleanup()

    def git(self, *args):
        return subprocess.run(
            ["git", "-C", str(self.repo), *args], check=True, capture_output=True, text=True
        ).stdout.strip()

    def test_build_then_sandbox_test_is_bound_to_candidate_commit(self):
        candidate = self.pipeline.build({"base_commit": self.base, "task_id": "wire-1"})
        try:
            evidence = self.pipeline.test(candidate)
            review_diff = self.pipeline.read_diff_for_review(candidate)
            self.assertIn("improved", review_diff)
            self.assertEqual(hashlib.sha256(review_diff.encode()).hexdigest(), candidate["diff_sha256"])
            self.assertEqual(candidate["status"], "CANDIDATE_COMMITTED_NOT_PUSHED")
            self.assertEqual(evidence["candidate_commit"], candidate["commit_sha"])
            self.assertEqual(evidence["diff_sha256"], candidate["diff_sha256"])
            tree = subprocess.run(
                ["git", "-C", candidate["workspace_ref"], "rev-parse", "HEAD^{tree}"],
                check=True, capture_output=True, text=True,
            ).stdout.strip()
            self.assertEqual(evidence["source_tree_id"], tree)
            self.assertRegex(evidence["source_sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(evidence["passed"])
            self.assertEqual(self.sandbox.calls[0][1], "unit")
            self.assertEqual(self.git("status", "--porcelain"), "")
        finally:
            self.builder.cleanup(candidate["workspace_ref"])

    def test_ui_session_adapter_factory_wires_builder_test_and_independent_reviewer(self):
        reviewer_prompts = []
        def builder_session(role, prompt):
            self.assertEqual(role, "builder")
            return {"completed": True, "text": PATCH}
        def reviewer_session(role, prompt):
            self.assertEqual(role, "reviewer")
            reviewer_prompts.append(prompt)
            return {"completed": True, "text": '{"approved": true, "findings": []}'}
        adapters = create_ui_session_runtime_adapters(
            builder=self.builder, sandbox=self.sandbox,
            implementer_provider="claude_web", reviewer_provider="gemini_web",
            implementer_session_ready=lambda: True,
            implementer_owner_approved=lambda: True,
            implementer_free_usage_confirmed=lambda: True,
            implementer_terms_authorized=lambda: True,
            implementer_session=builder_session,
            reviewer_session_ready=lambda: True,
            reviewer_owner_approved=lambda: True,
            reviewer_free_usage_confirmed=lambda: True,
            reviewer_terms_authorized=lambda: True,
            reviewer_session=reviewer_session,
        )
        candidate = adapters["build"]({"base_commit": self.base,
            "task_id": "improve-aabbccddeeff0011", "title": "Improve capability",
            "target_paths": ["src/capability.py"], "data_class": "public"})
        try:
            self.assertEqual(candidate["data_class"], "public")
            tests = adapters["test"](candidate)
            review = adapters["review"](candidate, tests)
            self.assertTrue(tests["passed"])
            self.assertTrue(review["approved"])
            self.assertIn("Exact candidate diff", reviewer_prompts[0])
            self.assertIn("improved", reviewer_prompts[0])
            self.assertIn("def capability", reviewer_prompts[0])
            self.assertIsNone(adapters["publish_draft"])
            self.assertFalse(adapters["runtime_ready"])
        finally:
            adapters["cleanup_candidate"](candidate)

    def test_failed_sandbox_cannot_create_passing_evidence(self):
        self.sandbox.passed = False
        candidate = self.pipeline.build({"base_commit": self.base, "task_id": "wire-2"})
        try:
            evidence = self.pipeline.test(candidate)
            self.assertFalse(evidence["passed"])
            self.assertEqual(evidence["passed_count"], 0)
        finally:
            self.builder.cleanup(candidate["workspace_ref"])

    def test_runtime_uses_builder_and_sandbox_adapter_end_to_end(self):
        store = RuntimeStore(self.root / "runtime.sqlite")
        store.resume()

        build_errors = []
        test_errors = []
        built_candidates = []

        def build(package):
            try:
                candidate = self.pipeline.build({**package, "base_commit": self.base})
                built_candidates.append(candidate)
                return candidate
            except Exception as exc:
                build_errors.append(str(exc))
                raise

        def test(candidate):
            try:
                return self.pipeline.test(candidate)
            except Exception as exc:
                test_errors.append(str(exc))
                raise

        def review(candidate, test_result):
            self.assertTrue(test_result["passed"])
            return {
                "reviewer_id": "separate-reviewer-fixture",
                "implementer_id": candidate["implementer_id"],
                "candidate_commit": candidate["commit_sha"],
                "reviewed_diff_sha256": candidate["diff_sha256"],
                "approved": True,
                "findings": [],
                "evidence_uri": "fixture://review/e2e",
            }

        def publish(candidate, test_result, review_result):
            return {
                "number": 777,
                "url": "https://github.com/abh-runner/autonomous-bounty-hunter/pull/777",
                "draft": True,
                "merged": False,
                "head_sha": candidate["commit_sha"],
            }

        runtime = SelfImprovementRuntime(
            store,
            worker_id="e2e-fixture",
            collect_evidence=lambda: [{
                "source": "tests",
                "signal_id": "candidate-pipeline-e2e",
                "severity": "high",
                "confidence": "high",
                "title": "Integration wiring",
                "recommendation": "Wire build and sandbox callbacks.",
                "evidence": "Fixture validates isolated candidate pipeline.",
            }],
            build=build,
            test=test,
            review=review,
            repair=lambda candidate, feedback: candidate,
            publish_draft=publish,
            cleanup_candidate=self.pipeline.cleanup_candidate,
            cooldown_seconds=0,
            max_repairs=0,
        )
        try:
            result = runtime.run_once()
            self.assertEqual(result["status"], "DRAFTED", {**result, "build_errors": build_errors, "test_errors": test_errors})
            self.assertRegex(result["head_sha"], r"^[0-9a-f]{40}$")
            self.assertEqual(result["pr_number"], 777)
            self.assertEqual(store.status()["task_counts"]["DRAFTED"], 1)
            self.assertEqual(len(self.sandbox.calls), 1)
            self.assertFalse(Path(built_candidates[0]["workspace_ref"]).exists())
        finally:
            store.close()
            for workspace in list(self.root.glob("ws/*")):
                if workspace.is_dir():
                    try:
                        self.builder.cleanup(str(workspace))
                    except Exception:
                        pass

    def test_invalid_task_is_rejected_before_patch_provider(self):
        calls = []
        provider = lambda payload: calls.append(payload) or PATCH
        pipeline = CandidateSandboxPipeline(
            builder=self.builder, sandbox=self.sandbox, patch_provider=provider
        )
        for payload in (
            {"base_commit": "invalid", "task_id": "valid"},
            {"base_commit": self.base, "task_id": "../unsafe"},
            {"base_commit": self.base, "task_id": "valid", "oversized": "x" * 65000},
            {"base_commit": self.base, "task_id": "valid", "data_class": "secret"},
            {"base_commit": self.base, "task_id": "valid", "data_class": []},
        ):
            with self.assertRaises(CandidatePipelineError):
                pipeline.build(payload)
        self.assertEqual(calls, [])

    def test_unpinned_sandbox_image_is_rejected(self):
        candidate = self.pipeline.build({"base_commit": self.base, "task_id": "wire-4"})
        self.sandbox.image = "latest"
        try:
            with self.assertRaisesRegex(CandidatePipelineError, "sandbox_image_not_pinned"):
                self.pipeline.test(candidate)
        finally:
            self.builder.cleanup(candidate["workspace_ref"])

    def test_source_tree_evidence_mismatch_blocks_before_sandbox(self):
        candidate = self.pipeline.build({"base_commit": self.base, "task_id": "wire-5"})
        tampered = {**candidate, "source_sha256": "0" * 40}
        try:
            with self.assertRaisesRegex(CandidatePipelineError, "candidate_workspace_evidence_mismatch"):
                self.pipeline.test(tampered)
            self.assertEqual(self.sandbox.calls, [])
        finally:
            self.builder.cleanup(candidate["workspace_ref"])

    def test_workspace_head_mismatch_is_rejected_before_sandbox(self):
        candidate = self.pipeline.build({"base_commit": self.base, "task_id": "wire-3"})
        tampered = {**candidate, "commit_sha": "0" * 40}
        try:
            with self.assertRaisesRegex(
                CandidatePipelineError, "candidate_workspace_commit_mismatch"
            ):
                self.pipeline.test(tampered)
            self.assertEqual(self.sandbox.calls, [])
        finally:
            self.builder.cleanup(candidate["workspace_ref"])


if __name__ == "__main__":
    unittest.main()
