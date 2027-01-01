import unittest

from autonomous_bounty_hunter.web_session_provider import (
    WebSessionProviderError, invoke_web_session_provider,
    make_independent_review_provider,
)


class WebSessionProviderTests(unittest.TestCase):
    def call(self, **overrides):
        args = dict(provider="claude_web", role="builder", prompt="Review this public test",
                    task_id="task-1", session_ready=True, owner_approved=True,
                    free_usage_confirmed=True, provider_terms_authorized=True, data_class="public",
                    invoke_session=lambda role, prompt: {"completed": True, "text": "Suggested patch"})
        args.update(overrides)
        return invoke_web_session_provider(**args)

    def test_uses_injected_ui_connector_not_api_and_does_not_store_prompt(self):
        result = self.call()
        self.assertEqual(result["text"], "Suggested patch")
        self.assertFalse(result["api_used"])
        self.assertFalse(result["prompt_persisted"])
        self.assertFalse(result["credentials_persisted"])
        self.assertEqual(result["retry_count"], 0)

    def test_missing_approval_blocks_before_connector(self):
        called = []
        with self.assertRaises(WebSessionProviderError):
            self.call(owner_approved=False, invoke_session=lambda *args: called.append(args))
        self.assertEqual(called, [])

    def test_chatgpt_consumer_ui_is_hard_blocked(self):
        called = []
        with self.assertRaisesRegex(WebSessionProviderError, "provider_ui_automation_disallowed"):
            self.call(provider="chatgpt_web", provider_terms_authorized=True,
                      invoke_session=lambda *args: called.append(args))
        self.assertEqual(called, [])

    def test_provider_terms_gate_fails_closed(self):
        called = []
        with self.assertRaisesRegex(WebSessionProviderError, "provider_terms_not_verified"):
            self.call(provider_terms_authorized=False, invoke_session=lambda *args: called.append(args))
        self.assertEqual(called, [])

    def test_private_data_blocked(self):
        with self.assertRaises(WebSessionProviderError):
            self.call(data_class="private")

    def test_missing_data_classification_fails_closed_before_connector(self):
        called = []
        with self.assertRaisesRegex(WebSessionProviderError, "data_class_not_allowlisted"):
            self.call(data_class=None, invoke_session=lambda *args: called.append(args))
        self.assertEqual(called, [])

    def test_candidate_patch_requires_explicit_data_classification(self):
        from autonomous_bounty_hunter.web_session_provider import make_candidate_patch_provider
        called = []
        provider = make_candidate_patch_provider(
            provider="claude_web", session_ready=lambda: True,
            owner_approved=lambda: True, free_usage_confirmed=lambda: True,
            provider_terms_authorized=lambda: True,
            invoke_session=lambda *args: called.append(args) or {"completed": True, "text": "--- a/a\n+++ b/a\n@@ -1 +1 @@\n-x\n+y"},
        )
        with self.assertRaisesRegex(WebSessionProviderError, "candidate_data_classification_required"):
            provider({"task_id": "unclassified", "title": "Task", "description": "No classification"})
        self.assertEqual(called, [])

    def test_unknown_provider_blocked(self):
        with self.assertRaises(WebSessionProviderError):
            self.call(provider="unknown")

    def test_interrupted_ui_session_fails_closed(self):
        with self.assertRaises(WebSessionProviderError):
            self.call(invoke_session=lambda *args: {"completed": False, "text": ""})

    def test_patch_callback_preflight_and_diff_format(self):
        from autonomous_bounty_hunter.web_session_provider import make_candidate_patch_provider
        calls = []
        patch_provider = make_candidate_patch_provider(
            provider="claude_web", session_ready=lambda: True,
            owner_approved=lambda: True, free_usage_confirmed=lambda: True,
            provider_terms_authorized=lambda: True, invoke_session=lambda role, prompt: calls.append((role, prompt)) or {
                "completed": True, "text": "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-old\n+new"
            },
        )
        patch = patch_provider({"task_id": "task-2", "title": "Improve function", "description": "Public task", "data_class": "public"})
        self.assertTrue(patch.startswith("--- "))
        self.assertEqual(calls[0][0], "builder")
        self.assertEqual(len(calls), 1)

    def test_owner_approved_repo_code_context_is_allowed_and_prompted(self):
        calls = []
        from autonomous_bounty_hunter.web_session_provider import make_candidate_patch_provider
        provider = make_candidate_patch_provider(
            provider="claude_web", session_ready=lambda: True,
            owner_approved=lambda: True, free_usage_confirmed=lambda: True,
            provider_terms_authorized=lambda: True, context_reader=lambda payload: """File: src/app.py
def run(): return 1""",
            invoke_session=lambda role, prompt: calls.append((role, prompt)) or {
                "completed": True, "text": """diff --git a/src/app.py b/src/app.py
--- a/src/app.py
+++ b/src/app.py
@@ -1 +1 @@
-old
+new"""
            },
        )
        patch = provider({"task_id": "task-context", "title": "Improve run"})
        self.assertTrue(patch.startswith("diff --git"))
        self.assertIn("File: src/app.py", calls[0][1])
        self.assertIn("def run()", calls[0][1])

    def test_patch_callback_rejects_non_diff(self):
        from autonomous_bounty_hunter.web_session_provider import make_candidate_patch_provider
        provider = make_candidate_patch_provider(
            provider="claude_web", session_ready=lambda: True,
            owner_approved=lambda: True, free_usage_confirmed=lambda: True,
            provider_terms_authorized=lambda: True, invoke_session=lambda *args: {"completed": True, "text": "Here is the solution"},
        )
        with self.assertRaises(WebSessionProviderError):
            provider({"task_id": "task-3", "title": "Task", "data_class": "public"})

    def test_connector_exception_is_sanitized(self):
        def connector(*args):
            raise RuntimeError("SECRET prompt, cookie, or session token")
        with self.assertRaisesRegex(WebSessionProviderError, "ui_session_invocation_failed") as ctx:
            self.call(invoke_session=connector)
        self.assertNotIn("SECRET", str(ctx.exception))

    def test_independent_review_requires_distinct_provider_and_exact_diff(self):
        with self.assertRaises(WebSessionProviderError):
            make_independent_review_provider(
                provider="chatgpt_web", implementer_provider="chatgpt_web",
                session_ready=lambda: True, owner_approved=lambda: True,
                free_usage_confirmed=lambda: True,
                invoke_session=lambda *args: {"completed": True, "text": "{}"},
                read_candidate_diff=lambda candidate: "diff",
            )
        calls = []
        review = make_independent_review_provider(
            provider="claude_web", implementer_provider="gemini_web",
            session_ready=lambda: True, owner_approved=lambda: True,
            free_usage_confirmed=lambda: True, provider_terms_authorized=lambda: True,
            invoke_session=lambda role, prompt: calls.append((role, prompt)) or {
                "completed": True,
                "text": '{"approved": true, "findings": []}',
            },
            read_candidate_diff=lambda candidate: "--- a/src/x.py\\n+++ b/src/x.py\\n@@ -1 +1 @@\\n-old\\n+new",
        )
        candidate = {"commit_sha": "a" * 40, "diff_sha256": "b" * 64,
                    "implementer_id": "builder", "data_class": "public"}
        tests = {"candidate_commit": "a" * 40, "diff_sha256": "b" * 64,
                 "passed": True, "total": 1, "passed_count": 1, "failed": 0,
                 "skipped": 0, "output_sha256": "c" * 64}
        result = review(candidate, tests)
        self.assertEqual(result["reviewer_id"], "claude_web:independent-ui-reviewer")
        self.assertTrue(result["approved"])
        self.assertEqual(calls[0][0], "reviewer")
        self.assertIn("Exact candidate diff", calls[0][1])

    def test_independent_review_requires_explicit_data_classification_before_reading_diff(self):
        called = []
        review = make_independent_review_provider(
            provider="claude_web", implementer_provider="gemini_web",
            session_ready=lambda: True, owner_approved=lambda: True,
            free_usage_confirmed=lambda: True, provider_terms_authorized=lambda: True,
            invoke_session=lambda *args: called.append("provider") or {"completed": True, "text": "{}"},
            read_candidate_diff=lambda candidate: called.append("diff") or "diff",
        )
        candidate = {"commit_sha": "f" * 40, "diff_sha256": "a" * 64, "implementer_id": "builder"}
        tests = {"candidate_commit": "f" * 40, "diff_sha256": "a" * 64, "passed": True}
        with self.assertRaisesRegex(WebSessionProviderError, "review_data_classification_required"):
            review(candidate, tests)
        self.assertEqual(called, [])

    def test_independent_review_requires_passed_tests_and_json(self):
        review = make_independent_review_provider(
            provider="gemini_web", implementer_provider="claude_web",
            session_ready=lambda: True, owner_approved=lambda: True,
            free_usage_confirmed=lambda: True, provider_terms_authorized=lambda: True,
            invoke_session=lambda *args: {"completed": True, "text": "not JSON"},
            read_candidate_diff=lambda candidate: "diff",
        )
        candidate = {"commit_sha": "d" * 40, "diff_sha256": "e" * 64,
                    "implementer_id": "builder", "data_class": "public"}
        bad_tests = {"candidate_commit": "d" * 40, "diff_sha256": "e" * 64,
                    "passed": False}
        with self.assertRaises(WebSessionProviderError):
            review(candidate, bad_tests)
        good_tests = {"candidate_commit": "d" * 40, "diff_sha256": "e" * 64,
                     "passed": True}
        with self.assertRaises(WebSessionProviderError):
            review(candidate, good_tests)


if __name__ == "__main__":
    unittest.main()
