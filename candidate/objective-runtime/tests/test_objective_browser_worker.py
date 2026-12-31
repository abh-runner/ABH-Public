import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

from autonomous_bounty_hunter.job_queue import SQLiteJobQueue
from autonomous_bounty_hunter.playwright_web_session_connector import BrowserSessionError
from autonomous_bounty_hunter.objective_browser_worker import (
    BrowserWorkerError,
    enqueue_browser_ai_job,
    get_browser_worker_trace,
    get_browser_worker_output,
    process_one_browser_ai_job,
)

NOW = datetime(2026, 11, 28, 18, 0, tzinfo=timezone.utc)


class ObjectiveBrowserWorkerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.queue = SQLiteJobQueue(Path(self.temp.name) / "jobs.db")

    def tearDown(self):
        self.queue.close()
        self.temp.cleanup()

    def enqueue(self, **overrides):
        args = dict(task_id="goal-123", provider="claude_web", role="researcher",
            prompt="Summarize public remote work eligibility rules.",
            session_ready=True, owner_approved=True, free_usage_confirmed=True,
            provider_terms_authorized=True, data_class="public")
        args.update(overrides)
        return enqueue_browser_ai_job(self.queue, **args)

    def test_preflight_is_fail_closed(self):
        for key in ("session_ready", "owner_approved", "free_usage_confirmed",
                    "provider_terms_authorized"):
            with self.subTest(flag=key), self.assertRaisesRegex(BrowserWorkerError, "preflight"):
                self.enqueue(**{key: False})

    def test_chatgpt_ui_provider_blocked(self):
        with self.assertRaisesRegex(BrowserWorkerError, "not_allowlisted"):
            self.enqueue(provider="chatgpt_web")

    def test_data_classification_must_be_explicit(self):
        with self.assertRaises(TypeError):
            enqueue_browser_ai_job(
                self.queue, task_id="task-unclassified", provider="claude_web",
                role="researcher", prompt="public task", session_ready=True,
                owner_approved=True, free_usage_confirmed=True,
                provider_terms_authorized=True,
            )

    def test_private_data_and_secret_like_prompts_rejected(self):
        with self.assertRaisesRegex(BrowserWorkerError, "public_data_only"):
            self.enqueue(data_class="owner_approved_repo_code")
        with self.assertRaisesRegex(BrowserWorkerError, "secret_like"):
            self.enqueue(prompt="Public summary, password=supersecret")

    def test_queue_idempotency(self):
        a = self.enqueue()
        b = self.enqueue()
        self.assertTrue(a["created"])
        self.assertFalse(b["created"])
        self.assertEqual(a["job_id"], b["job_id"])

    def test_mock_browser_provider_completes_with_structured_trace(self):
        item = self.enqueue()
        def connector(role, prompt):
            self.assertEqual(role, "researcher")
            self.assertIn("public", prompt)
            return {"text": "Review sources. password=do-not-store", "completed": True}
        result = process_one_browser_ai_job(self.queue, worker_id="browser-worker",
            invoke_session=connector)
        self.assertEqual(result["status"], "COMPLETED")
        self.assertFalse(result["api_used"])
        self.assertFalse(result["external_actions_enabled"])
        trace = get_browser_worker_trace(self.queue, result["trace_id"])
        self.assertEqual(trace["status"], "COMPLETED")
        self.assertIsNotNone(trace["output_sha256"])
        self.assertNotIn("prompt", trace)
        stored = get_browser_worker_output(self.queue, result["trace_id"])
        self.assertIn("[REDACTED]", stored["output_text"])
        self.assertNotIn("do-not-store", stored["output_text"])
        self.assertEqual(self.queue.get(item["job_id"]).status, "COMPLETED")

    def test_captcha_is_hard_stop_and_not_retried(self):
        self.enqueue()
        def interrupted(role, prompt):
            raise BrowserSessionError("ui_interruption_captcha")
        result = process_one_browser_ai_job(self.queue, worker_id="browser-worker",
            invoke_session=interrupted)
        self.assertEqual(result["error_code"], "captcha")
        self.assertTrue(result["stop_required"])
        self.assertEqual(result["status"], "DEAD")
        self.assertEqual(self.queue.counts(), {"DEAD": 1})

    def test_no_job_returns_none(self):
        self.assertIsNone(process_one_browser_ai_job(self.queue, worker_id="browser-worker",
            invoke_session=lambda role, prompt: {"text": "ok", "completed": True}, now=NOW))


if __name__ == "__main__":
    unittest.main()
