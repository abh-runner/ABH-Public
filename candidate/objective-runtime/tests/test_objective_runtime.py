import tempfile
import unittest
from pathlib import Path

from autonomous_bounty_hunter.objective_runtime import ObjectiveRuntimeStore


class ObjectiveRuntimeStoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "abh.sqlite"
        self.store = ObjectiveRuntimeStore(self.path)

    def tearDown(self):
        self.store.close()
        self.temp.cleanup()

    def test_objective_persists_and_queues_idempotently(self):
        first = self.store.submit_objective("Research current public opportunities")
        second = self.store.submit_objective("Research current public opportunities")
        self.assertTrue(first["created"])
        self.assertFalse(second["created"])
        self.assertEqual(first["job_id"], second["job_id"])
        saved = self.store.get_task(first["plan"]["task_id"])
        self.assertEqual(saved["queue_job"]["status"], "PENDING")
        self.assertEqual(saved["work_state"], "PLANNED")
        self.assertEqual(saved["plan"]["task_id"], first["plan"]["task_id"])

    def test_plan_queue_consumer_completes_after_persisted_plan_validation(self):
        result = self.store.submit_objective("Read public pages and report evidence")
        processed = self.store.process_one_plan_job(worker_id="plan-worker")
        self.assertEqual(processed["status"], "COMPLETED")
        self.assertEqual(self.store.get_task(result["plan"]["task_id"])["queue_job"]["status"], "COMPLETED")
        self.assertIsNone(self.store.process_one_plan_job(worker_id="plan-worker"))

    def test_checkpoint_survives_store_reopen(self):
        result = self.store.submit_objective("Make a public research report")
        task_id = result["plan"]["task_id"]
        self.store.checkpoint(task_id, "01-understand", status="IN_PROGRESS", note="scope captured")
        self.store.checkpoint(task_id, "01-understand", status="COMPLETED", note="scope captured")
        self.store.close()
        self.store = ObjectiveRuntimeStore(self.path)
        saved = self.store.get_task(task_id)
        self.assertEqual(saved["checkpoints"]["01-understand"]["status"], "COMPLETED")
        self.assertEqual(saved["checkpoints"]["02-discover"]["status"], "PENDING")

    def test_execution_checkpoint_rejected_while_execution_disabled(self):
        result = self.store.submit_objective("Read public sources and report")
        with self.assertRaisesRegex(ValueError, "execution_disabled"):
            self.store.checkpoint(result["plan"]["task_id"], "04-execute", status="IN_PROGRESS")

    def test_unknown_step_and_invalid_status_rejected(self):
        result = self.store.submit_objective("Research")
        task_id = result["plan"]["task_id"]
        with self.assertRaisesRegex(ValueError, "step_id_unknown"):
            self.store.checkpoint(task_id, "no-such-step", status="COMPLETED")
        with self.assertRaisesRegex(ValueError, "checkpoint_status_invalid"):
            self.store.checkpoint(task_id, "01-understand", status="MAGIC")

    def test_completed_checkpoint_is_terminal(self):
        result = self.store.submit_objective("Research")
        task_id = result["plan"]["task_id"]
        self.store.checkpoint(task_id, "01-understand", status="IN_PROGRESS")
        self.store.checkpoint(task_id, "01-understand", status="COMPLETED")
        with self.assertRaisesRegex(ValueError, "completed_checkpoint_is_terminal"):
            self.store.checkpoint(task_id, "01-understand", status="PENDING")

    def test_checkpoints_must_progress_in_order(self):
        result = self.store.submit_objective("Research and report")
        task_id = result["plan"]["task_id"]
        with self.assertRaisesRegex(ValueError, "previous_checkpoint_incomplete"):
            self.store.checkpoint(task_id, "02-discover", status="IN_PROGRESS")

    def test_evidence_persists_and_is_linked_to_task(self):
        result = self.store.submit_objective("Research official eligibility terms")
        task_id = result["plan"]["task_id"]
        evidence = self.store.add_evidence(task_id=task_id, claim="Platform eligibility page exists",
            source_name="Official site", source_uri="https://example.org/eligibility",
            excerpt="Eligibility requirements", confidence=0.65)
        self.store.close()
        self.store = ObjectiveRuntimeStore(self.path)
        rows = self.store.list_evidence(task_id)
        self.assertEqual(rows[0]["evidence_id"], evidence["evidence_id"])
        self.assertEqual(rows[0]["status"], "UNVERIFIED")

    def test_evidence_adapter_never_promotes_records_from_untrusted_callers(self):
        result = self.store.submit_objective("Keep evidence unverified")
        task_id = result["plan"]["task_id"]
        with self.assertRaisesRegex(ValueError, "objective_evidence_must_start_unverified"):
            self.store.add_evidence(
                task_id=task_id,
                claim="Attempted direct promotion",
                source_name="Untrusted caller",
                source_uri="https://example.org/claim",
                status="VERIFIED",
            )

    def test_objective_public_search_task_end_to_end_queue_evidence(self):
        from autonomous_bounty_hunter.public_web_browser import process_one_public_web_job, get_public_web_output
        result = self.store.submit_objective("Find current public work opportunities")
        task_id = result["plan"]["task_id"]
        job = self.store.enqueue_public_search(task_id, "global remote work platforms")
        class FakePublicBrowser:
            def search(self, query):
                return {"url": "https://html.duckduckgo.com/?q=abh", "title": "Search page",
                    "http_status": 200, "text": "Search results list", "search": True,
                    "links": [], "trace": [{"step": "search_results", "status": "COMPLETED"}]}
        outcome = process_one_public_web_job(self.store.queue, worker_id="research-worker",
            browser=FakePublicBrowser())
        self.assertEqual(outcome["status"], "COMPLETED", msg=repr(outcome))
        self.assertEqual(get_public_web_output(self.store.queue, job["job_id"])["output"]["text"],
            "Search results list")
        self.assertTrue(self.store.list_evidence(task_id))

    def test_objective_links_to_public_web_queue(self):
        result = self.store.submit_objective("Discover public opportunity sources")
        task_id = result["plan"]["task_id"]
        browser_job = self.store.enqueue_public_search(task_id, "global remote microtasks")
        queued = self.store.queue.get(browser_job["job_id"])
        self.assertEqual(queued.job_type, "objective.public_web")
        self.assertEqual(queued.payload["task_id"], task_id)

    def test_objective_links_to_gated_browser_ai_queue(self):
        result = self.store.submit_objective("Summarize public sources")
        task_id = result["plan"]["task_id"]
        job = self.store.enqueue_browser_ai(task_id=task_id, provider="claude_web",
            role="researcher", prompt="Summarize only public source information.",
            session_ready=True, owner_approved=True, free_usage_confirmed=True,
            provider_terms_authorized=True, data_class="public")
        queued = self.store.queue.get(job["job_id"])
        self.assertEqual(queued.job_type, "objective.browser_ai")
        self.assertEqual(queued.payload["task_id"], task_id)

    def test_sensitive_checkpoint_note_rejected(self):
        result = self.store.submit_objective("Research")
        with self.assertRaisesRegex(ValueError, "may_contain_secret"):
            self.store.checkpoint(result["plan"]["task_id"], "01-understand",
                                  status="COMPLETED", note="api_key=secret")


if __name__ == "__main__":
    unittest.main()
