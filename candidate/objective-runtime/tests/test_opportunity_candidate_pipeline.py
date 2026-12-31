import tempfile
import unittest
from pathlib import Path

from autonomous_bounty_hunter.objective_runtime import ObjectiveRuntimeStore
from autonomous_bounty_hunter.public_web_browser import process_one_public_web_job


class FakePublicBrowser:
    def read(self, url):
        return {
            "url": url,
            "title": "Public opportunity details",
            "http_status": 200,
            "text": "Public task description and terms page. Minimum withdrawal is $10. KYC identity verification required. Wallet payout. AI training tasks available.",
            "links": [],
            "trace": [{"step": "read_page", "status": "COMPLETED"}],
            "search": False,
            "search_provider": None,
        }


class OpportunityCandidatePipelineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = ObjectiveRuntimeStore(Path(self.tmp.name) / "runtime.sqlite")
        self.task = self.store.submit_objective("Discover and assess online work leads")
        self.task_id = self.task["plan"]["task_id"]

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_collect_candidates_filters_auth_and_invalid_urls_and_dedupes(self):
        links = [
            {"title": "Microtask jobs", "url": "https://work.example/jobs"},
            {"title": "Sign in", "url": "https://work.example/login"},
            {"title": "Unsafe HTTP result", "url": "http://insecure.example/task"},
            {"title": "Duplicate title", "url": "https://work.example/jobs"},
            {"title": "Remote tasks", "url": "https://tasks.example/open"},
        ]
        found = self.store.collect_opportunity_candidates(self.task_id,
            {"search_provider": "Bing", "links": links}, max_candidates=2)
        self.assertEqual(len(found), 2)
        self.assertEqual(found[0]["source_url"], "https://work.example/jobs")
        self.assertEqual(found[0]["status"], "READ_QUEUED")
        self.assertEqual(found[1]["source_url"], "https://tasks.example/open")
        evidence = self.store.list_evidence(self.task_id)
        self.assertEqual(len(evidence), 2)
        self.assertTrue(all(item["status"] == "UNVERIFIED" for item in evidence))
        self.assertTrue(all("remain unverified" in item["excerpt"] or "unverified" in item["notes"].lower()
                            for item in evidence))

    def test_query_relevance_rejects_irrelevant_search_results_and_fills_limit(self):
        packet = {
            "search_provider": "Bing",
            "query": "microtask tasks jobs",
            "links": [
                {"title": "RSVP for Etsy Up 2026 seller event",
                 "url": "https://community.etsy.com/forum/announcements/event"},
                {"title": "Microworkers microtask tasks listing",
                 "url": "https://www.microworkers.com/jobs"},
                {"title": "Remote microtask jobs",
                 "url": "https://tasks.example/open"},
            ],
        }
        found = self.store.collect_opportunity_candidates(self.task_id, packet, max_candidates=2)
        self.assertEqual(len(found), 2)
        self.assertNotIn("etsy.com", found[0]["source_url"])
        self.assertEqual(found[0]["relevance"]["status"], "RELEVANT")
        self.assertIn("microtask", found[0]["relevance"]["matched_terms"])
        self.assertEqual(found[1]["relevance"]["status"], "RELEVANT")
        self.assertIn("microtask", found[1]["relevance"]["matched_terms"])
        self.assertEqual(len(self.store.list_evidence(self.task_id)), 2)

    def test_brand_match_is_not_diluted_by_generic_market_terms(self):
        from autonomous_bounty_hunter.opportunity_candidate_pipeline import _candidate_relevance
        relevance = _candidate_relevance(
            "Microworkers official worker jobs",
            "Microworkers - Earn Online",
            "https://www.microworkers.com/"
        )
        self.assertEqual(relevance["status"], "RELEVANT")
        self.assertIn("microworker", relevance["matched_terms"])

    def test_filters_employer_templates_documentation_and_review_pages(self):
        packet = {
            "search_provider": "Bing",
            "query": "Microworkers microtask tasks official platform",
            "links": [
                {"title": "Templates | Microworkers - work & earn or offer a micro job",
                 "url": "https://www.microworkers.com/"},
                {"title": "API Documentation | Microworkers",
                 "url": "https://ttv.microworkers.com/employer/documentation/api"},
                {"title": "Microworkers Review - Legit or Scam?",
                 "url": "https://hustleworthy.com/reviews/microworkers"},
                {"title": "Microworkers task #123 available",
                 "url": "https://www.microworkers.com/tasks/123"},
            ],
        }
        found = self.store.collect_opportunity_candidates(self.task_id, packet, max_candidates=5)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["source_url"], "https://www.microworkers.com/tasks/123")
        self.assertEqual(found[0]["status"], "READ_QUEUED")

    def test_candidates_are_queued_in_relevance_order_not_search_order(self):
        packet = {
            "search_provider": "Bing",
            "query": "Microworkers microtask tasks official platform",
            "links": [
                {"title": "Remote microtask jobs", "url": "https://generic.example/microtask"},
                {"title": "Microworkers microtask tasks listing",
                 "url": "https://www.microworkers.com/jobs"},
            ],
        }
        found = self.store.collect_opportunity_candidates(self.task_id, packet, max_candidates=2)
        self.assertEqual(len(found), 2)
        self.assertEqual(found[0]["source_url"], "https://www.microworkers.com/jobs")
        self.assertGreaterEqual(found[0]["relevance"]["score"], found[1]["relevance"]["score"])

    def test_candidate_read_job_uses_existing_public_web_worker_and_persists_status(self):
        found = self.store.collect_opportunity_candidates(self.task_id,
            {"search_provider": "Bing", "links": [
                {"title": "Public task listing", "url": "https://work.example/listing/1"}
            ]}, max_candidates=1)
        candidate = found[0]
        queued = self.store.queue.get(candidate["read_job_id"])
        self.assertEqual(queued.job_type, "objective.public_web")
        self.assertEqual(queued.payload["operation"], "read")
        result = self.store.process_one_candidate_source_read(worker_id="candidate-read-worker",
            browser=FakePublicBrowser())
        self.assertEqual(result["status"], "COMPLETED")
        refreshed = result["candidate"]
        self.assertEqual(refreshed["status"], "READ_COMPLETED")
        self.assertTrue(any(row["source_uri"] == candidate["source_url"]
                            and row["claim"].startswith("Public page read:")
                            for row in self.store.list_evidence(self.task_id)))
        self.assertEqual(len(self.store.list_opportunity_candidates(self.task_id)), 1)
        clue_packets = self.store.get_opportunity_qualification_clues(self.task_id, candidate["candidate_id"])
        self.assertEqual(len(clue_packets), 1)
        clue_categories = {finding["category"] for finding in clue_packets[0]["findings"]}
        self.assertTrue({"cashout_minimum", "kyc_identity", "payout_method", "task_type"}.issubset(clue_categories))
        self.assertTrue(all(finding["status"] == "UNVERIFIED" for finding in clue_packets[0]["findings"]))
        self.assertFalse(clue_packets[0]["qualification_ready"])

    def test_read_clues_flow_into_qualification_queue_but_remain_blocked(self):
        found = self.store.collect_opportunity_candidates(self.task_id,
            {"search_provider": "Bing", "links": [
                {"title": "Public task listing", "url": "https://work.example/listing/qualification"}
            ]}, max_candidates=1)
        candidate = found[0]
        read = self.store.process_one_candidate_source_read(
            worker_id="candidate-read-worker", browser=FakePublicBrowser())
        self.assertEqual(read["status"], "COMPLETED")
        queued = self.store.enqueue_candidate_clue_qualification(
            self.task_id, candidate["candidate_id"])
        self.assertTrue(queued["created"])
        result = self.store.process_one_opportunity_qualification(worker_id="qualification-worker")
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["decision"], "BLOCKED_EVIDENCE")
        saved = self.store.get_opportunity_qualification(self.task_id, candidate["candidate_id"])
        self.assertEqual(saved["assessment"]["decision"], "BLOCKED_EVIDENCE")
        self.assertEqual(saved["assessment"]["economic_decision"], "BLOCKED_EVIDENCE")

    def test_access_challenge_is_recorded_as_blocked_not_retried(self):
        from autonomous_bounty_hunter.public_web_browser import PublicBrowserError
        class BlockedBrowser:
            def read(self, url):
                raise PublicBrowserError("access_challenge")
        found = self.store.collect_opportunity_candidates(self.task_id,
            {"search_provider": "Bing", "links": [
                {"title": "Public task listing", "url": "https://work.example/listing/blocked"}
            ]}, max_candidates=1)
        candidate = found[0]
        result = process_one_public_web_job(self.store.queue, worker_id="candidate-read-worker",
            browser=BlockedBrowser())
        self.assertEqual(result["status"], "DEAD")
        refreshed = self.store.refresh_opportunity_candidate(self.task_id, candidate["candidate_id"])
        self.assertEqual(refreshed["status"], "READ_BLOCKED")
        self.assertEqual(self.store.queue.get(candidate["read_job_id"]).attempts, 1)

    def test_candidate_ids_and_enqueue_are_idempotent(self):
        packet = {"search_provider": "Bing", "links": [
            {"title": "Task lead", "url": "https://work.example/tasks/lead"}
        ]}
        first = self.store.collect_opportunity_candidates(self.task_id, packet, max_candidates=1)
        second = self.store.collect_opportunity_candidates(self.task_id, packet, max_candidates=1)
        self.assertEqual(first[0]["candidate_id"], second[0]["candidate_id"])
        self.assertEqual(first[0]["read_job_id"], second[0]["read_job_id"])
        self.assertEqual(len(self.store.list_opportunity_candidates(self.task_id)), 1)
        self.assertEqual(len(self.store.list_evidence(self.task_id)), 1)

    def test_candidate_limit_is_bounded(self):
        with self.assertRaisesRegex(ValueError, "max_candidates_out_of_range"):
            self.store.collect_opportunity_candidates(self.task_id,
                {"links": []}, max_candidates=11)

    def test_candidate_table_survives_reopen(self):
        found = self.store.collect_opportunity_candidates(self.task_id,
            {"search_provider": "Bing", "links": [
                {"title": "Task lead", "url": "https://work.example/tasks/lead"}
            ]}, max_candidates=1)
        candidate_id = found[0]["candidate_id"]
        self.store.close()
        self.store = ObjectiveRuntimeStore(Path(self.tmp.name) / "runtime.sqlite")
        persisted = self.store.list_opportunity_candidates(self.task_id)
        self.assertEqual(persisted[0]["candidate_id"], candidate_id)
        self.assertEqual(persisted[0]["status"], "READ_QUEUED")


if __name__ == "__main__":
    unittest.main()
