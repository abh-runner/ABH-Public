import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from autonomous_bounty_hunter.job_queue import SQLiteJobQueue
from autonomous_bounty_hunter.evidence_ledger import EvidenceLedger
from autonomous_bounty_hunter.public_web_browser import (
    PublicBrowserError,
    PlaywrightCDPPublicBrowser,
    enqueue_public_web_job,
    get_public_web_output,
    process_one_public_web_job,
    validate_public_url,
    _safe_request_url,
    _is_access_challenge,
)


class FakeBrowser:
    def search(self, query):
        return {"url": "https://html.duckduckgo.com/?q=test", "title": "Search",
            "http_status": 200, "text": "Results", "search": True,
            "links": [{"url": "https://example.org/primary", "title": "Primary page"}],
            "trace": [{"step": "search", "status": "COMPLETED"}]}

    def read(self, url):
        return {"url": url, "title": "Primary source", "http_status": 200,
            "text": "Public fact with password=should-be-redacted " + ("x" * 4000), "search": False,
            "links": [], "trace": [{"step": "read", "status": "COMPLETED"}]}


class PublicWebBrowserTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.queue = SQLiteJobQueue(Path(self.temp.name) / "jobs.sqlite")
        self.ledger = EvidenceLedger(self.queue.connection)

    def tearDown(self):
        self.queue.close()
        self.temp.cleanup()

    def test_blocks_non_https_local_private_and_port_urls(self):
        for url in ("http://example.com", "https://localhost", "https://192.168.1.1",
                    "https://127.0.0.1", "https://example.com:8443", "https://user:pass@example.org"):
            with self.subTest(url=url), self.assertRaises(PublicBrowserError):
                validate_public_url(url)

    def test_allows_public_https_url(self):
        self.assertEqual(validate_public_url("https://example.org/page"), "https://example.org/page")

    def test_request_guard_rejects_private_dns_results(self):
        with patch("autonomous_bounty_hunter.public_web_browser.socket.getaddrinfo",
                   return_value=[(2, 1, 6, "", ("10.0.0.2", 443))]):
            self.assertFalse(_safe_request_url("https://public.example/"))
        with patch("autonomous_bounty_hunter.public_web_browser.socket.getaddrinfo",
                   return_value=[(2, 1, 6, "", ("8.8.8.8", 443))]):
            self.assertTrue(_safe_request_url("https://public.example/"))

    def test_detects_human_verification_challenge_even_when_http_200(self):
        self.assertTrue(_is_access_challenge(
            "Verify you are human",
            "Please complete the security verification to continue.",
        ))
        self.assertTrue(_is_access_challenge(
            "Just a moment...",
            "Cloudflare is checking your browser before accessing this site.",
        ))
        self.assertTrue(_is_access_challenge(
            "Access verification",
            "cf-chl-abc123 challenge-platform",
        ))

    def test_normal_article_about_captcha_is_not_a_challenge(self):
        self.assertFalse(_is_access_challenge(
            "NASA water cycle",
            "An educational article that briefly mentions CAPTCHA as an example of web security.",
        ))

    def test_access_challenge_stops_worker_without_persisting_source_evidence(self):
        class ChallengeBrowser:
            def read(self, url):
                raise PublicBrowserError("access_challenge")

        enqueue_public_web_job(
            self.queue, task_id="task-challenge", operation="read",
            url="https://example.org/protected",
        )
        result = process_one_public_web_job(
            self.queue, worker_id="reader", browser=ChallengeBrowser(),
        )
        self.assertEqual(result["status"], "DEAD")
        self.assertEqual(result["error_code"], "captcha")
        self.assertTrue(result["stop_required"])
        with self.assertRaises(KeyError):
            get_public_web_output(self.queue, result["job_id"])
        evidence = self.queue.connection.execute(
            "SELECT COUNT(*) AS total FROM evidence_records WHERE task_id=?",
            ("task-challenge",),
        ).fetchone()
        self.assertEqual(evidence["total"], 0)

    def test_search_falls_back_to_second_provider_on_non_challenge_block(self):
        browser = PlaywrightCDPPublicBrowser(None)
        fallback_result = {"url": "https://www.bing.com/search?q=test", "title": "Search",
            "http_status": 200, "text": "Search result", "links": [], "trace": [], "search": True}
        with patch.object(browser, "_run", side_effect=[PublicBrowserError("http_status_403"), fallback_result]) as mocked:
            result = browser.search("test query")
        self.assertEqual(result["search_provider"], "Bing")
        self.assertEqual(result["trace"][0]["step"], "bounded_provider_fallback")
        self.assertEqual(mocked.call_count, 2)

    def test_search_stops_on_access_challenge_without_fallback(self):
        browser = PlaywrightCDPPublicBrowser(None)
        with patch.object(browser, "_run", side_effect=PublicBrowserError("access_challenge")) as mocked:
            with self.assertRaisesRegex(PublicBrowserError, "access_challenge"):
                browser.search("test query")
        self.assertEqual(mocked.call_count, 1)

    def test_search_job_is_idempotent(self):
        a = enqueue_public_web_job(self.queue, task_id="t1", operation="search", query="remote microtasks")
        b = enqueue_public_web_job(self.queue, task_id="t1", operation="search", query="remote microtasks")
        self.assertTrue(a["created"])
        self.assertFalse(b["created"])
        self.assertEqual(a["job_id"], b["job_id"])

    def test_read_job_rejects_unknown_operation_and_invalid_url(self):
        with self.assertRaisesRegex(PublicBrowserError, "operation_not_allowed"):
            enqueue_public_web_job(self.queue, task_id="t", operation="submit")
        with self.assertRaises(PublicBrowserError):
            enqueue_public_web_job(self.queue, task_id="t", operation="read", url="http://example.org")

    def test_search_worker_saves_output_trace_and_unverified_result_evidence(self):
        job = enqueue_public_web_job(self.queue, task_id="task-search", operation="search", query="test")
        with patch("autonomous_bounty_hunter.public_web_browser._safe_request_url", return_value=True):
            result = process_one_public_web_job(self.queue, worker_id="public-reader", browser=FakeBrowser())
        self.assertEqual(result["status"], "COMPLETED")
        saved = get_public_web_output(self.queue, job["job_id"])
        self.assertEqual(saved["output"]["links"][0]["url"], "https://example.org/primary")
        rows = self.queue.connection.execute("SELECT event.status,record.source_uri FROM evidence_records AS record JOIN evidence_status_events AS event ON event.sequence=(SELECT MAX(latest.sequence) FROM evidence_status_events AS latest WHERE latest.evidence_id=record.evidence_id) WHERE record.task_id=?",
            ("task-search",)).fetchall()
        self.assertEqual(len(rows), 2)
        self.assertTrue(all(row["status"] == "UNVERIFIED" for row in rows))

    def test_read_worker_redacts_and_persists_page_text(self):
        job = enqueue_public_web_job(self.queue, task_id="task-read", operation="read", url="https://example.org/page")
        result = process_one_public_web_job(self.queue, worker_id="reader", browser=FakeBrowser())
        self.assertEqual(result["status"], "COMPLETED")
        output = get_public_web_output(self.queue, job["job_id"])["output"]
        self.assertIn("[REDACTED]", output["text"])
        self.assertNotIn("should-be-redacted", output["text"])
        evidence = self.queue.connection.execute("SELECT record.excerpt,event.status FROM evidence_records AS record JOIN evidence_status_events AS event ON event.sequence=(SELECT MAX(latest.sequence) FROM evidence_status_events AS latest WHERE latest.evidence_id=record.evidence_id) WHERE record.task_id=?",
            ("task-read",)).fetchone()
        self.assertEqual(evidence["status"], "UNVERIFIED")
        self.assertIn("[REDACTED]", evidence["excerpt"])
        self.assertLessEqual(len(evidence["excerpt"]), 3000)

    def test_browser_error_stops_unknown_failure(self):
        class Broken:
            def read(self, url):
                raise PublicBrowserError("public_browser_navigation_failed")
        enqueue_public_web_job(self.queue, task_id="task-fail", operation="read", url="https://example.org")
        result = process_one_public_web_job(self.queue, worker_id="reader", browser=Broken())
        self.assertEqual(result["status"], "DEAD")
        self.assertTrue(result["stop_required"])


if __name__ == "__main__":
    unittest.main()
