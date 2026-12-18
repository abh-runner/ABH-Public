import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from autonomous_bounty_hunter.automation_rescue import (
    RetryPolicy,
    decide_retry,
    fail_job_with_policy,
)
from autonomous_bounty_hunter.job_queue import SQLiteJobQueue

NOW = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)


class RetryPolicyTests(unittest.TestCase):
    def test_transient_http_status_is_retryable(self):
        decision = decide_retry(1, status_code=503)
        self.assertTrue(decision.retry)
        self.assertEqual(decision.delay_seconds, 1.0)
        self.assertEqual(decision.reason, "retryable_http_status")

    def test_client_error_is_not_retryable(self):
        decision = decide_retry(1, status_code=400)
        self.assertFalse(decision.retry)
        self.assertEqual(decision.reason, "non_retryable_http_status")

    def test_only_allowlisted_transport_errors_are_retryable(self):
        self.assertTrue(decide_retry(1, error_kind="timeout").retry)
        self.assertFalse(decide_retry(1, error_kind="unknown").retry)

    def test_backoff_and_retry_after_are_bounded(self):
        policy = RetryPolicy(max_attempts=4, base_delay_seconds=2, max_delay_seconds=5)
        self.assertEqual(decide_retry(2, policy, status_code=503).delay_seconds, 4.0)
        self.assertEqual(
            decide_retry(1, policy, status_code=429, retry_after_seconds=100).delay_seconds,
            5.0,
        )

    def test_attempt_limit_and_invalid_values_fail_closed(self):
        policy = RetryPolicy(max_attempts=2)
        self.assertFalse(decide_retry(2, policy, status_code=503).retry)
        with self.assertRaises(ValueError):
            RetryPolicy(max_attempts=0)
        with self.assertRaises(ValueError):
            decide_retry(0)
        with self.assertRaises(ValueError):
            decide_retry(1, status_code=700)
        with self.assertRaises(ValueError):
            decide_retry(1, status_code=429, retry_after_seconds=-1)


class QueueIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.queue = SQLiteJobQueue(Path(self.temp.name) / "queue.sqlite3")

    def tearDown(self):
        self.queue.close()
        self.temp.cleanup()

    def claim_job(self, *, max_attempts=3):
        self.queue.enqueue(
            "rescue.test",
            {"case": "fixture"},
            idempotency_key=f"case-{max_attempts}-{self._testMethodName}",
            max_attempts=max_attempts,
            now=NOW,
        )
        return self.queue.claim("rescue-worker", now=NOW)

    def test_503_schedules_retry_in_existing_queue(self):
        job = self.claim_job()
        result = fail_job_with_policy(
            self.queue, job.job_id, "rescue-worker", job.lease_token,
            error_code="http_503", status_code=503, now=NOW,
        )
        self.assertTrue(result.decision.retry)
        self.assertEqual(result.queue_status, "PENDING")
        self.assertEqual(self.queue.get(job.job_id).available_at, NOW + timedelta(seconds=1))

    def test_400_goes_to_dead_letter_without_retry(self):
        job = self.claim_job()
        result = fail_job_with_policy(
            self.queue, job.job_id, "rescue-worker", job.lease_token,
            error_code="http_400", status_code=400, now=NOW,
        )
        self.assertFalse(result.decision.retry)
        self.assertEqual(result.queue_status, "DEAD")

    def test_retry_after_is_capped_before_queue_scheduling(self):
        job = self.claim_job()
        policy = RetryPolicy(max_delay_seconds=4)
        result = fail_job_with_policy(
            self.queue, job.job_id, "rescue-worker", job.lease_token,
            error_code="http_429", status_code=429,
            retry_after_seconds=1000, policy=policy, now=NOW,
        )
        self.assertEqual(result.queue_status, "PENDING")
        self.assertEqual(self.queue.get(job.job_id).available_at, NOW + timedelta(seconds=4))

    def test_queue_attempt_limit_caps_custom_policy(self):
        job = self.claim_job(max_attempts=1)
        policy = RetryPolicy(max_attempts=5)
        result = fail_job_with_policy(
            self.queue, job.job_id, "rescue-worker", job.lease_token,
            error_code="http_503", status_code=503, policy=policy, now=NOW,
        )
        self.assertFalse(result.decision.retry)
        self.assertEqual(result.decision.reason, "attempt_limit_reached")
        self.assertEqual(result.queue_status, "DEAD")

    def test_unknown_transport_error_does_not_retry(self):
        job = self.claim_job()
        result = fail_job_with_policy(
            self.queue, job.job_id, "rescue-worker", job.lease_token,
            error_code="unknown_error", error_kind="unknown", now=NOW,
        )
        self.assertFalse(result.decision.retry)
        self.assertEqual(result.queue_status, "DEAD")


if __name__ == "__main__":
    unittest.main()
