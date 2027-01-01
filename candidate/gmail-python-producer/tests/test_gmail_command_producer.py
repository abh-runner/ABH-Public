from __future__ import annotations

import base64
import hashlib
import hmac
import json
import unittest

from autonomous_bounty_hunter.gmail_command_producer import (
    ENQUEUE_DOMAIN,
    GmailCommandProducer,
    GmailProducerError,
)


TEST_KEY = "test-" + "bridge-" + "key-" + "at-least-32-bytes-long"
NOW = 1_800_000_000_000
IDEMPOTENCY_KEY = "gmail-draft-idempotency-0001"


def signed_transport(calls, *, status=200, kind="accepted"):
    def transport(url, body, headers, timeout):
        envelope = json.loads(body)
        unsigned = {key: value for key, value in envelope.items() if key != "signature"}
        canonical = json.dumps(
            unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")
        expected = base64.urlsafe_b64encode(
            hmac.new(TEST_KEY.encode("utf-8"), ENQUEUE_DOMAIN + canonical, hashlib.sha256).digest()
        ).decode("ascii").rstrip("=")
        if not hmac.compare_digest(envelope["signature"], expected):
            raise AssertionError("signature_mismatch")
        calls.append({
            "url": url,
            "headers": dict(headers),
            "timeout": timeout,
            "envelope": envelope,
        })
        result = {"kind": kind, "commandId": envelope["commandId"]}
        return status, json.dumps(result).encode("utf-8")
    return transport


class GmailCommandProducerTests(unittest.TestCase):
    def producer(self, transport, *, now_ms=lambda: NOW):
        return GmailCommandProducer(
            "https://gmail-bridge.example.workers.dev",
            TEST_KEY,
            transport=transport,
            now_ms=now_ms,
        )

    def enqueue(self, producer, **changes):
        values = {
            "recipient": "buyer@example.com",
            "subject": "Approved draft",
            "body": "Hello, this is a draft for owner review.",
            "idempotency_key": IDEMPOTENCY_KEY,
            "owner_approved": True,
        }
        values.update(changes)
        return producer.enqueue_draft(**values)

    def test_enqueues_only_a_signed_create_draft_command(self):
        calls = []
        receipt = self.enqueue(self.producer(signed_transport(calls)))
        self.assertEqual(receipt.kind, "accepted")
        self.assertEqual(receipt.action, "CREATE_DRAFT")
        self.assertEqual(receipt.idempotency_key, IDEMPOTENCY_KEY)
        self.assertEqual(len(receipt.command_id), 32)
        self.assertEqual(calls[0]["url"], "https://gmail-bridge.example.workers.dev/internal/bridge/enqueue")
        self.assertEqual(calls[0]["headers"]["Content-Type"], "application/json")
        self.assertEqual(calls[0]["timeout"], 8.0)
        envelope = calls[0]["envelope"]
        self.assertEqual(envelope["type"], "ENQUEUE")
        self.assertEqual(envelope["issuer"], "abh-enqueue-producer")
        self.assertEqual(envelope["audience"], "abh-command-queue")
        self.assertEqual(envelope["clientId"], "abh-command-producer")
        self.assertEqual(envelope["action"], "CREATE_DRAFT")
        self.assertEqual(envelope["payload"]["to"], "buyer@example.com")
        self.assertNotIn("fingerprint", envelope)
        self.assertEqual(envelope["expiresAtMs"] - envelope["issuedAtMs"], 120_000)

    def test_python_hmac_matches_shared_worker_enqueue_golden_vector(self):
        calls = []
        receipt = self.enqueue(self.producer(signed_transport(calls)))
        self.assertEqual(receipt.command_id, "c89698c34d143f237be3b78eda69e00b")
        self.assertEqual(
            calls[0]["envelope"]["signature"],
            "CxuCXorE8wzIiE3uE2e5hxIJdCL9_ZZ2AKwrHYbDH6w",
        )

    def test_same_idempotency_key_produces_stable_command_id_across_retries(self):
        calls = []
        times = iter((NOW, NOW + 1000))
        producer = self.producer(signed_transport(calls), now_ms=lambda: next(times))
        first = self.enqueue(producer)
        second = self.enqueue(producer)
        self.assertEqual(first.command_id, second.command_id)
        self.assertNotEqual(calls[0]["envelope"]["signature"], calls[1]["envelope"]["signature"])
        self.assertNotEqual(calls[0]["envelope"]["issuedAtMs"], calls[1]["envelope"]["issuedAtMs"])
        self.assertEqual(calls[0]["envelope"]["payload"], calls[1]["envelope"]["payload"])

    def test_duplicate_response_is_reported_without_creating_a_second_command(self):
        calls = []
        receipt = self.enqueue(self.producer(signed_transport(calls, kind="duplicate")))
        self.assertEqual(receipt.kind, "duplicate")
        self.assertEqual(len(calls), 1)

    def test_owner_approval_is_required_before_transport(self):
        calls = []
        with self.assertRaisesRegex(PermissionError, "owner_approval"):
            self.enqueue(self.producer(signed_transport(calls)), owner_approved=False)
        self.assertEqual(calls, [])

    def test_outbound_guard_blocks_credentials_without_exposing_content(self):
        calls = []
        token = "gh" + "p_" + "a" * 32
        with self.assertRaises(GmailProducerError) as caught:
            self.enqueue(self.producer(signed_transport(calls)), body="Please use token " + token)
        self.assertEqual(caught.exception.code, "outbound_content_blocked")
        self.assertNotIn(token, str(caught.exception))
        self.assertEqual(calls, [])

    def test_recipient_subject_and_body_are_bounded(self):
        calls = []
        producer = self.producer(signed_transport(calls))
        invalid = (
            {"recipient": "not-an-email"},
            {"subject": "bad\nsubject"},
            {"subject": "x" * 201},
            {"body": "x" * (16 * 1024 + 1)},
            {"body": "bad\x00body"},
        )
        for changes in invalid:
            with self.subTest(changes=tuple(changes)):
                with self.assertRaises(GmailProducerError):
                    self.enqueue(producer, **changes)
        self.assertEqual(calls, [])

    def test_invalid_unicode_draft_text_is_rejected_without_leaking_content(self):
        calls = []
        producer = self.producer(signed_transport(calls))
        with self.assertRaises(GmailProducerError) as caught:
            self.enqueue(producer, subject=chr(0xD800))
        self.assertEqual(caught.exception.code, "draft_text_invalid")
        with self.assertRaises(GmailProducerError) as caught:
            self.enqueue(producer, body=chr(0xD800))
        self.assertEqual(caught.exception.code, "draft_text_invalid")
        self.assertEqual(calls, [])

    def test_invalid_idempotency_key_and_endpoint_fail_closed(self):
        calls = []
        producer = self.producer(signed_transport(calls))
        with self.assertRaisesRegex(GmailProducerError, "idempotency_key_invalid"):
            self.enqueue(producer, idempotency_key="raw recipient@example.com")
        for endpoint in (
            "http://gmail-bridge.example.workers.dev",
            "https://user:password@gmail-bridge.example.workers.dev",
            "https://gmail-bridge.example.workers.dev?next=other",
            "https://gmail-bridge.example.workers.dev/other/path",
        ):
            with self.subTest(endpoint=endpoint):
                with self.assertRaisesRegex(GmailProducerError, "endpoint_invalid"):
                    GmailCommandProducer(endpoint, TEST_KEY, transport=signed_transport(calls))
        self.assertEqual(calls, [])

    def test_idempotency_conflict_is_sanitized(self):
        calls = []
        producer = self.producer(signed_transport(calls, status=409))
        with self.assertRaises(GmailProducerError) as caught:
            self.enqueue(producer)
        self.assertEqual(caught.exception.code, "idempotency_conflict")
        self.assertNotIn("buyer@example.com", str(caught.exception))

    def test_remote_and_malformed_responses_fail_closed(self):
        calls = []
        with self.assertRaises(GmailProducerError) as caught:
            self.enqueue(self.producer(signed_transport(calls, status=503)))
        self.assertEqual(caught.exception.code, "remote_unavailable")

        def malformed(_url, _body, _headers, _timeout):
            return 200, b'{"kind":"accepted","commandId":"wrong"}'
        with self.assertRaises(GmailProducerError) as caught:
            self.enqueue(self.producer(malformed))
        self.assertEqual(caught.exception.code, "response_invalid")

    def test_environment_uses_dedicated_enqueue_secret_name(self):
        from unittest.mock import patch
        calls = []
        values = {
            "ABH_GMAIL_BRIDGE_URL": "https://gmail-bridge.example.workers.dev",
            "ABH_GMAIL_ENQUEUE_SECRET": TEST_KEY,
        }
        with patch.dict("os.environ", values, clear=True):
            producer = GmailCommandProducer.from_environment(
                transport=signed_transport(calls), now_ms=lambda: NOW,
            )
        receipt = self.enqueue(producer)
        self.assertEqual(receipt.kind, "accepted")
        self.assertEqual(len(calls), 1)

    def test_missing_environment_configuration_is_rejected(self):
        from unittest.mock import patch
        with patch.dict("os.environ", {}, clear=True):
            with self.assertRaisesRegex(GmailProducerError, "producer_not_configured"):
                GmailCommandProducer.from_environment()


if __name__ == "__main__":
    unittest.main()
