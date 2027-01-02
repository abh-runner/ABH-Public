from __future__ import annotations

import base64
import hashlib
import hmac
import json
import unittest
from datetime import datetime, timedelta, timezone

from autonomous_bounty_hunter.gmail_command_producer import (
    ENQUEUE_DOMAIN,
    GmailCommandProducer,
    GmailProducerError,
)
from autonomous_bounty_hunter.gmail_draft_approval import (
    approval_envelope,
    build_approval_row,
    canonical,
)

TEST_KEY = "test-" + "bridge-" + "key-" + "at-least-32-bytes-long"
OWNER_KEY = "test-" + "owner-" + "approval-" + "key-at-least-32-bytes"
NOW = 1_800_000_000_000
BODY = "Hello, this is a draft for owner review."


def make_approval(*, recipient="buyer@example.com", subject="Approved draft", body=BODY,
                  approved_at_ms=NOW - 60_000, ttl=timedelta(hours=6)):
    base = {"lead_id": "lead-test", "outreach_message_draft": body}
    content_hash = hashlib.sha256(canonical(base).encode("utf-8")).hexdigest()
    draft = {**base, "content_hash": content_hash}
    row = {
        "draft_id": "lead-test:" + content_hash,
        "content_hash": content_hash,
        "draft_json": json.dumps(draft, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
        "status": "DRAFT_NEEDS_OWNER_REVIEW",
    }
    approval = build_approval_row(
        draft_row=row,
        recipient=recipient,
        subject=subject,
        approved_by="owner-test",
        approved_at=datetime.fromtimestamp(approved_at_ms / 1000, tz=timezone.utc),
        ttl=ttl,
        key=OWNER_KEY,
    )
    return row["draft_id"], approval_envelope(approval)


def signed_transport(calls, *, status=200, kind="accepted"):
    def transport(url, body, headers, timeout):
        envelope = json.loads(body)
        unsigned = {key: value for key, value in envelope.items() if key != "signature"}
        canonical_bytes = json.dumps(
            unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")
        expected = base64.urlsafe_b64encode(
            hmac.new(TEST_KEY.encode("utf-8"), ENQUEUE_DOMAIN + canonical_bytes, hashlib.sha256).digest()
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
            approval_key=OWNER_KEY,
            transport=transport,
            now_ms=now_ms,
        )

    def enqueue(self, producer, **changes):
        values = {
            "recipient": "buyer@example.com",
            "subject": "Approved draft",
            "body": BODY,
        }
        values.update({key: value for key, value in changes.items() if key != "owner_approval"})
        draft_id, approval = make_approval()
        if "owner_approval" in changes:
            approval = changes["owner_approval"]
        return producer.enqueue_draft(
            draft_id=draft_id,
            recipient=values["recipient"],
            subject=values["subject"],
            body=values["body"],
            owner_approval=approval,
        )

    def test_enqueues_only_a_signed_create_draft_bound_to_owner_approval(self):
        calls = []
        receipt = self.enqueue(self.producer(signed_transport(calls)))
        self.assertEqual(receipt.kind, "accepted")
        self.assertEqual(receipt.action, "CREATE_DRAFT")
        self.assertEqual(receipt.idempotency_key, calls[0]["envelope"]["ownerApproval"]["approvalId"])
        self.assertEqual(len(receipt.command_id), 32)
        envelope = calls[0]["envelope"]
        self.assertEqual(envelope["type"], "ENQUEUE")
        self.assertEqual(envelope["action"], "CREATE_DRAFT")
        self.assertEqual(envelope["draftId"], envelope["ownerApproval"]["approval"]["draft_id"])
        self.assertEqual(envelope["ownerApproval"]["approval"]["recipient"], "buyer@example.com")
        self.assertEqual(envelope["payload"]["to"], "buyer@example.com")
        self.assertEqual(envelope["idempotencyKey"], envelope["ownerApproval"]["approvalId"])
        self.assertNotIn("owner_approved", envelope)
        self.assertNotIn("fingerprint", envelope)
        self.assertEqual(envelope["expiresAtMs"] - envelope["issuedAtMs"], 120_000)

    def test_same_persisted_approval_produces_stable_command_id_across_retries(self):
        calls = []
        times = iter((NOW, NOW + 1000))
        producer = self.producer(signed_transport(calls), now_ms=lambda: next(times))
        first = self.enqueue(producer)
        second = self.enqueue(producer)
        self.assertEqual(first.command_id, second.command_id)
        self.assertNotEqual(calls[0]["envelope"]["signature"], calls[1]["envelope"]["signature"])
        self.assertNotEqual(calls[0]["envelope"]["issuedAtMs"], calls[1]["envelope"]["issuedAtMs"])
        self.assertEqual(calls[0]["envelope"]["ownerApproval"], calls[1]["envelope"]["ownerApproval"])
        self.assertEqual(calls[0]["envelope"]["idempotencyKey"], calls[1]["envelope"]["idempotencyKey"])

    def test_duplicate_response_is_reported_without_creating_a_second_command(self):
        calls = []
        receipt = self.enqueue(self.producer(signed_transport(calls, kind="duplicate")))
        self.assertEqual(receipt.kind, "duplicate")
        self.assertEqual(len(calls), 1)

    def test_missing_or_invalid_owner_approval_blocks_before_transport(self):
        calls = []
        producer = self.producer(signed_transport(calls))
        with self.assertRaisesRegex(GmailProducerError, "approval_envelope_schema_invalid"):
            self.enqueue(producer, owner_approval=None)
        draft_id, approval = make_approval()
        with self.assertRaisesRegex(GmailProducerError, "approval_signature_invalid"):
            self.enqueue(producer, owner_approval={**approval, "signature": "0" * 64})
        self.assertEqual(calls, [])

    def test_owner_approval_binds_exact_draft_recipient_subject_and_expiry(self):
        calls = []
        producer = self.producer(signed_transport(calls))
        draft_id, approval = make_approval()
        with self.assertRaisesRegex(GmailProducerError, "approval_contact_binding_mismatch"):
            producer.enqueue_draft(draft_id=draft_id, recipient="other@example.com", subject="Approved draft", body=BODY, owner_approval=approval)
        with self.assertRaisesRegex(GmailProducerError, "approval_body_binding_mismatch"):
            producer.enqueue_draft(draft_id=draft_id, recipient="buyer@example.com", subject="Approved draft", body=BODY + " changed", owner_approval=approval)
        expired_draft_id, expired = make_approval(approved_at_ms=NOW - 7 * 60 * 60 * 1000, ttl=timedelta(hours=1))
        with self.assertRaisesRegex(GmailProducerError, "approval_expired"):
            producer.enqueue_draft(draft_id=expired_draft_id, recipient="buyer@example.com", subject="Approved draft", body=BODY, owner_approval=expired)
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

    def test_invalid_approval_and_endpoint_fail_closed(self):
        calls = []
        producer = self.producer(signed_transport(calls))
        draft_id, approval = make_approval()
        bad_id = {**approval, "approvalId": "not-an-approval-id"}
        with self.assertRaises(GmailProducerError):
            producer.enqueue_draft(draft_id=draft_id, recipient="buyer@example.com", subject="Approved draft", body=BODY, owner_approval=bad_id)
        for endpoint in (
            "http://gmail-bridge.example.workers.dev",
            "https://user:password@gmail-bridge.example.workers.dev",
            "https://gmail-bridge.example.workers.dev?next=other",
            "https://gmail-bridge.example.workers.dev/other/path",
        ):
            with self.subTest(endpoint=endpoint):
                with self.assertRaisesRegex(GmailProducerError, "endpoint_invalid"):
                    GmailCommandProducer(endpoint, TEST_KEY, approval_key=OWNER_KEY, transport=signed_transport(calls))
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

    def test_environment_uses_separate_enqueue_and_owner_verifier_keys(self):
        from unittest.mock import patch
        calls = []
        values = {
            "ABH_GMAIL_BRIDGE_URL": "https://gmail-bridge.example.workers.dev",
            "ABH_GMAIL_ENQUEUE_SECRET": TEST_KEY,
            "ABH_GMAIL_DRAFT_APPROVAL_HMAC_KEY": OWNER_KEY,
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
