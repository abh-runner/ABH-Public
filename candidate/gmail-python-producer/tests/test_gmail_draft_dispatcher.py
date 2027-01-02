from __future__ import annotations

import json
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

from autonomous_bounty_hunter.gmail_draft_approval import (
    approval_insert_sql,
    approval_revocation_sql,
    build_approval_row,
    canonical,
    sha256_hex,
)
from autonomous_bounty_hunter.gmail_command_producer import GmailProducerError
from gmail_draft_dispatcher import dispatch_approved_gmail_draft

MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations"
KEY = "synthetic-owner-approval-key-at-least-32-bytes"
NOW = datetime(2027, 1, 2, 12, 0, tzinfo=timezone.utc)


class FakeStatement:
    def __init__(self, db, sql):
        self.db, self.sql, self.params = db, sql, ()

    def bind(self, *params):
        self.params = params
        return self

    async def first(self):
        if "FROM abh_gmail_draft_approvals" in self.sql:
            return self.db.approvals.get(self.params[0])
        if "FROM abh_commercial_offer_drafts" in self.sql:
            return self.db.drafts.get(self.params[0])
        if "FROM abh_gmail_draft_approval_revocations" in self.sql:
            return {"revocation_id": "revoked"} if self.params[0] in self.db.revoked else None
        raise AssertionError("unexpected query")


class FakeDatabase:
    def __init__(self):
        self.approvals = {}
        self.drafts = {}
        self.revoked = set()

    def prepare(self, sql):
        return FakeStatement(self, sql)


class FakeProducer:
    def __init__(self, *, failure=None, kinds=("accepted",)):
        self.calls = []
        self.failure = failure
        self.kinds = list(kinds)

    def enqueue_draft(self, **kwargs):
        self.calls.append(kwargs)
        if self.failure:
            raise self.failure
        kind = self.kinds.pop(0) if self.kinds else "duplicate"
        return SimpleNamespace(kind=kind, command_id="command-" + kwargs["owner_approval"]["approvalId"][:8])


def fixture(*, approved_at=NOW - timedelta(minutes=1), ttl=timedelta(hours=2)):
    db = FakeDatabase()
    base = {
        "lead_id": "lead-approval-test",
        "source_url": "https://github.com/example/repo/issues/7",
        "source_title": "Fix integration test failure",
        "outreach_message_draft": "Hello, I noticed this verified issue and can prepare a scoped fix with tests.",
        "status": "DRAFT_NEEDS_OWNER_REVIEW",
        "external_action_authorized": False,
    }
    content_hash = sha256_hex(canonical(base))
    draft = {**base, "content_hash": content_hash}
    draft_id = "lead-approval-test:" + content_hash
    draft_row = {
        "draft_id": draft_id,
        "content_hash": content_hash,
        "draft_json": json.dumps(draft, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
        "status": "DRAFT_NEEDS_OWNER_REVIEW",
    }
    approval = build_approval_row(
        draft_row=draft_row,
        recipient="owner-approved@example.com",
        subject="Scoped integration proposal",
        approved_by="owner-test",
        approved_at=approved_at,
        ttl=ttl,
        key=KEY,
    )
    draft_row["status"] = "APPROVED_FOR_CONTACT"
    db.drafts[draft_id] = draft_row
    db.approvals[approval["approval_id"]] = approval
    return db, approval, draft_row


class GmailDraftDispatcherTests(unittest.IsolatedAsyncioTestCase):
    async def test_dispatch_requires_persisted_approval_and_passes_only_bound_draft(self):
        db, approval, draft_row = fixture()
        producer = FakeProducer()
        result = await dispatch_approved_gmail_draft(db, approval["approval_id"], producer=producer, approval_key=KEY, now=NOW)
        self.assertEqual(result["status"], "QUEUED")
        self.assertEqual(result["approval_id"], approval["approval_id"])
        self.assertEqual(result["draft_id"], draft_row["draft_id"])
        self.assertFalse(result["gmail_action"])
        self.assertEqual(len(producer.calls), 1)
        self.assertEqual(producer.calls[0]["recipient"], "owner-approved@example.com")
        self.assertEqual(producer.calls[0]["subject"], "Scoped integration proposal")
        self.assertEqual(producer.calls[0]["body"], json.loads(draft_row["draft_json"])["outreach_message_draft"])
        self.assertEqual(producer.calls[0]["owner_approval"]["approvalId"], approval["approval_id"])
        self.assertNotIn("outreach_message_draft", approval["approval_json"])
        self.assertNotIn(json.loads(draft_row["draft_json"])["outreach_message_draft"], approval["approval_json"])

    async def test_missing_expired_revoked_and_changed_approvals_fail_before_enqueue(self):
        db, approval, draft_row = fixture()
        producer = FakeProducer()
        with self.assertRaisesRegex(RuntimeError, "approval_not_found"):
            await dispatch_approved_gmail_draft(db, "0" * 32, producer=producer, approval_key=KEY, now=NOW)
        db.revoked.add(approval["approval_id"])
        with self.assertRaisesRegex(RuntimeError, "approval_revoked"):
            await dispatch_approved_gmail_draft(db, approval["approval_id"], producer=producer, approval_key=KEY, now=NOW)
        db.revoked.clear()
        draft_row["draft_json"] = draft_row["draft_json"].replace("scoped fix", "different fix")
        with self.assertRaisesRegex(RuntimeError, "commercial_draft_hash_mismatch"):
            await dispatch_approved_gmail_draft(db, approval["approval_id"], producer=producer, approval_key=KEY, now=NOW)
        self.assertEqual(producer.calls, [])

        expired_db, expired, _ = fixture(approved_at=NOW - timedelta(hours=3), ttl=timedelta(hours=1))
        with self.assertRaisesRegex(RuntimeError, "approval_expired"):
            await dispatch_approved_gmail_draft(expired_db, expired["approval_id"], producer=producer, approval_key=KEY, now=NOW)
        self.assertEqual(producer.calls, [])

    async def test_retries_reuse_the_same_persisted_approval_idempotency_key(self):
        db, approval, _ = fixture()
        producer = FakeProducer(kinds=("accepted", "duplicate"))
        first = await dispatch_approved_gmail_draft(db, approval["approval_id"], producer=producer, approval_key=KEY, now=NOW)
        second = await dispatch_approved_gmail_draft(db, approval["approval_id"], producer=producer, approval_key=KEY, now=NOW)
        self.assertEqual((first["status"], second["status"]), ("QUEUED", "DUPLICATE"))
        self.assertEqual(producer.calls[0]["owner_approval"], producer.calls[1]["owner_approval"])

    async def test_ambiguous_transport_keeps_approval_retriable_with_same_id(self):
        db, approval, _ = fixture()
        producer = FakeProducer(failure=GmailProducerError("transport_unavailable"))
        result = await dispatch_approved_gmail_draft(db, approval["approval_id"], producer=producer, approval_key=KEY, now=NOW)
        self.assertEqual(result["status"], "ENQUEUE_OUTCOME_UNKNOWN")
        self.assertTrue(result["retry_with_same_approval_id"])
        self.assertEqual(result["approval_id"], approval["approval_id"])
        self.assertFalse(result["gmail_action"])

    async def test_migration_persists_approval_and_revocation_append_only(self):
        connection = sqlite3.connect(":memory:")
        connection.execute("PRAGMA foreign_keys=ON")
        migrations = MIGRATIONS
        connection.executescript((migrations / "0016_commercial_offer_drafts.sql").read_text())
        connection.executescript((migrations / "0040_gmail_draft_approvals.sql").read_text())
        db, approval, draft_row = fixture()
        connection.execute(
            """INSERT INTO abh_commercial_offer_drafts
               (draft_id,lead_id,source_url,source_title,content_hash,draft_json,status,created_at)
               VALUES(?,?,?,?,?,?,?,?)""",
            (draft_row["draft_id"], "lead-approval-test", "https://github.com/example/repo/issues/7",
             "Fix integration test failure", draft_row["content_hash"], draft_row["draft_json"],
             "DRAFT_NEEDS_OWNER_REVIEW", NOW.isoformat()),
        )
        connection.execute(approval_insert_sql(approval))
        status = connection.execute(
            "SELECT status FROM abh_commercial_offer_drafts WHERE draft_id=?", (draft_row["draft_id"],)
        ).fetchone()[0]
        self.assertEqual(status, "APPROVED_FOR_CONTACT")
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("UPDATE abh_gmail_draft_approvals SET approved_by='other' WHERE approval_id=?", (approval["approval_id"],))
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM abh_gmail_draft_approvals WHERE approval_id=?", (approval["approval_id"],))
        revocation = approval_revocation_sql(approval_id=approval["approval_id"], revoked_by="owner-test", reason="withdrawn", revoked_at=NOW)
        connection.execute(revocation)
        with self.assertRaises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM abh_gmail_draft_approval_revocations WHERE approval_id=?", (approval["approval_id"],))

        replacement = build_approval_row(
            draft_row={**draft_row, "status": "APPROVED_FOR_CONTACT"},
            recipient="owner-approved@example.com",
            subject="Replacement approval",
            approved_by="owner-test",
            approved_at=NOW,
            ttl=timedelta(hours=1),
            key=KEY,
        )
        connection.execute(approval_insert_sql(replacement))
        with self.assertRaises(sqlite3.IntegrityError):
            duplicate = build_approval_row(
                draft_row={**draft_row, "status": "APPROVED_FOR_CONTACT"},
                recipient="owner-approved@example.com",
                subject="Concurrent approval",
                approved_by="owner-test",
                approved_at=NOW + timedelta(minutes=1),
                ttl=timedelta(hours=1),
                key=KEY,
            )
            connection.execute(approval_insert_sql(duplicate))


if __name__ == "__main__":
    unittest.main()
