import asyncio
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from customer_communication_ledger import CustomerCommunicationLedger
from customer_communication_policy import evaluate_outbound_message


NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
HASH_KEY = b"test-only-recipient-hash-key-32-bytes-minimum"


class Statement:
    def __init__(self, db, sql):
        self.db, self.sql, self.params = db, sql, ()

    def bind(self, *params):
        self.params = params
        return self

    async def first(self):
        row = self.db.execute(self.sql, self.params).fetchone()
        return dict(row) if row is not None else None

    async def run(self):
        cursor = self.db.execute(self.sql, self.params)
        self.db.commit()
        return {"meta": {"changes": cursor.rowcount}}

    async def all(self):
        cursor = self.db.execute(self.sql, self.params)
        rows = cursor.fetchall()
        self.db.commit()
        return {"results": [dict(row) for row in rows], "meta": {"changes": cursor.rowcount}}


class SQLiteD1:
    def __init__(self, path):
        self.connection = sqlite3.connect(path, timeout=10)
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")

    def prepare(self, sql):
        return Statement(self.connection, sql)

    def close(self):
        self.connection.close()


def make_policy(**changes):
    policy = {
        "enabled": True, "unattended_send_enabled": True, "currency": "USD",
        "min_amount_minor": 1000, "max_amount_minor": 100000,
        "max_messages_per_recipient_per_day": 2, "max_messages_global_per_day": 10,
        "quiet_start_utc": 22, "quiet_end_utc": 7,
    }
    policy.update(changes)
    return policy


def make_message(**changes):
    message = {
        "action": "reply_to_inbound", "recipient": "client@example.com",
        "recipient_approved": True, "contact_basis": "explicit_opt_in",
        "opt_out": False, "suppressed": False, "amount_minor": 25000,
        "currency": "USD", "inbound_message_id": "in-1",
        "body_text": "I will investigate and reply shortly.", "flags": [],
    }
    message.update(changes)
    return message


async def _async_result(value):
    return value


class CustomerCommunicationLedgerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name) / "ledger.sqlite")
        self.db = SQLiteD1(self.path)
        migration = Path(__file__).parents[1] / "migrations" / "0039_customer_communication_ledger.sql"
        self.db.connection.executescript(migration.read_text(encoding="utf-8"))
        self.db.connection.commit()
        self.ledger = CustomerCommunicationLedger(self.db, recipient_hash_key=HASH_KEY)

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()

    def run_async(self, coro):
        return asyncio.run(coro)

    def reserve(self, *, key="msg-1", message=None, policy=None):
        return self.run_async(self.ledger.evaluate_and_reserve(
            policy or make_policy(), message or make_message(),
            idempotency_key=key, now=NOW,
        ))

    def test_idempotency_key_rejects_raw_addresses_and_free_text(self):
        for key in ("client@example.com", "has spaces", "line\\nbreak", ""):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "idempotency_key_invalid"):
                self.reserve(key=key)

    def test_unknown_action_is_canonicalized_without_persisting_raw_text(self):
        result = self.reserve(message=make_message(action="custom action client@example.com"))
        self.assertEqual(result["status"], "ESCALATE")
        row = self.db.connection.execute(
            "SELECT action FROM abh_customer_communication_outbox WHERE idempotency_key='msg-1'"
        ).fetchone()
        self.assertEqual(row[0], "invalid")

    def test_policy_allow_never_grants_send_authority(self):
        decision = evaluate_outbound_message(
            make_policy(), make_message(),
            counters={"recipient_sent_today": 0, "global_sent_today": 0},
            now=NOW,
        )
        self.assertEqual(decision["status"], "ALLOW")
        self.assertFalse(decision["send_authorized"])

    def test_allowed_message_is_reserved_but_not_send_authorized(self):
        result = self.reserve()
        self.assertEqual((result["status"], result["state"]), ("RESERVED", "RESERVED"))
        self.assertFalse(result["send_authorized"])
        self.assertEqual(self.db.connection.execute(
            "SELECT COUNT(*) FROM abh_customer_communication_events"
        ).fetchone()[0], 1)

    def test_denial_and_escalation_are_persisted_without_quota_use(self):
        denied = self.reserve(key="deny", message=make_message(opt_out=True))
        escalated = self.reserve(key="escalate", message=make_message(flags=["refund_or_credit"]))
        self.assertEqual(denied["state"], "DENIED")
        self.assertEqual(escalated["state"], "ESCALATED")
        self.assertEqual(self.run_async(self.ledger._count(utc_day=NOW.date().isoformat())), 0)

    def test_exact_replay_returns_existing_reservation(self):
        first = self.reserve()
        second = self.reserve()
        self.assertEqual(first["status"], "RESERVED")
        self.assertEqual(second["status"], "REPLAY")
        self.assertEqual(self.db.connection.execute(
            "SELECT COUNT(*) FROM abh_customer_communication_outbox"
        ).fetchone()[0], 1)

    def test_reused_idempotency_key_with_changed_body_conflicts(self):
        self.reserve()
        result = self.reserve(message=make_message(body_text="A different message"))
        self.assertEqual(result["status"], "IDEMPOTENCY_CONFLICT")

    def test_denial_insert_race_replays_existing_allow_reservation(self):
        message = make_message()
        ledger = CustomerCommunicationLedger(
            database=type("ConflictDB", (), {
                "prepare": lambda self, sql: type("ConflictStatement", (), {
                    "bind": lambda self, *params: self,
                    "run": lambda self: _async_result({"meta": {"changes": 0}}),
                })()
            })(),
            recipient_hash_key=HASH_KEY,
        )
        existing = {
            "recipient_key_hash": ledger._recipient_hash(message["recipient"]),
            "message_sha256": ledger._message_hash(message),
            "policy_version": "abh-customer-communication-v1",
            "action": message["action"],
            "decision": "ALLOW",
            "reason": "within_approved_policy",
            "state": "RESERVED",
        }
        calls = 0

        async def raced_lookup(_idempotency_key):
            nonlocal calls
            calls += 1
            return None if calls == 1 else existing

        ledger._existing = raced_lookup
        result = self.run_async(ledger.evaluate_and_reserve(
            make_policy(), message, idempotency_key="race-key",
            now=NOW.replace(hour=23),
        ))
        self.assertEqual(result, {
            "status": "REPLAY",
            "decision": "ALLOW",
            "reason": "within_approved_policy",
            "state": "RESERVED",
            "send_authorized": False,
        })
        self.assertEqual(calls, 2)

    def test_recipient_quota_is_enforced_by_guarded_insert(self):
        self.assertEqual(self.reserve(key="one")["status"], "RESERVED")
        self.assertEqual(self.reserve(key="two")["status"], "RESERVED")
        result = self.reserve(key="three")
        self.assertEqual((result["status"], result["reason"]), ("DENY", "recipient_daily_limit_reached"))

    def test_recipient_domain_case_variants_share_quota_bucket(self):
        policy = make_policy(max_messages_per_recipient_per_day=1)
        first = self.reserve(key="domain-lower", policy=policy,
                             message=make_message(recipient="client@example.com"))
        second = self.reserve(key="domain-upper", policy=policy,
                              message=make_message(recipient="client@EXAMPLE.COM"))
        self.assertEqual(first["status"], "RESERVED")
        self.assertEqual((second["status"], second["reason"]),
                         ("DENY", "recipient_daily_limit_reached"))
        self.assertFalse(second["send_authorized"])
        self.assertEqual(self.db.connection.execute(
            "SELECT COUNT(*) FROM abh_customer_communication_outbox WHERE state='RESERVED'"
        ).fetchone()[0], 1)

    def test_recipient_hash_preserves_local_part_case(self):
        lower = self.ledger._recipient_hash("client@example.com")
        upper = self.ledger._recipient_hash("Client@example.com")
        self.assertNotEqual(lower, upper)
        self.assertEqual(lower, self.ledger._recipient_hash("client@EXAMPLE.COM"))

    def test_global_quota_is_enforced_across_recipients(self):
        policy = make_policy(max_messages_global_per_day=1)
        self.assertEqual(self.reserve(key="one", policy=policy)["status"], "RESERVED")
        result = self.reserve(key="two", policy=policy, message=make_message(recipient="other@example.com"))
        self.assertEqual((result["status"], result["reason"]), ("DENY", "global_daily_limit_reached"))

    def test_transition_rejects_timestamp_older_than_reservation(self):
        self.reserve()
        changed = self.run_async(self.ledger.transition(
            idempotency_key="msg-1", expected_state="RESERVED", new_state="SENDING",
            reason="provider_attempt_started", now=NOW.replace(day=21),
        ))
        self.assertFalse(changed)
        row = self.db.connection.execute(
            "SELECT state, updated_at FROM abh_customer_communication_outbox WHERE idempotency_key='msg-1'"
        ).fetchone()
        self.assertEqual(row["state"], "RESERVED")
        self.assertEqual(row["updated_at"], NOW.isoformat())

    def test_transition_reason_rejects_free_text(self):
        self.reserve()
        with self.assertRaisesRegex(ValueError, "transition_reason_invalid"):
            self.run_async(self.ledger.transition(
                idempotency_key="msg-1", expected_state="RESERVED", new_state="SENDING",
                reason="sent to client@example.com", now=NOW,
            ))

    def test_transition_sequence_and_event_audit(self):
        self.reserve()
        self.assertTrue(self.run_async(self.ledger.transition(
            idempotency_key="msg-1", expected_state="RESERVED", new_state="SENDING",
            reason="provider_attempt_started", now=NOW,
        )))
        self.assertTrue(self.run_async(self.ledger.transition(
            idempotency_key="msg-1", expected_state="SENDING", new_state="SENT",
            reason="provider_confirmed", now=NOW,
        )))
        self.assertEqual(self.db.connection.execute(
            "SELECT state FROM abh_customer_communication_outbox"
        ).fetchone()[0], "SENT")
        self.assertEqual(self.db.connection.execute(
            "SELECT COUNT(*) FROM abh_customer_communication_events"
        ).fetchone()[0], 3)

    def test_uncertain_cannot_be_automatically_retried(self):
        self.reserve()
        self.run_async(self.ledger.transition(
            idempotency_key="msg-1", expected_state="RESERVED", new_state="SENDING",
            reason="provider_attempt_started", now=NOW,
        ))
        self.assertTrue(self.run_async(self.ledger.transition(
            idempotency_key="msg-1", expected_state="SENDING", new_state="UNCERTAIN",
            reason="provider_outcome_unknown", now=NOW,
        )))
        with self.assertRaisesRegex(ValueError, "communication_state_transition_invalid"):
            self.run_async(self.ledger.transition(
                idempotency_key="msg-1", expected_state="UNCERTAIN", new_state="SENDING",
                reason="retry", now=NOW,
            ))

    def test_recovery_rejects_cutoff_after_current_time(self):
        self.reserve()
        self.run_async(self.ledger.transition(
            idempotency_key="msg-1", expected_state="RESERVED", new_state="SENDING",
            reason="provider_attempt_started", now=NOW,
        ))
        with self.assertRaisesRegex(ValueError, "stale_before_must_not_be_after_now"):
            self.run_async(self.ledger.recover_stale_sending(
                stale_before=NOW.replace(hour=13), now=NOW,
            ))
        state = self.db.connection.execute(
            "SELECT state FROM abh_customer_communication_outbox WHERE idempotency_key='msg-1'"
        ).fetchone()[0]
        self.assertEqual(state, "SENDING")

    def test_stale_sending_is_recovered_as_uncertain_without_retry(self):
        self.reserve()
        self.run_async(self.ledger.transition(
            idempotency_key="msg-1", expected_state="RESERVED", new_state="SENDING",
            reason="provider_attempt_started", now=NOW,
        ))
        recovered = self.run_async(self.ledger.recover_stale_sending(
            stale_before=NOW.replace(hour=13), now=NOW.replace(hour=14),
        ))
        self.assertEqual(recovered, 1)
        state = self.db.connection.execute(
            "SELECT state FROM abh_customer_communication_outbox WHERE idempotency_key='msg-1'"
        ).fetchone()[0]
        self.assertEqual(state, "UNCERTAIN")
        with self.assertRaisesRegex(ValueError, "communication_state_transition_invalid"):
            self.run_async(self.ledger.transition(
                idempotency_key="msg-1", expected_state="UNCERTAIN", new_state="SENDING",
                reason="retry", now=NOW.replace(hour=14),
            ))

    def test_events_are_append_only_and_outbox_identity_is_immutable(self):
        self.reserve()
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.connection.execute(
                "UPDATE abh_customer_communication_events SET reason='rewritten'"
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.connection.execute(
                "UPDATE abh_customer_communication_outbox SET message_sha256=?",
                ("0" * 64,),
            )

    def test_outbox_metadata_cannot_change_without_state_transition(self):
        self.reserve()
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.connection.execute(
                "UPDATE abh_customer_communication_outbox SET last_transition_reason='rewritten'"
            )

    def test_two_connections_cannot_exceed_recipient_quota(self):
        policy = make_policy(max_messages_per_recipient_per_day=1)
        def attempt(key):
            db = SQLiteD1(self.path)
            try:
                ledger = CustomerCommunicationLedger(db, recipient_hash_key=HASH_KEY)
                return asyncio.run(ledger.evaluate_and_reserve(
                    policy, make_message(recipient="same@example.com"),
                    idempotency_key=key, now=NOW,
                ))
            finally:
                db.close()
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(attempt, ["recipient-concurrent-a", "recipient-concurrent-b"]))
        self.assertEqual(sum(result["status"] == "RESERVED" for result in results), 1)
        denied = [result for result in results if result["status"] == "DENY"]
        self.assertEqual(len(denied), 1)
        self.assertEqual(denied[0]["reason"], "recipient_daily_limit_reached")

    def test_two_connections_cannot_exceed_global_quota(self):
        policy = make_policy(max_messages_global_per_day=1)
        def attempt(recipient, key):
            db = SQLiteD1(self.path)
            try:
                ledger = CustomerCommunicationLedger(db, recipient_hash_key=HASH_KEY)
                return asyncio.run(ledger.evaluate_and_reserve(
                    policy, make_message(recipient=recipient),
                    idempotency_key=key, now=NOW,
                ))
            finally:
                db.close()
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(
                lambda args: attempt(*args),
                [("a@example.com", "concurrent-a"), ("b@example.com", "concurrent-b")],
            ))
        self.assertEqual(sum(result["status"] == "RESERVED" for result in results), 1)
        self.assertEqual(sum(result["status"] == "DENY" for result in results), 1)


if __name__ == "__main__":
    unittest.main()
