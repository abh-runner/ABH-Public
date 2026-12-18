"""Regression tests for the append-only evidence ledger."""
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone

from autonomous_bounty_hunter.evidence_ledger import EvidenceError, EvidenceLedger, EvidenceStatus

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


class EvidenceLedgerTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.ledger = EvidenceLedger(self.db)

    def tearDown(self):
        self.db.close()

    def add(self, **overrides):
        values = {
            "task_id": "task-1",
            "claim": "Platform publishes a public payout policy.",
            "source_name": "Official terms",
            "source_uri": "https://example.org/terms",
            "observed_at": NOW,
            "confidence": 0.8,
            "excerpt": "Payouts are processed weekly.",
        }
        values.update(overrides)
        return self.ledger.add(**values)

    def test_new_record_is_unverified_and_has_initial_history(self):
        record = self.add()
        self.assertEqual(record["status"], "UNVERIFIED")
        self.assertEqual(record["confidence"], 0.8)
        self.assertEqual(record["source_uri"], "https://example.org/terms")
        history = self.ledger.history(record["evidence_id"])
        self.assertEqual([event["status"] for event in history], ["UNVERIFIED"])
        self.assertEqual(history[0]["reason"], "initial_status")

    def test_status_change_appends_without_rewriting_original_event(self):
        record = self.add()
        verified = self.ledger.set_status(
            record["evidence_id"], EvidenceStatus.VERIFIED,
            reason="Confirmed against the primary source.",
            observed_at=NOW + timedelta(minutes=1),
        )
        self.assertEqual(verified["status"], "VERIFIED")
        history = self.ledger.history(record["evidence_id"])
        self.assertEqual([event["status"] for event in history], ["UNVERIFIED", "VERIFIED"])
        self.assertEqual(history[0]["reason"], "initial_status")
        self.assertEqual(history[1]["reason"], "Confirmed against the primary source.")

    def test_status_transition_graph_fails_closed(self):
        record = self.add()
        evidence_id = record["evidence_id"]
        self.ledger.set_status(evidence_id, "VERIFIED", reason="Verified.", observed_at=NOW + timedelta(seconds=1))
        with self.assertRaisesRegex(EvidenceError, "invalid_status_transition"):
            self.ledger.set_status(evidence_id, "REJECTED", reason="Conflicting result.", observed_at=NOW + timedelta(seconds=2))
        self.ledger.set_status(evidence_id, "STALE", reason="Policy changed.", observed_at=NOW + timedelta(seconds=3))
        self.ledger.set_status(evidence_id, "REVOKED", reason="Evidence withdrawn.", observed_at=NOW + timedelta(seconds=4))
        with self.assertRaisesRegex(EvidenceError, "invalid_status_transition"):
            self.ledger.set_status(evidence_id, "VERIFIED", reason="Try to revive.", observed_at=NOW + timedelta(seconds=5))

    def test_status_timestamp_cannot_move_backwards(self):
        record = self.add()
        with self.assertRaisesRegex(EvidenceError, "status_timestamp_must_not_move_backwards"):
            self.ledger.set_status(record["evidence_id"], "STALE", reason="Old observation.", observed_at=NOW - timedelta(seconds=1))

    def test_records_and_events_are_immutable_at_database_level(self):
        record = self.add()
        evidence_id = record["evidence_id"]
        with self.assertRaisesRegex(sqlite3.IntegrityError, "append_only"):
            self.db.execute("UPDATE evidence_records SET claim = 'rewritten' WHERE evidence_id = ?", (evidence_id,))
        with self.assertRaisesRegex(sqlite3.IntegrityError, "append_only"):
            self.db.execute("DELETE FROM evidence_records WHERE evidence_id = ?", (evidence_id,))
        with self.assertRaisesRegex(sqlite3.IntegrityError, "append_only"):
            self.db.execute("UPDATE evidence_status_events SET reason = 'rewritten' WHERE evidence_id = ?", (evidence_id,))
        with self.assertRaisesRegex(sqlite3.IntegrityError, "append_only"):
            self.db.execute("DELETE FROM evidence_status_events WHERE evidence_id = ?", (evidence_id,))

    def test_invalid_direct_status_event_is_rejected_by_database_trigger(self):
        record = self.add()
        with self.assertRaisesRegex(sqlite3.IntegrityError, "invalid_status_transition"):
            self.db.execute(
                "INSERT INTO evidence_status_events(evidence_id,status,reason,observed_at,created_at) VALUES(?,?,?,?,?)",
                (record["evidence_id"], "UNVERIFIED", "duplicate initial status", (NOW + timedelta(seconds=1)).isoformat(), NOW.isoformat()),
            )

    def test_missing_record_cannot_receive_status_event(self):
        with self.assertRaisesRegex(sqlite3.IntegrityError, "evidence_not_found"):
            self.db.execute(
                "INSERT INTO evidence_status_events(evidence_id,status,reason,observed_at,created_at) VALUES(?,?,?,?,?)",
                ("missing", "UNVERIFIED", "fake", NOW.isoformat(), NOW.isoformat()),
            )

    def test_unsafe_urls_are_rejected_by_domain_policy(self):
        for url in (
            "http://localhost/admin",
            "http://127.0.0.1/private",
            "http://192.168.1.10/",
            "https://user:password@example.org/",
            "https://example.org/?access_token=do-not-store",
        ):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    self.add(source_uri=url)

    def test_naive_timestamp_is_rejected(self):
        with self.assertRaisesRegex(EvidenceError, "observed_at_must_be_timezone_aware"):
            self.add(observed_at=datetime(2026, 12, 18, 12, 0))

    def test_non_finite_or_boolean_confidence_is_rejected(self):
        for value in (True, float("nan"), float("inf"), -0.01, 1.01, "0.5"):
            with self.subTest(value=value):
                with self.assertRaisesRegex(EvidenceError, "confidence_must_be_a_finite_number"):
                    self.add(confidence=value)

    def test_evidence_excerpt_is_redacted_before_persistence(self):
        token = "gh" + "p_" + "A" * 24
        record = self.add(excerpt="Public evidence. token=" + token + " contact=person@example.org")
        self.assertNotIn(token, record["excerpt"])
        self.assertNotIn("person@example.org", record["excerpt"])
        self.assertIn("[REDACTED", record["excerpt"])


    def test_schema_initialization_preserves_an_existing_caller_transaction(self):
        connection = sqlite3.connect(":memory:")
        try:
            connection.execute("CREATE TABLE marker(value TEXT)")
            connection.execute("INSERT INTO marker(value) VALUES ('pending')")
            self.assertTrue(connection.in_transaction)
            EvidenceLedger(connection)
            self.assertTrue(connection.in_transaction)
            connection.rollback()
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM marker").fetchone()[0], 0)
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='evidence_records'"
                ).fetchone()[0],
                0,
            )
        finally:
            connection.close()

    def test_caller_owns_transaction_and_rollback(self):
        record = self.add()
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
        self.assertIsNone(self.ledger.get(record["evidence_id"]))


    def test_replace_cannot_rewrite_append_only_rows(self):
        record = self.add(evidence_id="immutable-record")
        with self.assertRaisesRegex(sqlite3.IntegrityError, "append_only"):
            self.db.execute(
                """
                INSERT OR REPLACE INTO evidence_records(
                    evidence_id, task_id, claim, source_name, source_uri, evidence_type,
                    excerpt, confidence, observed_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                ("immutable-record", "task-1", "rewritten", "source", "https://example.org",
                 "source", "", 1.0, NOW.isoformat(), NOW.isoformat()),
            )
        event = self.ledger.history(record["evidence_id"])[0]
        with self.assertRaisesRegex(sqlite3.IntegrityError, "append_only"):
            self.db.execute(
                """
                INSERT OR REPLACE INTO evidence_status_events(
                    sequence, evidence_id, status, reason, observed_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (event["sequence"], record["evidence_id"], "VERIFIED", "rewritten",
                 (NOW + timedelta(seconds=1)).isoformat(), NOW.isoformat()),
            )
        self.assertEqual(self.ledger.history(record["evidence_id"])[0]["status"], "UNVERIFIED")

    def test_explicit_empty_evidence_id_is_rejected(self):
        with self.assertRaisesRegex(EvidenceError, "evidence_id_required"):
            self.add(evidence_id="")


    def test_opportunity_trust_adapter_preserves_provenance_without_auto_verification(self):
        from autonomous_bounty_hunter.opportunity_trust import Evidence, EvidenceStatus as GateStatus

        gate_evidence = Evidence(
            status=GateStatus.PASS,
            source_urls=("https://example.org/terms", "https://example.org/payouts"),
            observed_at=NOW.isoformat(),
            reason="Primary source confirms the stated policy.",
        )
        records = self.ledger.record_opportunity_evidence(
            task_id="opportunity-1",
            claim="Payout policy is published.",
            source_name="Official platform terms",
            evidence=gate_evidence,
        )
        self.assertEqual(len(records), 2)
        self.assertEqual({item["source_uri"] for item in records}, {
            "https://example.org/terms", "https://example.org/payouts",
        })
        self.assertEqual({item["status"] for item in records}, {"UNVERIFIED"})

    def test_opportunity_trust_adapter_rejects_missing_sources(self):
        from autonomous_bounty_hunter.opportunity_trust import Evidence, EvidenceStatus as GateStatus

        evidence = Evidence(
            status=GateStatus.UNKNOWN,
            source_urls=(),
            observed_at=NOW.isoformat(),
            reason="No primary source was found.",
        )
        with self.assertRaisesRegex(EvidenceError, "opportunity_evidence_sources_required"):
            self.ledger.record_opportunity_evidence(
                task_id="opportunity-1",
                claim="Funding is available.",
                source_name="Marketplace",
                evidence=evidence,
            )

    def test_opportunity_trust_adapter_rejects_untyped_input(self):
        with self.assertRaisesRegex(EvidenceError, "opportunity_evidence_type_invalid"):
            self.ledger.record_opportunity_evidence(
                task_id="opportunity-1",
                claim="Funding is available.",
                source_name="Marketplace",
                evidence={"status": "PASS", "source_urls": ["https://example.org"]},
            )

    def test_list_for_task_is_scoped_and_bounded(self):
        first = self.add(task_id="task-1")
        second = self.add(task_id="task-2", evidence_id="evidence-2")
        self.assertEqual([item["evidence_id"] for item in self.ledger.list_for_task("task-1")], [first["evidence_id"]])
        self.assertEqual(len(self.ledger.list_for_task("task-2")), 1)
        with self.assertRaisesRegex(EvidenceError, "limit_must_be_between_one_and_five_hundred"):
            self.ledger.list_for_task("task-1", limit=0)
        self.assertEqual(second["task_id"], "task-2")

    def test_long_or_controlled_text_is_rejected(self):
        with self.assertRaisesRegex(EvidenceError, "claim_too_long"):
            self.add(claim="x" * 2001)
        with self.assertRaisesRegex(EvidenceError, "excerpt_contains_control_characters"):
            self.add(excerpt="bad\x00text")

    def test_database_trigger_enforces_monotonic_status_timestamps(self):
        record = self.add()
        with self.assertRaisesRegex(sqlite3.IntegrityError, "invalid_status_transition_or_time"):
            self.db.execute(
                "INSERT INTO evidence_status_events(evidence_id,status,reason,observed_at,created_at) VALUES(?,?,?,?,?)",
                (record["evidence_id"], "VERIFIED", "old", (NOW - timedelta(seconds=1)).isoformat(), NOW.isoformat()),
            )


if __name__ == "__main__":
    unittest.main()
