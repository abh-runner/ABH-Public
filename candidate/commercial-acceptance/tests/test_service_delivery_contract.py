import asyncio
import sqlite3
import unittest
from datetime import datetime, timezone

from service_delivery_contract import (
    SERVICE_DELIVERY_DDL, ServiceDeliveryStore, acceptance_expectation_for_delivery,
    canonical_delivery_hash, validate_delivery_fields,
)
from service_order_contract import SERVICE_ORDER_DDL, ServiceOrderError, ServiceOrderStore

NOW = datetime(2026, 12, 20, 21, 0, tzinfo=timezone.utc)
EVID = "https://example.com/proof"
H = {k: c * 64 for k, c in dict(scope="a", crit="b", art="c", art2="d", qa="e", qa2="f").items()}
PR451_EXPECTED_KEYS = {
    "service_order_id", "payer_id", "offer_id", "offer_version", "scope_sha256",
    "delivered_artifact_sha256", "acceptance_criteria_sha256", "amount_minor", "currency",
}


class Statement:
    def __init__(self, db, sql):
        self.db, self.sql, self.params = db, sql, ()

    def bind(self, *params):
        self.params = params
        return self

    async def first(self):
        row = self.db.connection.execute(self.sql, self.params).fetchone()
        return dict(row) if row is not None else None

    async def run(self):
        cursor = self.db.connection.execute(self.sql, self.params)
        self.db.connection.commit()
        return {"meta": {"changes": cursor.rowcount}}


class SQLiteD1:
    def __init__(self):
        self.connection = sqlite3.connect(":memory:")
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.executescript(SERVICE_ORDER_DDL)
        self.connection.executescript(SERVICE_DELIVERY_DDL)

    def prepare(self, sql):
        return Statement(self, sql)

    def count(self, table):
        return self.connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def run(coro):
    return asyncio.run(coro)


def order_terms(**over):
    base = dict(service_order_id="so-1", version=1, offer_id="offer-1", offer_version="1", payer_id="payer-1",
                scope_sha256=H["scope"], acceptance_criteria_sha256=H["crit"], amount_minor=15000,
                currency="USD", created_by="owner", source_evidence_ref=EVID, now=NOW)
    base.update(over)
    return base


def delivery_terms(**over):
    base = dict(delivery_id="d-1", service_order_id="so-1", order_version=1, delivery_seq=1,
                delivered_artifact_sha256=H["art"], artifact_ref="https://example.com/artifact",
                qa_result="QA_OK", qa_report_sha256=H["qa"], qa_evidence_ref="https://example.com/qa",
                qa_by="reviewer", delivered_by="builder", handoff_evidence_ref="https://example.com/handoff",
                now=NOW)
    base.update(over)
    return base


def failed(**over):
    return delivery_terms(qa_result="QA_FAILED", handoff_evidence_ref=None, **over)


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.db = SQLiteD1()
        self.orders = ServiceOrderStore(self.db)
        self.store = ServiceDeliveryStore(self.db)
        run(self.orders.record_order_version(**order_terms()))

    def deliver(self, **over):
        return run(self.store.record_delivery(**delivery_terms(**over)))

    def deliver_failed(self, **over):
        return run(self.store.record_delivery(**failed(**over)))

    # ---- happy path and views --------------------------------------------------------------
    def test_failed_qa_then_redelivery_ok_and_finality(self):
        self.deliver_failed(delivery_id="d-1", delivery_seq=1)
        self.deliver(delivery_id="d-2", delivery_seq=2, delivered_artifact_sha256=H["art2"], qa_report_sha256=H["qa2"])
        first, second = run(self.store.get_delivery("d-1")), run(self.store.get_delivery("d-2"))
        self.assertEqual((first["is_final_for_order_version"], second["is_final_for_order_version"]), (False, True))
        self.assertEqual((first["qa_result"], second["qa_result"]), ("QA_FAILED", "QA_OK"))

    def test_view_never_claims_acceptance_or_authority(self):
        self.deliver()
        view = run(self.store.get_delivery("d-1"))
        self.assertIs(view["customer_acceptance_recorded"], False)
        self.assertIs(view["payer_identity_verified"], False)
        self.assertIs(view["receivable_creation_authorized"], False)

    def test_identical_replay_idempotent_and_changed_terms_conflict(self):
        self.deliver()
        self.assertTrue(self.deliver(now=datetime(2026, 12, 21, tzinfo=timezone.utc))["duplicate"])
        with self.assertRaisesRegex(ServiceOrderError, "delivery_conflict"):
            self.deliver(delivered_artifact_sha256=H["art2"])
        self.assertEqual(self.db.count("abh_service_deliveries"), 1)

    # ---- rules through the adapter ----------------------------------------------------------
    def test_qa_must_be_independent_and_handoff_rules(self):
        with self.assertRaisesRegex(ServiceOrderError, "qa_must_be_independent_of_delivery"):
            self.deliver(qa_by="builder")
        with self.assertRaisesRegex(ServiceOrderError, "handoff_evidence_ref_invalid"):
            self.deliver(handoff_evidence_ref=None)
        with self.assertRaisesRegex(ServiceOrderError, "failed_qa_delivery_cannot_have_handoff"):
            self.deliver(qa_result="QA_FAILED")
        with self.assertRaisesRegex(ServiceOrderError, "qa_result_invalid"):
            self.deliver(qa_result="MAYBE")
        self.assertEqual(self.db.count("abh_service_deliveries"), 0)

    def test_order_state_rules(self):
        with self.assertRaisesRegex(ServiceOrderError, "service_order_not_found"):
            self.deliver(service_order_id="nope")
        run(self.orders.record_order_version(**order_terms(version=2, amount_minor=20000)))
        with self.assertRaisesRegex(ServiceOrderError, "service_order_version_superseded_or_missing"):
            self.deliver(order_version=1)
        self.deliver(order_version=2)
        run(self.orders.record_order_version(**order_terms(service_order_id="so-2")))
        run(self.orders.cancel_order(service_order_id="so-2", cancelled_by="owner", reason_code="X", evidence_ref=EVID))
        with self.assertRaisesRegex(ServiceOrderError, "service_order_cancelled"):
            self.deliver(delivery_id="d-9", service_order_id="so-2", order_version=1, delivery_seq=1)

    def test_sequence_rules(self):
        with self.assertRaisesRegex(ServiceOrderError, "delivery_sequence_invalid"):
            self.deliver(delivery_seq=2)
        self.deliver_failed(delivery_id="d-1", delivery_seq=1)
        with self.assertRaisesRegex(ServiceOrderError, "delivery_sequence_invalid"):
            self.deliver(delivery_id="d-x", delivery_seq=1)  # second seq 1
        with self.assertRaisesRegex(ServiceOrderError, "delivery_sequence_invalid"):
            self.deliver(delivery_id="d-y", delivery_seq=3)  # gap
        self.deliver(delivery_id="d-2", delivery_seq=2)
        with self.assertRaisesRegex(ServiceOrderError, "delivery_sequence_invalid"):
            self.deliver(delivery_id="d-3", delivery_seq=3)  # after QA_OK
        self.assertEqual(self.db.count("abh_service_deliveries"), 2)

    def test_order_version_and_delivery_sequence_fit_signed_sqlite_integer_range(self):
        for field in ("order_version", "delivery_seq"):
            with self.subTest(field=field), self.assertRaisesRegex(
                    ServiceOrderError, f"{field}_invalid"):
                self.deliver(**{field: 2**63})

    def test_unexplained_database_rejection_is_not_mislabelled(self):
        class Boom(Statement):
            async def run(self):
                if self.sql.lstrip().startswith("INSERT INTO abh_service_deliveries"):
                    raise RuntimeError("database unavailable")
                return await super().run()

        class BoomDB(SQLiteD1):
            def prepare(self, sql):
                return Boom(self, sql)

        db = BoomDB()
        run(ServiceOrderStore(db).record_order_version(**order_terms()))
        with self.assertRaisesRegex(RuntimeError, "database unavailable"):
            run(ServiceDeliveryStore(db).record_delivery(**delivery_terms()))

    # ---- direct SQL must not bypass the schema ----------------------------------------------
    COLS = ("delivery_id", "service_order_id", "order_version", "delivery_seq", "delivered_artifact_sha256",
            "artifact_ref", "qa_result", "qa_report_sha256", "qa_evidence_ref", "qa_by", "delivered_by",
            "handoff_evidence_ref", "delivery_sha256", "created_at")

    def raw(self, **over):
        row = dict(delivery_id="d-raw", service_order_id="so-1", order_version=1, delivery_seq=1,
                   delivered_artifact_sha256=H["art"], artifact_ref="https://example.com/a", qa_result="QA_OK",
                   qa_report_sha256=H["qa"], qa_evidence_ref="https://example.com/q", qa_by="reviewer",
                   delivered_by="builder", handoff_evidence_ref="https://example.com/h",
                   delivery_sha256="9" * 64, created_at="2026-12-20T21:00:00+00:00")
        row.update(over)
        self.db.connection.execute(
            f"INSERT INTO abh_service_deliveries ({', '.join(self.COLS)}) VALUES ({', '.join('?' * 14)})",
            [row[c] for c in self.COLS])

    def test_direct_sql_valid_delivery_is_accepted(self):
        self.raw()
        self.assertEqual(self.db.count("abh_service_deliveries"), 1)

    def test_direct_sql_cannot_break_independence_or_handoff_rules(self):
        for over in (dict(qa_by="builder"), dict(handoff_evidence_ref=None),
                     dict(qa_result="QA_FAILED"), dict(qa_result="MAYBE", handoff_evidence_ref=None)):
            with self.assertRaises(sqlite3.IntegrityError, msg=str(over)):
                self.raw(**over)

    def test_direct_sql_cannot_break_order_state_or_sequence(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.raw(service_order_id="nope")
        with self.assertRaises(sqlite3.IntegrityError):
            self.raw(delivery_seq=2)
        run(self.orders.record_order_version(**order_terms(version=2)))
        with self.assertRaises(sqlite3.IntegrityError):
            self.raw(order_version=1)
        self.raw(order_version=2)
        with self.assertRaises(sqlite3.IntegrityError):
            self.raw(delivery_id="d-again", order_version=2, delivery_seq=2)  # after QA_OK
        run(self.orders.record_order_version(**order_terms(service_order_id="so-2")))
        run(self.orders.cancel_order(service_order_id="so-2", cancelled_by="owner", reason_code="X", evidence_ref=EVID))
        with self.assertRaises(sqlite3.IntegrityError):
            self.raw(delivery_id="d-late", service_order_id="so-2", order_version=1, delivery_seq=1)

    def test_direct_sql_rejects_malformed_values_and_mutation(self):
        bad = [dict(delivered_artifact_sha256="C" * 64), dict(qa_report_sha256="e" * 63), dict(delivery_sha256="Z" * 64),
               dict(artifact_ref="http://example.com/a"), dict(artifact_ref="HTTPS://example.com/a"),
               dict(qa_evidence_ref="https://"), dict(handoff_evidence_ref="https://:443/x"),
               dict(delivery_id="has space"), dict(qa_by=""), dict(order_version=1.5), dict(delivery_seq=0),
               dict(created_at="yesterday")]
        for over in bad:
            with self.assertRaises(sqlite3.IntegrityError, msg=str(over)):
                self.raw(**over)
        self.raw()
        for sql in ("UPDATE abh_service_deliveries SET qa_result = 'QA_FAILED'", "DELETE FROM abh_service_deliveries"):
            with self.assertRaises(sqlite3.DatabaseError, msg=sql):
                self.db.connection.execute(sql)

    # ---- acceptance mapping ------------------------------------------------------------------
    def views(self):
        return run(self.orders.get_order("so-1")), run(self.store.get_delivery("d-1"))

    def test_expectation_for_ok_final_delivery_has_exact_pr451_keys(self):
        self.deliver()
        order, delivery = self.views()
        expected = acceptance_expectation_for_delivery(order, delivery)
        self.assertEqual(set(expected), PR451_EXPECTED_KEYS)
        self.assertEqual((expected["delivered_artifact_sha256"], expected["amount_minor"], expected["payer_id"]),
                         (H["art"], 15000, "payer-1"))

    def test_expectation_rejects_failed_superseded_stale_and_tampered(self):
        self.deliver_failed(delivery_id="d-1", delivery_seq=1)
        order, first = self.views()
        with self.assertRaisesRegex(ServiceOrderError, "delivery_not_qa_ok_or_not_handed_off"):
            acceptance_expectation_for_delivery(order, first)
        self.deliver(delivery_id="d-2", delivery_seq=2, delivered_artifact_sha256=H["art2"])
        order, first = self.views()
        second = run(self.store.get_delivery("d-2"))
        with self.assertRaisesRegex(ServiceOrderError, "delivery_not_qa_ok_or_not_handed_off"):
            acceptance_expectation_for_delivery(order, first)
        self.assertEqual(acceptance_expectation_for_delivery(order, second)["delivered_artifact_sha256"], H["art2"])
        for key, value in (("delivered_artifact_sha256", H["art"]), ("qa_by", "someone"), ("delivery_seq", 3)):
            with self.assertRaisesRegex(ServiceOrderError, "delivery_view_hash_mismatch", msg=key):
                acceptance_expectation_for_delivery(order, dict(second, **{key: value}))
        with self.assertRaisesRegex(ServiceOrderError, "delivery_view_required"):
            acceptance_expectation_for_delivery(order, {k: v for k, v in second.items() if k != "contract"})
        with self.assertRaisesRegex(ServiceOrderError, "delivery_view_required"):
            acceptance_expectation_for_delivery(order, {k: v for k, v in second.items() if k != "qa_by"})
        with self.assertRaisesRegex(ServiceOrderError, "delivery_superseded"):
            acceptance_expectation_for_delivery(order, dict(second, is_final_for_order_version=False))

    def test_expectation_rejects_order_changes_after_delivery(self):
        self.deliver()
        run(self.orders.record_order_version(**order_terms(version=2, amount_minor=20000)))
        order_v2, delivery = run(self.orders.get_order("so-1")), run(self.store.get_delivery("d-1"))
        with self.assertRaisesRegex(ServiceOrderError, "delivery_does_not_match_order_version"):
            acceptance_expectation_for_delivery(order_v2, delivery)
        order_v1 = run(self.orders.get_order("so-1", 1))
        with self.assertRaisesRegex(ServiceOrderError, "service_order_version_superseded"):
            acceptance_expectation_for_delivery(order_v1, delivery)

    def test_expectation_rejects_cancelled_order(self):
        self.deliver()
        run(self.orders.cancel_order(service_order_id="so-1", cancelled_by="owner", reason_code="X", evidence_ref=EVID))
        order, delivery = self.views()
        with self.assertRaisesRegex(ServiceOrderError, "service_order_not_active"):
            acceptance_expectation_for_delivery(order, delivery)

    def test_hash_covers_terms_and_all_evidence_references_not_timestamps(self):
        base = validate_delivery_fields(**{k: v for k, v in delivery_terms().items() if k != "now"})
        other = "https://example.com/other"
        for key, value in (("delivery_id", "x"), ("order_version", 2), ("delivery_seq", 2),
                           ("delivered_artifact_sha256", H["art2"]), ("qa_result", "QA_FAILED"),
                           ("qa_report_sha256", H["qa2"]), ("qa_by", "z"), ("delivered_by", "y"),
                           ("artifact_ref", other), ("qa_evidence_ref", other), ("handoff_evidence_ref", other)):
            self.assertNotEqual(canonical_delivery_hash(base), canonical_delivery_hash(dict(base, **{key: value})), key)

    def test_replay_with_different_evidence_reference_is_a_conflict_not_a_duplicate(self):
        self.deliver()
        other = "https://example.com/other"
        for key in ("artifact_ref", "qa_evidence_ref", "handoff_evidence_ref"):
            with self.assertRaisesRegex(ServiceOrderError, "delivery_conflict", msg=key):
                self.deliver(**{key: other})
        self.assertEqual(self.db.count("abh_service_deliveries"), 1)
        stored = run(self.store.get_delivery("d-1"))
        self.assertEqual(stored["handoff_evidence_ref"], "https://example.com/handoff")

    def test_expectation_rejects_changed_evidence_references_with_unchanged_hash(self):
        self.deliver()
        order, delivery = self.views()
        other = "https://example.com/other"
        for key in ("artifact_ref", "qa_evidence_ref", "handoff_evidence_ref"):
            with self.assertRaisesRegex(ServiceOrderError, "delivery_view_hash_mismatch", msg=key):
                acceptance_expectation_for_delivery(order, dict(delivery, **{key: other}))
        with self.assertRaises(ServiceOrderError):  # handoff removed from a QA_OK view
            acceptance_expectation_for_delivery(order, dict(delivery, handoff_evidence_ref=None))
        with self.assertRaises(ServiceOrderError):  # malformed reference
            acceptance_expectation_for_delivery(order, dict(delivery, artifact_ref="http://example.com/a"))


if __name__ == "__main__":
    unittest.main()
