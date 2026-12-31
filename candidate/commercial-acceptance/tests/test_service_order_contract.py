import asyncio
import sqlite3
import unittest
from datetime import datetime, timezone

from service_order_contract import (
    ACCEPTANCE_EXPECTED_KEYS, SERVICE_ORDER_DDL, ServiceOrderError, ServiceOrderStore,
    acceptance_expectation, canonical_order_hash, validate_order_fields,
)

NOW = datetime(2026, 12, 20, 20, 0, tzinfo=timezone.utc)
EVID = "https://example.com/offer-thread"
SCOPE = "a" * 64
CRIT = "b" * 64
DELIVERED = "c" * 64
# Must stay equal to the `expected` keys required by PR #451's commercial acceptance contract.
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

    def prepare(self, sql):
        return Statement(self, sql)

    def count(self, table):
        return self.connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def terms(**over):
    base = dict(
        service_order_id="so-1", version=1, offer_id="offer-1", offer_version="1",
        payer_id="payer-1", scope_sha256=SCOPE, acceptance_criteria_sha256=CRIT,
        amount_minor=15000, currency="USD", created_by="owner", source_evidence_ref=EVID, now=NOW,
    )
    base.update(over)
    return base


def run(coro):
    return asyncio.run(coro)


class ServiceOrderTests(unittest.TestCase):
    def setUp(self):
        self.db = SQLiteD1()
        self.store = ServiceOrderStore(self.db)

    def rec(self, **over):
        return run(self.store.record_order_version(**terms(**over)))

    def test_create_records_order_and_audit_event_atomically(self):
        result = self.rec()
        self.assertFalse(result["duplicate"])
        self.assertEqual(len(result["order_sha256"]), 64)
        self.assertEqual((self.db.count("abh_service_orders"), self.db.count("abh_service_order_events")), (1, 1))
        event = self.db.connection.execute("SELECT event_type, actor FROM abh_service_order_events").fetchone()
        self.assertEqual((event["event_type"], event["actor"]), ("ORDER_CREATED", "owner"))
        view = run(self.store.get_order("so-1"))
        self.assertEqual((view["status"], view["is_latest"], view["amount_minor"]), ("ORDERED", True, 15000))

    def test_view_never_claims_authority_acceptance_or_receivable(self):
        self.rec()
        view = run(self.store.get_order("so-1"))
        self.assertIs(view["payer_identity_verified"], False)
        self.assertIs(view["acceptance_recorded"], False)
        self.assertIs(view["receivable_creation_authorized"], False)

    def test_identical_replay_is_idempotent_even_with_new_actor_and_time(self):
        self.rec()
        later = datetime(2026, 12, 21, tzinfo=timezone.utc)
        again = self.rec(created_by="claude-agent", now=later)
        self.assertTrue(again["duplicate"])
        self.assertEqual((self.db.count("abh_service_orders"), self.db.count("abh_service_order_events")), (1, 1))

    def test_same_version_with_different_terms_is_a_conflict(self):
        self.rec()
        with self.assertRaisesRegex(ServiceOrderError, "service_order_version_conflict"):
            self.rec(amount_minor=15001)
        with self.assertRaisesRegex(ServiceOrderError, "service_order_version_conflict"):
            self.rec(scope_sha256="d" * 64)
        self.assertEqual(self.db.count("abh_service_orders"), 1)

    def test_versions_cannot_skip_or_start_above_one(self):
        with self.assertRaisesRegex(ServiceOrderError, "service_order_version_gap"):
            self.rec(version=2)
        self.rec()
        with self.assertRaisesRegex(ServiceOrderError, "service_order_version_gap"):
            self.rec(version=3)

    def test_amendment_appends_new_version_and_supersedes_old(self):
        self.rec()
        self.rec(version=2, amount_minor=20000, scope_sha256="d" * 64)
        latest = run(self.store.get_order("so-1"))
        old = run(self.store.get_order("so-1", 1))
        self.assertEqual((latest["version"], latest["is_latest"], latest["amount_minor"]), (2, True, 20000))
        self.assertEqual((old["version"], old["is_latest"], old["amount_minor"]), (1, False, 15000))
        events = [r[0] for r in self.db.connection.execute(
            "SELECT event_type FROM abh_service_order_events ORDER BY version")]
        self.assertEqual(events, ["ORDER_CREATED", "ORDER_VERSION_ADDED"])

    def test_payer_and_offer_cannot_change_inside_an_order(self):
        self.rec()
        with self.assertRaisesRegex(ServiceOrderError, "payer_or_offer_change_forbidden"):
            self.rec(version=2, payer_id="payer-2")
        with self.assertRaisesRegex(ServiceOrderError, "payer_or_offer_change_forbidden"):
            self.rec(version=2, offer_id="offer-2")
        self.assertEqual(self.db.count("abh_service_orders"), 1)

    def test_acceptance_expectation_has_exact_pr451_keys_and_binds_to_latest_version(self):
        self.assertEqual(ACCEPTANCE_EXPECTED_KEYS, PR451_EXPECTED_KEYS)
        self.rec()
        expected = acceptance_expectation(run(self.store.get_order("so-1")), DELIVERED)
        self.assertEqual(set(expected), PR451_EXPECTED_KEYS)
        self.assertEqual((expected["amount_minor"], expected["currency"], expected["payer_id"]),
                         (15000, "USD", "payer-1"))
        self.rec(version=2, amount_minor=20000)
        with self.assertRaisesRegex(ServiceOrderError, "service_order_version_superseded"):
            acceptance_expectation(run(self.store.get_order("so-1", 1)), DELIVERED)
        self.assertEqual(acceptance_expectation(run(self.store.get_order("so-1")), DELIVERED)["amount_minor"], 20000)

    def test_acceptance_expectation_rejects_bad_inputs(self):
        self.rec()
        view = run(self.store.get_order("so-1"))
        for bad in ("", "C" * 64, "c" * 63, None, 5):
            with self.assertRaisesRegex(ServiceOrderError, "delivered_artifact_sha256_invalid"):
                acceptance_expectation(view, bad)
        with self.assertRaisesRegex(ServiceOrderError, "order_view_required"):
            acceptance_expectation({"status": "ORDERED", "is_latest": True}, DELIVERED)

    def test_cancel_blocks_amendment_and_acceptance_and_is_idempotent(self):
        self.rec()
        out = run(self.store.cancel_order(service_order_id="so-1", cancelled_by="owner",
                                          reason_code="CUSTOMER_WITHDREW", evidence_ref=EVID, now=NOW))
        self.assertFalse(out["duplicate"])
        self.assertTrue(run(self.store.cancel_order(service_order_id="so-1", cancelled_by="owner",
                                                    reason_code="CUSTOMER_WITHDREW", evidence_ref=EVID))["duplicate"])
        view = run(self.store.get_order("so-1"))
        self.assertEqual(view["status"], "CANCELLED")
        with self.assertRaisesRegex(ServiceOrderError, "service_order_not_active"):
            acceptance_expectation(view, DELIVERED)
        with self.assertRaisesRegex(ServiceOrderError, "service_order_cancelled"):
            self.rec(version=2)
        self.assertEqual(self.db.count("abh_service_order_events"), 2)

    def test_cancel_unknown_order_fails(self):
        with self.assertRaisesRegex(ServiceOrderError, "service_order_not_found"):
            run(self.store.cancel_order(service_order_id="nope", cancelled_by="owner",
                                        reason_code="X", evidence_ref=EVID))

    def test_rows_and_events_are_append_only(self):
        self.rec()
        run(self.store.cancel_order(service_order_id="so-1", cancelled_by="owner",
                                    reason_code="X", evidence_ref=EVID))
        c = self.db.connection
        for sql in ("UPDATE abh_service_orders SET amount_minor = 1",
                    "DELETE FROM abh_service_orders",
                    "UPDATE abh_service_order_events SET actor = 'x'",
                    "DELETE FROM abh_service_order_events"):
            with self.assertRaises(sqlite3.DatabaseError, msg=sql):
                c.execute(sql)

    # ---- direct SQL writers must not be able to bypass the schema -------------------------
    ORDER_COLS = ("service_order_id", "version", "offer_id", "offer_version", "payer_id", "scope_sha256",
                  "acceptance_criteria_sha256", "amount_minor", "currency", "order_sha256", "created_by",
                  "source_evidence_ref", "created_at")

    def raw_order(self, **over):
        row = dict(service_order_id="so-raw", version=1, offer_id="offer-1", offer_version="1",
                   payer_id="payer-1", scope_sha256=SCOPE, acceptance_criteria_sha256=CRIT,
                   amount_minor=15000, currency="USD", order_sha256="f" * 64, created_by="owner",
                   source_evidence_ref=EVID, created_at="2026-12-20T20:00:00+00:00")
        row.update(over)
        sql = f"INSERT INTO abh_service_orders ({', '.join(self.ORDER_COLS)}) VALUES ({', '.join('?' * 13)})"
        self.db.connection.execute(sql, [row[c] for c in self.ORDER_COLS])

    def raw_event(self, **over):
        row = dict(event_id="evt:so-1:cancel", service_order_id="so-1", version=1, event_type="ORDER_CANCELLED",
                   actor="owner", evidence_ref=EVID, reason_code="X", created_at="2026-12-20T20:00:00+00:00")
        row.update(over)
        cols = list(row)
        self.db.connection.execute(
            f"INSERT INTO abh_service_order_events ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
            [row[c] for c in cols])

    def test_direct_sql_valid_chain_is_accepted_and_audited(self):
        self.raw_order()
        self.raw_order(version=2, amount_minor=20000)
        events = [r[0] for r in self.db.connection.execute(
            "SELECT event_type FROM abh_service_order_events ORDER BY version")]
        self.assertEqual(events, ["ORDER_CREATED", "ORDER_VERSION_ADDED"])

    def test_direct_sql_cannot_skip_or_start_above_version_one(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.raw_order(version=2)
        self.raw_order()
        with self.assertRaises(sqlite3.IntegrityError):
            self.raw_order(version=3)
        self.assertEqual(self.db.count("abh_service_orders"), 1)

    def test_direct_sql_cannot_change_payer_or_offer_between_versions(self):
        self.raw_order()
        with self.assertRaises(sqlite3.IntegrityError):
            self.raw_order(version=2, payer_id="payer-2")
        with self.assertRaises(sqlite3.IntegrityError):
            self.raw_order(version=2, offer_id="offer-2")
        self.assertEqual(self.db.count("abh_service_orders"), 1)

    def test_direct_sql_cannot_amend_a_cancelled_order(self):
        self.raw_order()
        self.raw_event(service_order_id="so-raw", event_id="evt:so-raw:cancel")
        with self.assertRaises(sqlite3.IntegrityError):
            self.raw_order(version=2)

    def test_direct_sql_rejects_malformed_values(self):
        # Note: SQLite INTEGER affinity stores the text "15" as integer 15, so numeric-looking
        # text is not a bypass; non-integral values stay REAL and are rejected.
        bad = [
            dict(scope_sha256="A" * 64), dict(scope_sha256="g" * 64), dict(acceptance_criteria_sha256="a" * 63),
            dict(order_sha256="Z" * 64), dict(currency="usd"), dict(currency="U1D"), dict(currency="US"),
            dict(amount_minor=0), dict(amount_minor=15.5), dict(version=1.5),
            dict(service_order_id="has space"), dict(service_order_id="-leading"), dict(service_order_id=""),
            dict(payer_id="a" * 129), dict(created_by="bad actor"), dict(offer_version="1/2"),
            dict(source_evidence_ref="http://example.com/x"), dict(source_evidence_ref="https://exa mple.com"),
            dict(source_evidence_ref="HTTPS://example.com/x"), dict(source_evidence_ref="Https://example.com/x"),
            dict(source_evidence_ref="https://"), dict(source_evidence_ref="https:///path"),
            dict(source_evidence_ref="https://:443/x"), dict(source_evidence_ref="https://?q=1"),
            dict(source_evidence_ref="https://#frag"), dict(source_evidence_ref="https://@host.example"),
            dict(source_evidence_ref="https://example.com/\n"), dict(source_evidence_ref="ftp://example.com"),
            dict(created_at="yesterday"),
        ]
        for over in bad:
            with self.assertRaises(sqlite3.IntegrityError, msg=str(over)):
                self.raw_order(**over)
        self.assertEqual(self.db.count("abh_service_orders"), 0)

    def test_direct_sql_cannot_forge_or_misplace_audit_events(self):
        self.raw_order(service_order_id="so-1")
        forged = [
            dict(event_type="ORDER_CREATED", event_id="evt:so-1:v1", reason_code=None),  # duplicate of real one
            dict(event_type="ORDER_VERSION_ADDED", event_id="evt:so-1:v2", version=2, reason_code=None),
            dict(event_type="ORDER_CANCELLED", event_id="evt:other:cancel"),
            dict(event_type="ORDER_CANCELLED", reason_code=None),
            dict(event_type="ORDER_CANCELLED", version=2),
            dict(event_type="ORDER_CANCELLED", service_order_id="missing", event_id="evt:missing:cancel"),
            dict(event_type="ORDER_CANCELLED", evidence_ref="http://example.com/x"),
            dict(event_type="ORDER_CANCELLED", evidence_ref="HTTPS://example.com/x"),
            dict(event_type="ORDER_CANCELLED", evidence_ref="https://"),
            dict(event_type="ORDER_CANCELLED", actor="bad actor"),
        ]
        for over in forged:
            with self.assertRaises(sqlite3.DatabaseError, msg=str(over)):
                self.raw_event(**over)
        self.assertEqual(self.db.count("abh_service_order_events"), 1)  # only the trigger-written one

    # ---- acceptance helper contract ---------------------------------------------------------
    def test_acceptance_expectation_does_not_depend_on_payer_verification_flag(self):
        self.rec()
        view = run(self.store.get_order("so-1"))
        later = dict(view, payer_identity_verified=True)  # a future layer may produce this
        self.assertEqual(acceptance_expectation(later, DELIVERED), acceptance_expectation(view, DELIVERED))

    def test_acceptance_expectation_rejects_tampered_or_foreign_views(self):
        self.rec()
        view = run(self.store.get_order("so-1"))
        for key, value in (("amount_minor", 1), ("payer_id", "payer-2"), ("scope_sha256", "d" * 64), ("currency", "EUR")):
            with self.assertRaisesRegex(ServiceOrderError, "order_view_hash_mismatch", msg=key):
                acceptance_expectation(dict(view, **{key: value}), DELIVERED)
        no_marker = {k: v for k, v in view.items() if k != "contract"}
        with self.assertRaisesRegex(ServiceOrderError, "order_view_required"):
            acceptance_expectation(no_marker, DELIVERED)
        missing = {k: v for k, v in view.items() if k != "payer_id"}
        with self.assertRaisesRegex(ServiceOrderError, "order_view_required"):
            acceptance_expectation(missing, DELIVERED)

    def test_unexplained_database_rejection_is_not_mislabelled(self):
        class Boom(Statement):
            async def run(self):
                if self.sql.lstrip().startswith("INSERT INTO abh_service_orders"):
                    raise RuntimeError("database unavailable")
                return await super().run()

        class BoomDB(SQLiteD1):
            def prepare(self, sql):
                return Boom(self, sql)

        store = ServiceOrderStore(BoomDB())
        with self.assertRaisesRegex(RuntimeError, "database unavailable"):
            run(store.record_order_version(**terms()))
        with self.assertRaisesRegex(RuntimeError, "database unavailable"):
            run(store.record_order_version(**terms(version=1, amount_minor=2)))


    def test_hash_covers_terms_not_timestamps_or_actor(self):
        a = validate_order_fields(**{k: v for k, v in terms().items() if k not in ("created_by", "source_evidence_ref", "now")})
        b = dict(a)
        self.assertEqual(canonical_order_hash(a), canonical_order_hash(b))
        for key, value in (("amount_minor", 1), ("currency", "EUR"), ("payer_id", "x"), ("scope_sha256", "e" * 64),
                           ("acceptance_criteria_sha256", "e" * 64), ("offer_version", "2"), ("version", 2)):
            changed = dict(a, **{key: value})
            self.assertNotEqual(canonical_order_hash(a), canonical_order_hash(changed), key)

    def test_amount_minor_must_fit_signed_sqlite_integer_range(self):
        with self.assertRaisesRegex(ServiceOrderError, "amount_minor_must_be_positive_integer"):
            validate_order_fields(
                service_order_id="so-1", version=1, offer_id="offer-1", offer_version="1",
                payer_id="payer-1", scope_sha256=SCOPE,
                acceptance_criteria_sha256=CRIT, amount_minor=2**63, currency="USD",
            )

    def test_input_validation_is_strict(self):
        bad = [
            dict(amount_minor=0), dict(amount_minor=-5), dict(amount_minor=True), dict(amount_minor=10.5),
            dict(currency="usd"), dict(currency="US"), dict(currency=None),
            dict(scope_sha256="A" * 64), dict(scope_sha256="a" * 63), dict(acceptance_criteria_sha256=""),
            dict(service_order_id="has space"), dict(service_order_id=""), dict(payer_id=None),
            dict(version=0), dict(version=True), dict(version="1"),
            dict(source_evidence_ref="http://example.com/x"), dict(source_evidence_ref="https://u:p@example.com/x"),
            dict(source_evidence_ref="HTTPS://example.com/x"), dict(source_evidence_ref="https://"),
            dict(source_evidence_ref="https://example.com:8443/x"), dict(source_evidence_ref=""),
            dict(created_by=""), dict(now=datetime(2026, 12, 20)),
        ]
        for over in bad:
            with self.assertRaises(ServiceOrderError, msg=str(over)):
                self.rec(**over)
        self.assertEqual(self.db.count("abh_service_orders"), 0)


if __name__ == "__main__":
    unittest.main()
