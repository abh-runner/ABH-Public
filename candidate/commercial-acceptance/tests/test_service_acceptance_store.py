import unittest
from datetime import datetime, timezone

from commercial_acceptance_contract import CommercialAcceptanceError
from replace_guard_checks import assert_replace_refused
from service_acceptance_store import SERVICE_ACCEPTANCE_DDL, ServiceAcceptanceStore
from service_order_contract import ServiceOrderError
from test_service_delivery_contract import (
    EVID, H, SQLiteD1, ServiceDeliveryStore, ServiceOrderStore, delivery_terms, order_terms, run,
)

LATER = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)


def record(**over):
    base = dict(
        acceptance_id="acc-1", service_order_id="so-1", payer_id="payer-1", offer_id="offer-1",
        offer_version="1", scope_sha256=H["scope"], delivered_artifact_sha256=H["art"],
        acceptance_criteria_sha256=H["crit"], accepted=True, accepted_by="payer-1",
        accepted_at="2026-12-21T10:00:00Z", acceptance_evidence_ref="https://example.com/accept",
        amount_minor=15000, currency="USD")
    base.update(over)
    return base


class AcceptanceStoreTests(unittest.TestCase):
    def setUp(self):
        self.db = SQLiteD1()
        self.addCleanup(self.db.connection.close)
        self.db.connection.executescript(SERVICE_ACCEPTANCE_DDL)
        self.orders = ServiceOrderStore(self.db)
        self.deliveries = ServiceDeliveryStore(self.db)
        self.store = ServiceAcceptanceStore(self.db)
        run(self.orders.record_order_version(**order_terms()))
        run(self.deliveries.record_delivery(**delivery_terms()))

    def accept(self, rec=None, delivery_id="d-1", now=LATER):
        return run(self.store.record_acceptance(
            rec or record(), delivery_id=delivery_id, recorded_by="agent", now=now))

    def verify(self, digest, by="owner", **over):
        args = dict(acceptance_id="acc-1", acceptance_sha256=digest,
                    verification_method="OWNER_ATTESTED", verified_by=by,
                    verification_evidence_ref=EVID, now=LATER)
        args.update(over)
        return run(self.store.record_verification(**args))

    def test_basis_requires_verification_and_binds_the_delivery(self):
        digest = self.accept()["acceptance_sha256"]
        with self.assertRaisesRegex(CommercialAcceptanceError, "acceptance_not_verified"):
            run(self.store.receivable_basis("so-1"))
        self.verify(digest)
        basis = run(self.store.receivable_basis("so-1"))
        delivery = run(self.deliveries.get_delivery("d-1"))
        self.assertEqual(
            (basis["delivery_id"], basis["delivery_sha256"], basis["order_version"], basis["amount_minor"]),
            ("d-1", delivery["delivery_sha256"], 1, 15000))
        self.assertEqual(basis["idempotency_key"], "receivable:acc-1")
        self.assertFalse(basis["receivable_creation_authorized"])
        self.assertFalse(basis["payment_settled"])

    def test_replay_is_idempotent_and_changes_conflict(self):
        digest = self.accept()["acceptance_sha256"]
        self.assertTrue(self.accept(now=datetime(2026, 12, 25, tzinfo=timezone.utc))["duplicate"])
        with self.assertRaisesRegex(CommercialAcceptanceError, "acceptance_conflict"):
            self.accept(record(accepted_by="someone-else"))
        with self.assertRaisesRegex(CommercialAcceptanceError, "service_order_already_accepted"):
            self.accept(record(acceptance_id="acc-2"))
        self.assertFalse(self.verify(digest)["duplicate"])
        self.assertTrue(self.verify(digest)["duplicate"])
        with self.assertRaisesRegex(CommercialAcceptanceError, "verification_conflict"):
            self.verify(digest, by="second-owner")

    def test_record_must_match_the_stored_order(self):
        for over in ({"amount_minor": 1}, {"payer_id": "payer-2"}, {"delivered_artifact_sha256": H["art2"]}):
            with self.subTest(over=over), self.assertRaises(CommercialAcceptanceError):
                self.accept(record(**over))
        with self.assertRaisesRegex(CommercialAcceptanceError, "delivery_not_found"):
            self.accept(delivery_id="d-9")

    def test_superseded_or_cancelled_order_cannot_be_accepted(self):
        run(self.orders.record_order_version(**order_terms(version=2, amount_minor=20000)))
        with self.assertRaisesRegex(ServiceOrderError, "delivery_does_not_match_order_version"):
            self.accept()
        run(self.orders.cancel_order(service_order_id="so-1", cancelled_by="owner",
                                     reason_code="X", evidence_ref=EVID))
        with self.assertRaises(ServiceOrderError):
            self.accept()

    def test_verifier_must_be_independent_and_name_the_right_hash(self):
        digest = self.accept()["acceptance_sha256"]
        for by in ("agent", "payer-1"):
            with self.subTest(by=by), self.assertRaisesRegex(CommercialAcceptanceError, "independent"):
                self.verify(digest, by=by)
        with self.assertRaisesRegex(CommercialAcceptanceError, "acceptance_hash_mismatch"):
            self.verify("0" * 64)
        with self.assertRaisesRegex(CommercialAcceptanceError, "evidence_ref_invalid"):
            self.verify(digest, verification_evidence_ref="https://localhost/x")

    def test_accepted_order_is_frozen(self):
        self.accept()
        with self.assertRaises(Exception):
            run(self.orders.record_order_version(**order_terms(version=2, amount_minor=1)))
        with self.assertRaises(Exception):
            run(self.orders.cancel_order(service_order_id="so-1", cancelled_by="owner",
                                         reason_code="X", evidence_ref=EVID))
        self.assertEqual(self.db.count("abh_service_orders"), 1)
        self.assertEqual(self.db.count("abh_service_order_events"), 1)

    def test_direct_sql_cannot_forge_change_or_delete(self):
        digest = self.accept()["acceptance_sha256"]
        self.verify(digest)
        con = self.db.connection
        for table, changes in (("abh_service_acceptances", {"amount_minor": 1}),
                               ("abh_service_acceptance_verifications", {"verified_by": "intruder"})):
            assert_replace_refused(self, con, table, "acceptance_id = 'acc-1'", changes)
            for sql in (f"DELETE FROM {table}", f"UPDATE {table} SET acceptance_sha256 = 'x'"):
                with self.subTest(sql=sql), self.assertRaisesRegex(Exception, "immutable"):
                    con.execute(sql)

    def test_direct_sql_insert_with_wrong_amount_is_refused(self):
        self.accept()
        row = dict(self.db.connection.execute("SELECT * FROM abh_service_acceptances").fetchone())
        other = SQLiteD1()
        self.addCleanup(other.connection.close)
        other.connection.executescript(SERVICE_ACCEPTANCE_DDL)
        run(ServiceOrderStore(other).record_order_version(**order_terms()))
        run(ServiceDeliveryStore(other).record_delivery(**delivery_terms()))
        sql = (f"INSERT INTO abh_service_acceptances ({','.join(row)}) "
               f"VALUES ({','.join('?' * len(row))})")
        with self.assertRaisesRegex(Exception, "does not match"):
            other.connection.execute(sql, list({**row, "amount_minor": 1}.values()))
        other.connection.execute(sql, list(row.values()))

    def test_direct_sql_replace_of_a_still_matching_row_is_refused(self):
        self.accept()
        assert_replace_refused(self, self.db.connection, "abh_service_acceptances",
                               "acceptance_id = 'acc-1'", {"accepted_by": "intruder"})

    def test_direct_sql_self_verification_is_refused(self):
        digest = self.accept()["acceptance_sha256"]
        for by in ("agent", "payer-1"):
            with self.subTest(by=by), self.assertRaisesRegex(Exception, "independent"):
                self.db.connection.execute(
                    "INSERT INTO abh_service_acceptance_verifications VALUES (?,?,?,?,?,?)",
                    ("acc-1", digest, "OWNER_ATTESTED", by, EVID, "2026-12-21"))

    def test_direct_sql_cannot_accept_a_failed_delivery(self):
        self.accept()
        row = dict(self.db.connection.execute("SELECT * FROM abh_service_acceptances").fetchone())
        other = SQLiteD1()
        self.addCleanup(other.connection.close)
        other.connection.executescript(SERVICE_ACCEPTANCE_DDL)
        run(ServiceOrderStore(other).record_order_version(**order_terms()))
        run(ServiceDeliveryStore(other).record_delivery(
            **delivery_terms(qa_result="QA_FAILED", handoff_evidence_ref=None)))
        row["delivery_sha256"] = other.connection.execute(
            "SELECT delivery_sha256 FROM abh_service_deliveries").fetchone()[0]
        with self.assertRaisesRegex(Exception, "does not match"):
            other.connection.execute(
                f"INSERT INTO abh_service_acceptances ({','.join(row)}) "
                f"VALUES ({','.join('?' * len(row))})", list(row.values()))


if __name__ == "__main__":
    unittest.main()
