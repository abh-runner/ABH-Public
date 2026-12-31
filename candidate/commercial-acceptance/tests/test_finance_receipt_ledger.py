import asyncio
import sqlite3
import unittest
from datetime import datetime, timezone

from finance_receipt_ledger import FinanceReceiptLedger

NOW = datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)
EVIDENCE = "https://example.com/verified-payment"
TX_HASH = "a" * 64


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
    """Small async D1 surface backed by SQLite and the existing table contract."""
    def __init__(self):
        self.connection = sqlite3.connect(":memory:")
        self.connection.row_factory = sqlite3.Row
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.connection.executescript("""
            -- Parent fixtures needed by the exact abh_work_items FK in migration 0005.
            CREATE TABLE opportunities (opportunity_id TEXT PRIMARY KEY);
            INSERT INTO opportunities(opportunity_id) VALUES ('op-1');
            CREATE TABLE abh_work_items (
                task_id TEXT PRIMARY KEY, opportunity_id TEXT NOT NULL, title TEXT NOT NULL,
                state TEXT NOT NULL, risk_class TEXT NOT NULL,
                acceptance_criteria_json TEXT NOT NULL DEFAULT '[]',
                budget_limit_minor INTEGER, budget_currency TEXT,
                version INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
                FOREIGN KEY(opportunity_id) REFERENCES opportunities(opportunity_id) ON DELETE RESTRICT
            );
            CREATE TABLE abh_receivables (
                receivable_id TEXT PRIMARY KEY, task_id TEXT NOT NULL, payer TEXT NOT NULL,
                gross_amount_minor INTEGER NOT NULL CHECK(gross_amount_minor >= 0),
                currency TEXT NOT NULL CHECK(length(currency)=3),
                fee_amount_minor INTEGER NOT NULL DEFAULT 0 CHECK(fee_amount_minor >= 0),
                net_expected_minor INTEGER NOT NULL CHECK(net_expected_minor >= 0),
                status TEXT NOT NULL CHECK(status IN (
                    'ADVERTISED','VERIFIED_REWARD','APPROVED','RECEIVABLE',
                    'PAYOUT_PENDING','RECEIVED','RECONCILED','DELAYED','FAILED',
                    'REVERSED','DISPUTED','UNKNOWN'
                )),
                due_at TEXT, receiving_account_alias TEXT,
                evidence_refs_json TEXT NOT NULL DEFAULT '[]', created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY(task_id) REFERENCES abh_work_items(task_id) ON DELETE RESTRICT,
                CHECK(net_expected_minor = gross_amount_minor - fee_amount_minor)
            );
            CREATE INDEX idx_abh_receivables_status_due ON abh_receivables(status, due_at);
            CREATE TABLE abh_receipts (
                receipt_id TEXT PRIMARY KEY, provider TEXT NOT NULL,
                transaction_reference_hash TEXT NOT NULL, amount_minor INTEGER NOT NULL CHECK(amount_minor >= 0),
                currency TEXT NOT NULL CHECK(length(currency)=3), received_at TEXT NOT NULL,
                evidence_ref TEXT NOT NULL, created_at TEXT NOT NULL,
                UNIQUE(provider, transaction_reference_hash)
            );
            CREATE TABLE abh_receipt_allocations (
                allocation_id TEXT PRIMARY KEY, receipt_id TEXT NOT NULL,
                receivable_id TEXT NOT NULL, amount_minor INTEGER NOT NULL CHECK(amount_minor > 0),
                allocated_at TEXT NOT NULL,
                match_confidence TEXT NOT NULL CHECK(match_confidence IN ('HIGH','MEDIUM','LOW')),
                FOREIGN KEY(receipt_id) REFERENCES abh_receipts(receipt_id) ON DELETE RESTRICT,
                FOREIGN KEY(receivable_id) REFERENCES abh_receivables(receivable_id) ON DELETE RESTRICT
            );
            CREATE TRIGGER receipts_no_update BEFORE UPDATE ON abh_receipts
            BEGIN SELECT RAISE(ABORT, 'receipts are append-only'); END;
            CREATE TRIGGER receipts_no_delete BEFORE DELETE ON abh_receipts
            BEGIN SELECT RAISE(ABORT, 'receipts are append-only'); END;
            CREATE TRIGGER allocations_no_update BEFORE UPDATE ON abh_receipt_allocations
            BEGIN SELECT RAISE(ABORT, 'allocations are append-only'); END;
            CREATE TRIGGER allocations_no_delete BEFORE DELETE ON abh_receipt_allocations
            BEGIN SELECT RAISE(ABORT, 'allocations are append-only'); END;
        """)
        self.connection.execute("INSERT INTO abh_work_items(task_id, opportunity_id, title, state, risk_class, created_at, updated_at) VALUES ('task-1', 'op-1', 'accepted order', 'ACCEPTED', 'LOW', '2026-12-20T00:00:00+00:00', '2026-12-20T00:00:00+00:00')")
        self.connection.commit()

    def prepare(self, sql):
        return Statement(self, sql)

    async def batch(self, statements):
        try:
            self.connection.execute("BEGIN")
            results = []
            for statement in statements:
                cursor = self.connection.execute(statement.sql, statement.params)
                results.append({"meta": {"changes": cursor.rowcount}})
            self.connection.commit()
            return results
        except Exception:
            self.connection.rollback()
            raise


class TestAcceptanceAuthorizer:
    def __init__(self, authorized=True):
        self.authorized = authorized
        self.calls = []

    async def authorize_receivable(self, **facts):
        self.calls.append(facts)
        return self.authorized


class FinanceReceiptLedgerTests(unittest.TestCase):
    def setUp(self):
        self.db = SQLiteD1()
        self.authorizer = TestAcceptanceAuthorizer()
        self.ledger = FinanceReceiptLedger(self.db, self.authorizer)

    def tearDown(self):
        self.db.connection.close()

    def run_async(self, coroutine):
        return asyncio.run(coroutine)

    def receivable(self, *, gross=1200, fee=200, currency="USD"):
        return self.run_async(self.ledger.create_receivable(
            receivable_id="recv-1", task_id="task-1", payer="customer-opaque",
            gross_amount_minor=gross, currency=currency, fee_amount_minor=fee,
            due_at=None, receiving_account_alias="primary-inbound",
            evidence_urls=["https://example.com/accepted-order"], now=NOW,
        ))

    def receipt(self, *, amount=1000, currency="USD"):
        return self.run_async(self.ledger.record_receipt(
            receipt_id="receipt-1", provider="platform", transaction_reference_hash=TX_HASH,
            amount_minor=amount, currency=currency, received_at=NOW,
            evidence_url=EVIDENCE, now=NOW,
        ))

    def test_creates_receivable_with_net_amount_after_fees(self):
        result = self.receivable()
        self.assertEqual(result["net_expected_minor"], 1000)
        row = self.db.connection.execute(
            "SELECT status, net_expected_minor FROM abh_receivables"
        ).fetchone()
        self.assertEqual(tuple(row), ("RECEIVABLE", 1000))

    def test_rejects_float_fee_and_missing_evidence(self):
        with self.assertRaisesRegex(ValueError, "integer_minor_units"):
            self.receivable(gross=1200.5)
        with self.assertRaisesRegex(ValueError, "requires_evidence"):
            self.run_async(self.ledger.create_receivable(
                receivable_id="r2", task_id="task-1", payer="p", gross_amount_minor=100,
                currency="USD", fee_amount_minor=0, due_at=None,
                receiving_account_alias=None, evidence_urls=[], now=NOW,
            ))

    def test_receivable_requires_explicit_commercial_authorizer_not_generic_work_state(self):
        # The fixture work item is already ACCEPTED; that generic state alone is not enough.
        self.ledger = FinanceReceiptLedger(self.db)
        with self.assertRaisesRegex(ValueError, "commercial_acceptance_authorizer_unavailable"):
            self.receivable()

        self.ledger = FinanceReceiptLedger(self.db, TestAcceptanceAuthorizer(False))
        with self.assertRaisesRegex(ValueError, "commercial_acceptance_not_authorized"):
            self.receivable()

    def test_authorizer_receives_exact_receivable_facts(self):
        self.receivable()
        self.assertEqual(self.authorizer.calls, [{
            "task_id": "task-1",
            "payer": "customer-opaque",
            "gross_amount_minor": 1200,
            "currency": "USD",
            "evidence_urls": ("https://example.com/accepted-order",),
        }])

    def test_rejects_minor_units_outside_signed_sqlite_integer_range(self):
        with self.assertRaisesRegex(ValueError, "gross_amount_minor_out_of_range"):
            self.receivable(gross=2**63)
        with self.assertRaisesRegex(ValueError, "amount_minor_out_of_range"):
            self.receipt(amount=2**63)

    def test_receipt_is_idempotent_and_stores_hash_not_raw_reference(self):
        first = self.receipt()
        second = self.receipt()
        self.assertFalse(first["duplicate"])
        self.assertTrue(second["duplicate"])
        row = self.db.connection.execute(
            "SELECT transaction_reference_hash FROM abh_receipts"
        ).fetchone()
        self.assertEqual(row[0], TX_HASH)

    def test_receipt_duplicate_with_different_amount_is_rejected(self):
        self.receipt()
        with self.assertRaisesRegex(ValueError, "idempotency_conflict"):
            self.receipt(amount=999)

    def test_partial_allocation_does_not_mark_receivable_received(self):
        self.receivable()
        self.receipt()
        self.run_async(self.ledger.allocate_receipt(
            allocation_id="alloc-1", receipt_id="receipt-1", receivable_id="recv-1",
            amount_minor=400, allocated_at=NOW,
        ))
        status = self.db.connection.execute(
            "SELECT status FROM abh_receivables WHERE receivable_id='recv-1'"
        ).fetchone()[0]
        self.assertEqual(status, "RECEIVABLE")

    def test_full_allocation_and_reconciliation(self):
        self.receivable()
        self.receipt()
        self.run_async(self.ledger.allocate_receipt(
            allocation_id="alloc-1", receipt_id="receipt-1", receivable_id="recv-1",
            amount_minor=1000, allocated_at=NOW,
        ))
        self.assertEqual(self.db.connection.execute(
            "SELECT status FROM abh_receivables"
        ).fetchone()[0], "RECEIVED")
        self.assertTrue(self.run_async(self.ledger.mark_reconciled(
            receivable_id="recv-1", evidence_url="https://example.com/reconciliation", now=NOW,
        )))
        self.assertEqual(self.db.connection.execute(
            "SELECT status FROM abh_receivables"
        ).fetchone()[0], "RECONCILED")

    def test_rejected_allocation_does_not_mutate_receivable_status(self):
        self.receivable()
        self.receipt()
        # Simulate a legacy/stale full allocation whose status was not advanced.
        self.db.connection.execute(
            "INSERT INTO abh_receipt_allocations "
            "(allocation_id, receipt_id, receivable_id, amount_minor, allocated_at, match_confidence) "
            "VALUES ('legacy-full', 'receipt-1', 'recv-1', 1000, ?, 'HIGH')",
            (NOW.isoformat(),),
        )
        self.db.connection.commit()
        with self.assertRaisesRegex(ValueError, "exceeds_unallocated"):
            self.run_async(self.ledger.allocate_receipt(
                allocation_id="alloc-over", receipt_id="receipt-1", receivable_id="recv-1",
                amount_minor=1, allocated_at=NOW,
            ))
        status = self.db.connection.execute(
            "SELECT status FROM abh_receivables WHERE receivable_id='recv-1'"
        ).fetchone()[0]
        self.assertEqual(status, "RECEIVABLE")

    def test_rejects_low_confidence_and_currency_mismatch(self):
        self.receivable()
        self.receipt()
        with self.assertRaisesRegex(ValueError, "high_confidence"):
            self.run_async(self.ledger.allocate_receipt(
                allocation_id="a1", receipt_id="receipt-1", receivable_id="recv-1",
                amount_minor=100, allocated_at=NOW, match_confidence="MEDIUM",
            ))
        self.db.connection.execute("INSERT INTO abh_work_items(task_id, opportunity_id, title, state, risk_class, created_at, updated_at) VALUES ('task-2', 'op-1', 'second order', 'ACCEPTED', 'LOW', '2026-12-20T00:00:00+00:00', '2026-12-20T00:00:00+00:00')")
        self.run_async(self.ledger.create_receivable(
            receivable_id="recv-eur", task_id="task-2", payer="p", gross_amount_minor=1000,
            currency="EUR", fee_amount_minor=0, due_at=None, receiving_account_alias=None,
            evidence_urls=["https://example.com/order"], now=NOW,
        ))
        with self.assertRaisesRegex(ValueError, "currency_mismatch"):
            self.run_async(self.ledger.allocate_receipt(
                allocation_id="a2", receipt_id="receipt-1", receivable_id="recv-eur",
                amount_minor=100, allocated_at=NOW,
            ))

    def test_one_receivable_per_task_even_with_a_new_id(self):
        self.receivable()
        for rid in ("recv-1", "recv-other"):
            with self.subTest(rid=rid), self.assertRaisesRegex(ValueError, "already_exists_for_task"):
                self.run_async(self.ledger.create_receivable(
                    receivable_id=rid, task_id="task-1", payer="p", gross_amount_minor=1,
                    currency="USD", fee_amount_minor=0, evidence_urls=[EVIDENCE], now=NOW))
        count = self.db.connection.execute("SELECT COUNT(*) FROM abh_receivables").fetchone()[0]
        self.assertEqual(count, 1)

    def test_prevents_overallocation_of_receipt_and_receivable(self):
        self.receivable()
        self.receipt()
        self.run_async(self.ledger.allocate_receipt(
            allocation_id="alloc-1", receipt_id="receipt-1", receivable_id="recv-1",
            amount_minor=700, allocated_at=NOW,
        ))
        with self.assertRaisesRegex(ValueError, "exceeds_unallocated"):
            self.run_async(self.ledger.allocate_receipt(
                allocation_id="alloc-2", receipt_id="receipt-1", receivable_id="recv-1",
                amount_minor=301, allocated_at=NOW,
            ))


if __name__ == "__main__":
    unittest.main()
