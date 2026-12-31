import sqlite3
import unittest

from replace_guard_checks import assert_replace_refused
from service_order_contract import SERVICE_ORDER_DDL

URL = "https://example.com/proof"
AT = "2026-12-21T10:00:00+00:00"


class OrderReplaceTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA foreign_keys = ON")
        self.db.executescript(SERVICE_ORDER_DDL)
        for version in (1, 2):
            self.db.execute(
                "INSERT INTO abh_service_orders VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("so-1", version, "offer-1", "1", "payer-1", "a" * 64, "b" * 64,
                 15000, "USD", "c" * 64, "agent", URL, AT))

    def test_no_order_version_can_be_replaced(self):
        for version in (1, 2):
            assert_replace_refused(self, self.db, "abh_service_orders",
                                   f"version = {version}", {"amount_minor": 1})

    def test_cancellation_event_cannot_be_replaced(self):
        self.db.execute(
            "INSERT INTO abh_service_order_events VALUES (?,?,?,?,?,?,?,?)",
            ("evt:so-1:cancel", "so-1", 2, "ORDER_CANCELLED", "agent", URL, "X", AT))
        assert_replace_refused(self, self.db, "abh_service_order_events",
                               "event_type = 'ORDER_CANCELLED'", {"actor": "intruder"})


if __name__ == "__main__":
    unittest.main()
