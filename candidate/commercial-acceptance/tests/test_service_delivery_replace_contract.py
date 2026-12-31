import unittest

from replace_guard_checks import assert_replace_refused
from test_service_delivery_contract import (
    SQLiteD1, ServiceDeliveryStore, ServiceOrderStore, delivery_terms, order_terms, run,
)


class DeliveryReplaceTests(unittest.TestCase):
    def test_delivery_cannot_be_replaced_by_id_or_sequence(self):
        db = SQLiteD1()
        self.addCleanup(db.connection.close)
        run(ServiceOrderStore(db).record_order_version(**order_terms()))
        run(ServiceDeliveryStore(db).record_delivery(**delivery_terms()))
        for changes in ({"delivered_artifact_sha256": "9" * 64}, {"delivery_id": "d-other"}):
            assert_replace_refused(self, db.connection, "abh_service_deliveries",
                                   "delivery_seq = 1", changes)


if __name__ == "__main__":
    unittest.main()
