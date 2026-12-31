import json
import unittest
from datetime import datetime, timezone

from evidence_producer import persist_evidence_bundle


class FakeStatement:
    def __init__(self, db, sql):
        self.db, self.sql, self.params = db, sql, ()
    def bind(self, *params):
        self.params = params
        return self
    async def run(self):
        if self.sql.lstrip().startswith("INSERT"):
            (bundle_id, intake_id, source, source_id, url, encoded, produced, version) = self.params
            self.db.rows[bundle_id] = {"bundle_id": bundle_id, "bundle_json": encoded}
    async def first(self):
        key = self.params[0]
        return self.db.rows.get(key)


class FakeDatabase:
    def __init__(self):
        self.rows = {}
    def prepare(self, sql):
        return FakeStatement(self, sql)


class EvidencePersistenceTests(unittest.IsolatedAsyncioTestCase):
    async def test_insert_and_exact_readback(self):
        db = FakeDatabase()
        bundle = {"items": [{"type": "reward_terms"}], "producer_version": "0.1.0"}
        result = await persist_evidence_bundle(
            db, intake_id="intake-1", source="clawlancer", source_id="listing-1",
            canonical_url="https://clawlancer.ai/listings/listing-1", bundle=bundle,
            produced_at=datetime(2026, 11, 26, tzinfo=timezone.utc),
        )
        self.assertEqual(result["status"], "VERIFIED")
        self.assertEqual(result["item_count"], 1)
        saved = db.rows[result["bundle_id"]]
        self.assertEqual(json.loads(saved["bundle_json"]), bundle)

    async def test_missing_identity_rejected(self):
        with self.assertRaises(ValueError):
            await persist_evidence_bundle(
                FakeDatabase(), intake_id="", source="clawlancer", source_id="x",
                canonical_url="https://example.com", bundle={},
            )


if __name__ == "__main__":
    unittest.main()
