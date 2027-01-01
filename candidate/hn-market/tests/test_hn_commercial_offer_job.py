import json
import unittest
from datetime import datetime, timedelta, timezone

from hn_commercial_offer_job import run_hn_commercial_offer_drafts

STORY = (
    "Our small startup team needs a way to automate weekly CSV reconciliation between "
    "two vendor APIs. We currently do it manually and it takes several hours; we are "
    "looking for a small Python tool with validation and an export."
)


class FakeStatement:
    def __init__(self, db, sql):
        self.db, self.sql, self.params = db, sql, ()
        if "FROM abh_hn_market_signals" in sql:
            self.db.last_select_sql = sql

    def bind(self, *params):
        self.params = params
        return self

    async def all(self):
        if "FROM abh_hn_market_signals" in self.sql:
            cutoff, observed, retry_before, limit = self.params
            eligible = {"NEW", "VERIFY", "HOLD"}
            def parse(value):
                return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            rows = [r for r in self.db.signals if r.get("lifecycle_status", "NEW") in eligible]
            rows = [r for r in rows if parse(cutoff) <= parse(r.get("created_at")) <= parse(observed)]
            rows = [r for r in rows if r.get("lifecycle_status") != "HOLD" or
                    (r.get("updated_record_at") and parse(r["updated_record_at"]) <= parse(retry_before))]
            return {"results": rows[:limit]}
        raise AssertionError("unexpected all SQL")

    async def run(self):
        if "INSERT OR IGNORE INTO abh_commercial_offer_drafts" in self.sql:
            draft_id, lead_id, url, title, content_hash, draft_json, created_at = self.params
            if draft_id in self.db.drafts:
                return {"meta": {"changes": 0}}
            self.db.drafts[draft_id] = {"draft_id": draft_id, "content_hash": content_hash,
                "status": "DRAFT_NEEDS_OWNER_REVIEW"}
            return {"meta": {"changes": 1}}
        if "UPDATE abh_hn_market_signals" in self.sql:
            status, updated_at, signal_id = self.params
            row = next((r for r in self.db.signals if r["signal_id"] == signal_id), None)
            if row:
                row["lifecycle_status"] = status
                row["updated_record_at"] = updated_at
            return {"meta": {"changes": 1 if row else 0}}
        raise AssertionError("unexpected run SQL")

    async def first(self):
        if "FROM abh_commercial_offer_drafts" in self.sql:
            return self.db.drafts.get(self.params[0])
        raise AssertionError("unexpected first SQL")


class FakeDatabase:
    def __init__(self, signals):
        self.signals = signals
        self.drafts = {}

    def prepare(self, sql):
        return FakeStatement(self, sql)


class Response:
    def __init__(self, payload, status=200):
        self.payload, self.status = payload, status

    async def text(self):
        return json.dumps(self.payload)


class HNCommercialOfferJobTests(unittest.IsolatedAsyncioTestCase):
    def signals(self):
        return [
            {"signal_id":"sig-12345","hn_id":"12345","canonical_url":"https://news.ycombinator.com/item?id=12345",
             "title":"Ask HN: Help automate weekly vendor reconciliation","signal_type":"ASK_HN",
             "points":12,"comments_count":6,"created_at":"2026-11-26T17:00:00Z","lifecycle_status":"NEW"},
            {"signal_id":"sig-12346","hn_id":"12346","canonical_url":"https://news.ycombinator.com/item?id=12346",
             "title":"Ask HN: Which books should I read?","signal_type":"ASK_HN",
             "points":3,"comments_count":1,"created_at":"2026-11-26T16:00:00Z","lifecycle_status":"NEW"},
        ]

    async def test_qualifies_persists_and_advances_lifecycle(self):
        db=FakeDatabase(self.signals())
        calls=[]
        async def fetch(url,headers):
            calls.append(url)
            hn_id=url.rsplit("/",1)[-1]
            if hn_id=="12345":
                return Response({"id":12345,"author":"founder_user","text":STORY})
            return Response({"id":12346,"author":"reader","text":"Looking for book recommendations."})
        result=await run_hn_commercial_offer_drafts(db,fetch,now=datetime(2026,11,27,tzinfo=timezone.utc))
        self.assertEqual(result["signals_examined"],2)
        self.assertEqual(result["qualified"],1)
        self.assertEqual(result["rejected"],1)
        self.assertEqual(result["drafts_inserted"],1)
        self.assertEqual(result["drafts_verified"],1)
        self.assertEqual(result["lifecycle_updates"],2)
        self.assertFalse(result["external_actions"])
        self.assertEqual(len(calls),2)
        self.assertEqual(db.signals[0]["lifecycle_status"],"PROPOSAL_DRAFT")
        self.assertEqual(db.signals[1]["lifecycle_status"],"REJECTED")

    async def test_processed_signals_do_not_repeat_next_cycle(self):
        db=FakeDatabase(self.signals())
        async def fetch(url,headers):
            hn_id=url.rsplit("/",1)[-1]
            if hn_id=="12345":
                return Response({"id":12345,"author":"founder_user","text":STORY})
            return Response({"id":12346,"author":"reader","text":"books"})
        observed=datetime(2026,11,27,tzinfo=timezone.utc)
        first=await run_hn_commercial_offer_drafts(db,fetch,now=observed)
        calls=[]
        async def fetch_again(url,headers):
            calls.append(url)
            return Response({"id":12345,"author":"founder_user","text":STORY})
        second=await run_hn_commercial_offer_drafts(db,fetch_again,now=observed + timedelta(hours=1))
        self.assertEqual(first["drafts_inserted"],1)
        self.assertEqual(second["signals_examined"],0)
        self.assertEqual(second["lifecycle_updates"],0)
        self.assertEqual(calls,[])
        self.assertEqual(len(db.drafts),1)

    async def test_transient_fetch_failure_is_held_for_cooldown(self):
        db=FakeDatabase([{"signal_id":"sig-fail","hn_id":"12347","canonical_url":"https://news.ycombinator.com/item?id=12347",
            "title":"Ask HN: Help","signal_type":"ASK_HN","points":5,"comments_count":2,
            "created_at":"2026-11-26T15:00:00Z","lifecycle_status":"NEW"}])
        calls=[]
        async def fail(url,headers):
            calls.append(url)
            return Response({},status=503)
        observed=datetime(2026,11,27,tzinfo=timezone.utc)
        first=await run_hn_commercial_offer_drafts(db,fail,now=observed)
        second=await run_hn_commercial_offer_drafts(db,fail,now=observed + timedelta(hours=1))
        self.assertEqual(first["fetch_failed"],1)
        self.assertEqual(db.signals[0]["lifecycle_status"],"HOLD")
        self.assertEqual(second["signals_examined"],0)
        self.assertEqual(len(calls),1)

    async def test_stale_signals_are_not_fetched_or_drafted(self):
        signals=[{"signal_id":"sig-stale","hn_id":"12348","canonical_url":"https://news.ycombinator.com/item?id=12348",
            "title":"Ask HN: Need an automation tool","signal_type":"ASK_HN","points":20,"comments_count":8,
            "created_at":"2026-11-01T15:00:00Z","lifecycle_status":"NEW"}]
        db=FakeDatabase(signals)
        calls=[]
        async def never_fetch(url,headers):
            calls.append(url)
            raise AssertionError("stale signals must not be fetched")
        result=await run_hn_commercial_offer_drafts(db,never_fetch,now=datetime(2026,12,10,tzinfo=timezone.utc))
        self.assertEqual(result["signals_examined"],0)
        self.assertEqual(result["drafts_inserted"],0)
        self.assertEqual(calls,[])

    async def test_batch_limit_and_invalid_id_are_bounded(self):
        signals=[{"signal_id":f"sig-{i}","hn_id":"bad","canonical_url":"https://news.ycombinator.com/item?id=bad",
            "title":"Ask HN: bad id","signal_type":"ASK_HN","points":1,"comments_count":0,
            "created_at":"2026-11-26T15:00:00Z","lifecycle_status":"NEW"} for i in range(8)]
        db=FakeDatabase(signals)
        async def never_fetch(url,headers):
            raise AssertionError("invalid IDs must not fetch")
        result=await run_hn_commercial_offer_drafts(db,never_fetch,now=datetime(2026,11,27,tzinfo=timezone.utc),limit=3)
        self.assertEqual(result["signals_examined"],3)
        self.assertIn("ORDER BY points DESC,comments_count DESC,story_chars DESC,created_at DESC",db.last_select_sql)
        self.assertEqual(result["rejected"],3)
        self.assertEqual(result["lifecycle_updates"],3)
        self.assertEqual([r["lifecycle_status"] for r in signals[:3]],["REJECTED"]*3)

if __name__=="__main__":
    unittest.main()
