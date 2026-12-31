import json
import unittest
from datetime import datetime, timezone

from evidence_producer import run_evidence_batch

KEY = "github-evidence-producer-batch-test-key-32-bytes"
NOW = datetime.now(timezone.utc)
REPOSITORY = "acme/public-project"
ISSUE_NUMBER = 17
CANONICAL = "https://github.com/acme/public-project/issues/17"
BASE = "https://api.github.com/repos/acme/public-project"
ISSUE_API = BASE + "/issues/17"
REQUIREMENTS = """## Requirements

- Implement the documented API response.
- Add regression tests for malformed input.
- Ensure existing clients remain compatible.
"""


class Statement:
    def __init__(self, db, sql):
        self.db, self.sql, self.params = db, sql, ()

    def bind(self, *args):
        self.params = args
        return self

    async def all(self):
        if "FROM abh_unified_intake" in self.sql:
            self.db.last_query = self.sql
            return type("Result", (), {"results": self.db.intake})()
        raise AssertionError(self.sql)

    async def run(self):
        if "INSERT INTO abh_evidence_bundles" in self.sql:
            p = self.params
            self.db.saved[p[0]] = {"bundle_id": p[0], "bundle_json": p[5], "intake_id": p[1]}
        else:
            raise AssertionError(self.sql)

    async def first(self):
        return self.db.saved.get(self.params[0])


class DB:
    def __init__(self, rows):
        self.intake, self.saved, self.last_query = rows, {}, ""

    def prepare(self, sql):
        return Statement(self, sql)


class Response:
    status = 200

    def __init__(self, payload):
        self.payload = payload

    async def text(self):
        return json.dumps(self.payload)


class GitHubEvidenceBatchTests(unittest.IsolatedAsyncioTestCase):
    async def test_github_issue_batch_uses_explicit_fetcher_and_persists_only_requirements(self):
        row = {
            "intake_id": "github_issues:acme/public-project#17",
            "source": "github_issues", "source_id": "acme/public-project#17",
            "canonical_url": CANONICAL,
        }
        db = DB([row])
        calls = []

        async def github_fetch(url):
            calls.append(url)
            if url == BASE:
                return Response({
                    "full_name": REPOSITORY, "private": False, "archived": False,
                    "disabled": False, "owner": {"login": "acme"},
                })
            if url == ISSUE_API:
                return Response({
                    "html_url": CANONICAL, "state": "open", "assignees": [],
                    "locked": False, "body": REQUIREMENTS, "updated_at": NOW.isoformat(),
                })
            raise AssertionError("unexpected GitHub API URL: " + url)

        async def unused_clawlancer(url):
            raise AssertionError("GitHub rows must use github_fetcher")

        result = await run_evidence_batch(
            db, fetcher=unused_clawlancer, github_fetcher=github_fetch,
            signing_key=KEY, now=NOW, limit=1, run_id="github-batch-test",
        )
        self.assertEqual(calls, [BASE, ISSUE_API])
        self.assertIn("i.source IN ('clawlancer','taskmarket','github_issues')", db.last_query)
        self.assertEqual(result["produced"], 1)
        self.assertEqual(result["failed"], 0)
        saved = json.loads(next(iter(db.saved.values()))["bundle_json"])
        self.assertEqual(len(saved["items"]), 1)
        self.assertEqual(saved["items"][0]["type"], "task_requirements")
        self.assertEqual(saved["validation"]["status"], "HOLD")
        self.assertIn("task_requirements_verified", saved["validation"]["verified_gates"])
        self.assertIsNone(saved["reward"])
        self.assertFalse(result["external_actions"])

    async def test_github_rows_are_not_selected_without_explicit_github_fetcher(self):
        db = DB([])
        async def unused(url):
            raise AssertionError("no source fetch expected")
        result = await run_evidence_batch(
            db, fetcher=unused, signing_key=KEY, now=NOW, limit=1, run_id="no-github-fetcher",
        )
        self.assertIn("i.source IN ('clawlancer','taskmarket')", db.last_query)
        self.assertNotIn("i.source IN ('clawlancer','taskmarket','github_issues')", db.last_query)
        self.assertEqual(result["produced"], 0)
        self.assertEqual(result["failed"], 0)

    async def test_invalid_github_source_id_is_saved_as_sanitized_hold_not_batch_crash(self):
        row = {
            "intake_id": "github_issues:bad", "source": "github_issues",
            "source_id": "../repo#17", "canonical_url": CANONICAL,
        }
        db = DB([row])
        async def unused(url):
            raise AssertionError("invalid source ID must fail before fetch")
        result = await run_evidence_batch(
            db, fetcher=unused, github_fetcher=unused, signing_key=KEY,
            now=NOW, limit=1, run_id="invalid-github-source",
        )
        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["produced"], 1)
        saved = json.loads(next(iter(db.saved.values()))["bundle_json"])
        self.assertEqual(saved["items"], [])
        self.assertEqual(saved["issues"], ["producer_attempt_failed:ValueError"])
        self.assertNotIn("../repo", json.dumps(saved))


if __name__ == "__main__":
    unittest.main()
