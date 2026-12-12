import asyncio
import json
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from urllib.parse import urlparse

from autonomous_bounty_hunter.github_issue_normalizer import normalize_search_payload
from discovery_runtime import _assess_candidate_competition


NOW = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)


class FakeResponse:
    def __init__(self, payload):
        self.status = 200
        self.headers = {}
        self.payload = json.dumps(payload)

    async def text(self):
        return self.payload


class DiscoveryRuntimeCompetitionTests(unittest.TestCase):
    def test_normalizer_preserves_issue_author_login(self):
        payload = {
            "total_count": 1,
            "incomplete_results": False,
            "items": [{
                "number": 42,
                "title": "Bounty",
                "html_url": "https://github.com/example/project/issues/42",
                "repository_url": "https://api.github.com/repos/example/project",
                "updated_at": "2026-12-12T11:00:00Z",
                "labels": [],
                "comments": 1,
                "state": "open",
                "assignees": [],
                "body": "Please help",
                "user": {"login": "IssueOwner"},
            }],
        }
        candidate = normalize_search_payload(
            payload, observed_at=NOW, page=1, per_page=10
        ).candidates[0]
        self.assertEqual(candidate.author_login, "IssueOwner")

    def test_runtime_excludes_issue_author_from_competitor_count(self):
        candidate = SimpleNamespace(
            opportunity=SimpleNamespace(
                url="https://github.com/example/project/issues/42",
                source="github_issues",
                source_id="example/project#42",
            ),
            repository="example/project",
            number=42,
            comments_count=1,
            state="open",
            assignees=(),
            author_login="IssueOwner",
        )
        calls = []

        async def fetcher(url, *, headers):
            calls.append(url)
            path = urlparse(url).path
            if path.endswith("/pulls"):
                return FakeResponse([])
            if path.endswith("/comments"):
                return FakeResponse([{
                    "body": "I'll take this issue",
                    "html_url": "https://github.com/example/project/issues/42#issuecomment-1",
                    "user": {"login": "issueowner", "type": "User"},
                }])
            self.fail(f"unexpected endpoint: {url}")

        class Store:
            def __init__(self):
                self.gates = []

            async def record_gate_update(self, **kwargs):
                self.gates.append(kwargs["gate"])

        store = Store()
        updates = asyncio.run(_assess_candidate_competition(
            store, candidate, fetcher=fetcher, assessed_at=NOW
        ))
        self.assertEqual(updates, 1)
        self.assertEqual(len(calls), 2)
        self.assertEqual(store.gates[-1].name, "practical_availability")
        self.assertTrue(store.gates[-1].passed)
        self.assertFalse(store.gates[-1].unknown)


if __name__ == "__main__":
    unittest.main()
