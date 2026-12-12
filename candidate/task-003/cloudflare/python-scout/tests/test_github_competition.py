import json
import unittest
from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

from github_competition import assess_github_competition
from github_discovery import GitHubRuntimeError
from autonomous_bounty_hunter.opportunity_trust import CompetitionStatus, EvidenceStatus

NOW = datetime(2026, 11, 10, 22, 0, tzinfo=timezone.utc)
REPO = "example/project"
ISSUE_URL = "https://github.com/example/project/issues/42"


class FakeResponse:
    def __init__(self, payload, *, status=200, headers=None):
        self.status = status
        self.headers = headers or {}
        self.payload = json.dumps(payload)

    async def text(self):
        return self.payload


def make_pr(title="Unrelated improvement", body="", state="open", merged_at=None, number=5, login="contributor", user_type="User"):
    return {
        "number": number,
        "title": title,
        "body": body,
        "state": state,
        "merged_at": merged_at,
        "html_url": f"https://github.com/example/project/pull/{number}",
        "user": {"login": login, "type": user_type},
    }


def make_comment(body, number=1, login="contributor", user_type="User"):
    return {
        "body": body,
        "html_url": f"https://github.com/example/project/issues/42#issuecomment-{number}",
        "user": {"login": login, "type": user_type},
    }


class CompetitionVerifierTests(unittest.IsolatedAsyncioTestCase):
    async def run_assessment(self, pulls, comments=None, *, comments_count=0, issue_state="open", assignees=(), issue_author_login=None):
        calls = []
        async def fetcher(url, *, headers):
            calls.append(url)
            parsed = urlparse(url)
            query = parse_qs(parsed.query)
            self.assertEqual(query.get("per_page"), ["100"])
            if parsed.path.endswith("/pulls"):
                page = int(query["page"][0])
                return FakeResponse(pulls.get(page, []))
            if parsed.path.endswith("/comments"):
                page = int(query["page"][0])
                return FakeResponse((comments or {}).get(page, []))
            self.fail(f"unexpected endpoint: {url}")
        result = await assess_github_competition(
            fetcher, repository=REPO, issue_number=42, issue_url=ISSUE_URL,
            comments_count=comments_count, issue_state=issue_state,
            assignees=assignees, observed_at=NOW, issue_author_login=issue_author_login,
        )
        return result, calls


    async def test_closed_issue_is_not_open_and_never_scanned(self):
        result, calls = await self.run_assessment({}, issue_state="closed")
        self.assertFalse(result.issue_open)
        self.assertEqual(result.status, CompetitionStatus.UNKNOWN)
        self.assertEqual(result.listing_evidence.status, EvidenceStatus.PASS)
        self.assertEqual(calls, [])

    async def test_assigned_issue_is_competed_without_network_scan(self):
        result, calls = await self.run_assessment(
            {}, assignees=("someone-else",)
        )
        self.assertTrue(result.issue_open)
        self.assertEqual(result.status, CompetitionStatus.COMPETED)
        self.assertEqual(result.evidence.reason, "issue_assigned_to_contributor")
        self.assertEqual(result.competing_attempts, 0)
        self.assertEqual(calls, [])

    async def test_no_competing_pr_or_claim_is_available(self):
        result, calls = await self.run_assessment({1: [make_pr()]})
        self.assertEqual(result.status, CompetitionStatus.AVAILABLE)
        self.assertEqual(result.evidence.status, EvidenceStatus.PASS)
        self.assertTrue(result.scan_complete)
        self.assertEqual(len(calls), 1)

    async def test_open_pull_request_referencing_issue_is_competed(self):
        result, _ = await self.run_assessment({
            1: [make_pr(title="Fix #42", body="This addresses the bounty")],
        })
        self.assertEqual(result.status, CompetitionStatus.COMPETED)
        self.assertEqual(result.evidence.status, EvidenceStatus.PASS)
        self.assertIn("/pull/5", result.evidence.source_urls[0])

    async def test_merged_pull_request_referencing_issue_is_competed(self):
        result, _ = await self.run_assessment({
            1: [make_pr(title="Close #42", state="closed", merged_at="2026-11-09T12:00:00Z")],
        })
        self.assertEqual(result.status, CompetitionStatus.COMPETED)

    async def test_closed_unmerged_pull_request_keeps_availability_unknown(self):
        result, _ = await self.run_assessment({
            1: [make_pr(title="Fix #42", state="closed", merged_at=None)],
        })
        self.assertEqual(result.status, CompetitionStatus.UNKNOWN)
        self.assertEqual(
            result.evidence.reason,
            "closed_unmerged_pull_request_references_issue_requires_manual_review",
        )

    async def test_explicit_claim_comment_is_competed(self):
        result, calls = await self.run_assessment(
            {1: []}, {1: [make_comment("I'll take this issue")]}, comments_count=1
        )
        self.assertEqual(result.status, CompetitionStatus.COMPETED)
        self.assertEqual(result.evidence.reason, "issue_comment_contains_explicit_work_claim")
        self.assertEqual(len(calls), 2)

    async def test_full_bounded_pr_page_returns_unknown_not_available(self):
        pages = {1: [make_pr(number=i) for i in range(1, 101)]}
        result, calls = await self.run_assessment(pages)
        self.assertEqual(result.status, CompetitionStatus.UNKNOWN)
        self.assertEqual(result.evidence.status, EvidenceStatus.UNKNOWN)
        self.assertFalse(result.scan_complete)
        self.assertEqual(result.pull_requests_scanned, 100)
        self.assertEqual(len(calls), 1)


    async def test_full_comment_page_returns_unknown_not_available(self):
        comments = {1: [make_comment("Discussion note", number=i) for i in range(1, 101)]}
        result, calls = await self.run_assessment(
            {1: []}, comments, comments_count=100
        )
        self.assertEqual(result.status, CompetitionStatus.UNKNOWN)
        self.assertFalse(result.scan_complete)
        self.assertEqual(result.comments_scanned, 100)
        self.assertEqual(len(calls), 2)

    async def test_rate_limit_is_propagated_as_unknown_not_silently_available(self):
        async def limited_fetcher(url, *, headers):
            return FakeResponse(
                [], status=403, headers={"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1790000000"}
            )
        with self.assertRaises(GitHubRuntimeError) as raised:
            await assess_github_competition(
                limited_fetcher, repository=REPO, issue_number=42,
                issue_url=ISSUE_URL, comments_count=0, issue_state="open",
                assignees=(), observed_at=NOW,
            )
        self.assertEqual(raised.exception.rate_limit_kind, "primary")

    async def test_invalid_repository_and_issue_url_are_rejected(self):
        async def unused_fetcher(url, *, headers):
            self.fail("network must not be called for invalid input")
        with self.assertRaises(ValueError):
            await assess_github_competition(
                unused_fetcher, repository="https://evil.example/repo",
                issue_number=42, issue_url=ISSUE_URL, comments_count=0,
                issue_state="open", assignees=(),
            )
        with self.assertRaises(ValueError):
            await assess_github_competition(
                unused_fetcher, repository=REPO, issue_number=42,
                issue_url="https://evil.example/issues/42", comments_count=0,
                issue_state="open", assignees=(),
            )

    async def test_invalid_comments_count_is_rejected(self):
        async def unused_fetcher(url, *, headers):
            self.fail("network must not be called for invalid input")
        with self.assertRaises(ValueError):
            await assess_github_competition(
                unused_fetcher, repository=REPO, issue_number=42,
                issue_url=ISSUE_URL, comments_count=True,
                issue_state="open", assignees=(),
            )


    async def test_negated_claims_do_not_count(self):
        result, _ = await self.run_assessment(
            {1: []},
            {1: [
                make_comment("I'm not working on this", number=1, login="alice"),
                make_comment("I will not take this issue", number=2, login="bob"),
                make_comment("I can't take this", number=3, login="carol"),
            ]},
            comments_count=3,
        )
        self.assertEqual(result.competing_attempts, 0)
        self.assertEqual(result.status, CompetitionStatus.AVAILABLE)

    async def test_blockquoted_and_inline_quoted_claims_do_not_count(self):
        result, _ = await self.run_assessment(
            {1: []},
            {1: [
                make_comment("> I'll take this issue", number=1, login="alice"),
                make_comment('The previous user said "I will take this issue".', number=2, login="bob"),
            ]},
            comments_count=2,
        )
        self.assertEqual(result.competing_attempts, 0)
        self.assertEqual(result.status, CompetitionStatus.AVAILABLE)

    async def test_logins_are_deduplicated_case_insensitively(self):
        result, _ = await self.run_assessment(
            {1: []},
            {1: [
                make_comment("I'll take this issue", number=1, login="Alice"),
                make_comment("I am working on this", number=2, login="aLiCe"),
            ]},
            comments_count=2,
        )
        self.assertEqual(result.competing_attempts, 1)
        self.assertEqual(result.status, CompetitionStatus.COMPETED)

    async def test_deleted_ghost_user_is_not_counted(self):
        result, _ = await self.run_assessment(
            {1: []},
            {1: [make_comment("I'll take this issue", login="ghost")]},
            comments_count=1,
        )
        self.assertEqual(result.competing_attempts, 0)
        self.assertEqual(result.status, CompetitionStatus.AVAILABLE)

    async def test_bot_suffix_and_bot_type_are_excluded(self):
        result, _ = await self.run_assessment(
            {1: []},
            {1: [
                make_comment("I'll take this issue", number=1, login="helper[bot]"),
                make_comment("I'll take this issue", number=2, login="automation", user_type="Bot"),
            ]},
            comments_count=2,
        )
        self.assertEqual(result.competing_attempts, 0)
        self.assertEqual(result.status, CompetitionStatus.AVAILABLE)

    async def test_copilot_style_accounts_are_excluded(self):
        result, _ = await self.run_assessment(
            {1: []},
            {1: [make_comment("I'll take this issue", login="copilot-swe-agent")]},
            comments_count=1,
        )
        self.assertEqual(result.competing_attempts, 0)
        self.assertEqual(result.status, CompetitionStatus.AVAILABLE)

    async def test_closed_unmerged_pr_does_not_count_as_attempt(self):
        result, _ = await self.run_assessment({
            1: [make_pr(title="Fix #42", state="closed", merged_at=None, login="closed-author")],
        })
        self.assertEqual(result.competing_attempts, 0)
        self.assertEqual(result.status, CompetitionStatus.UNKNOWN)

    async def test_issue_author_comment_is_not_counted(self):
        result, _ = await self.run_assessment(
            {1: []},
            {1: [make_comment("I'll take this issue", login="IssueOwner")]},
            comments_count=1,
            issue_author_login="issueowner",
        )
        self.assertEqual(result.competing_attempts, 0)
        self.assertEqual(result.status, CompetitionStatus.AVAILABLE)

    async def test_distinct_pr_and_comment_authors_are_counted_once_each(self):
        result, _ = await self.run_assessment(
            {1: [make_pr(title="Fix #42", login="PR-Author")]},
            {1: [make_comment("I'll take this issue", login="comment-author")]},
            comments_count=1,
        )
        self.assertEqual(result.competing_attempts, 2)
        self.assertEqual(result.status, CompetitionStatus.COMPETED)

    async def test_incomplete_scan_keeps_found_attempts_as_lower_bound(self):
        pulls = {1: [make_pr(title="Fix #42", number=i, login="alice") for i in range(1, 101)]}
        result, _ = await self.run_assessment(pulls)
        self.assertEqual(result.competing_attempts, 1)
        self.assertFalse(result.scan_complete)
        self.assertEqual(result.status, CompetitionStatus.COMPETED)


if __name__ == "__main__":
    unittest.main()
