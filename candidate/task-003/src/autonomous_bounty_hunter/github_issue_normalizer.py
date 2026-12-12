"""Pure normalization of GitHub Issues Search payloads.

This module is safe to reuse in runtimes that provide their own HTTP transport,
including Cloudflare Workers. It performs no network or filesystem operations.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterator, overload
from urllib.parse import urlparse

from .models import Opportunity, OpportunityStatus


class GitHubIssuePayloadError(ValueError):
    """Raised when an untrusted GitHub search payload is malformed."""


@dataclass(frozen=True, slots=True)
class GitHubIssueCandidate:
    opportunity: Opportunity
    repository: str
    number: int
    body: str
    labels: tuple[str, ...]
    comments_count: int
    state: str
    assignees: tuple[str, ...]
    updated_at: datetime
    raw_content: bytes
    author_login: str | None = None


@dataclass(frozen=True, slots=True)
class GitHubIssueSearchResult:
    """One bounded page plus explicit completeness metadata."""

    candidates: tuple[GitHubIssueCandidate, ...]
    total_count: int
    incomplete_results: bool
    page: int
    per_page: int

    def __iter__(self) -> Iterator[GitHubIssueCandidate]:
        return iter(self.candidates)

    def __len__(self) -> int:
        return len(self.candidates)

    @overload
    def __getitem__(self, index: int) -> GitHubIssueCandidate: ...

    @overload
    def __getitem__(self, index: slice) -> tuple[GitHubIssueCandidate, ...]: ...

    def __getitem__(self, index: int | slice) -> GitHubIssueCandidate | tuple[GitHubIssueCandidate, ...]:
        return self.candidates[index]


def _validated_github_urls(html_url: object, repository_url: object, number: object) -> str:
    if not isinstance(html_url, str) or not isinstance(repository_url, str):
        raise ValueError("issue and repository URLs must be strings")

    issue = urlparse(html_url)
    repository_api = urlparse(repository_url)
    if (
        issue.scheme != "https"
        or issue.hostname != "github.com"
        or issue.port is not None
        or issue.username is not None
        or issue.password is not None
        or issue.query
        or issue.fragment
        or repository_api.scheme != "https"
        or repository_api.hostname != "api.github.com"
        or repository_api.port is not None
        or repository_api.username is not None
        or repository_api.password is not None
        or repository_api.query
        or repository_api.fragment
    ):
        raise ValueError("issue URLs must use the official GitHub hosts")

    repo_parts = repository_api.path.split("/")
    issue_parts = issue.path.split("/")
    valid_repository_path = (
        len(repo_parts) == 4
        and repo_parts[0] == ""
        and repo_parts[1] == "repos"
        and bool(repo_parts[2])
        and bool(repo_parts[3])
    )
    valid_issue_path = (
        len(issue_parts) == 5
        and issue_parts[0] == ""
        and issue_parts[1].casefold() == repo_parts[2].casefold()
        and issue_parts[2].casefold() == repo_parts[3].casefold()
        and issue_parts[3] == "issues"
        and issue_parts[4] == str(number)
    ) if valid_repository_path else False
    if not valid_repository_path or not valid_issue_path:
        raise ValueError("issue URL and repository URL do not identify the same issue")

    return f"{repo_parts[2]}/{repo_parts[3]}"


def normalize_search_payload(
    payload: object,
    *,
    observed_at: datetime,
    page: int,
    per_page: int,
) -> GitHubIssueSearchResult:
    """Validate and normalize one GitHub Issues Search response page."""
    if observed_at.tzinfo is None or observed_at.utcoffset() is None:
        raise ValueError("observed_at must be timezone-aware")
    if isinstance(page, bool) or not isinstance(page, int) or page < 1:
        raise ValueError("page must be a positive integer")
    if isinstance(per_page, bool) or not isinstance(per_page, int) or not 1 <= per_page <= 100:
        raise ValueError("per_page must be an integer between 1 and 100")
    if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
        raise GitHubIssuePayloadError("GitHub API response is missing the items array")

    total_count = payload.get("total_count")
    incomplete_results = payload.get("incomplete_results")
    items = payload["items"]
    if (
        isinstance(total_count, bool)
        or not isinstance(total_count, int)
        or total_count < 0
        or not isinstance(incomplete_results, bool)
        or len(items) > per_page
        or len(items) > total_count
    ):
        raise GitHubIssuePayloadError("GitHub API response has invalid search completeness metadata")

    candidates: list[GitHubIssueCandidate] = []
    for item in items:
        if not isinstance(item, dict) or "pull_request" in item:
            continue
        try:
            number = item["number"]
            title = item["title"]
            repository = _validated_github_urls(
                item["html_url"], item["repository_url"], number
            )
            updated_at = datetime.fromisoformat(
                item["updated_at"].replace("Z", "+00:00")
            )
            if updated_at.tzinfo is None or updated_at.utcoffset() is None:
                raise ValueError("updated_at must include a timezone")
            labels_raw = item.get("labels", [])
            if not isinstance(labels_raw, list):
                raise ValueError("labels must be a list")
            labels_list: list[str] = []
            for label in labels_raw:
                if not isinstance(label, dict) or not isinstance(label.get("name"), str):
                    raise ValueError("label entries must contain a string name")
                labels_list.append(label["name"])
            comments_count = item.get("comments", 0)
            state = item.get("state")
            author_raw = item.get("user")
            if author_raw is None:
                author_login = None
            elif isinstance(author_raw, dict) and isinstance(author_raw.get("login"), str) and author_raw["login"].strip():
                author_login = author_raw["login"].strip()
            else:
                raise ValueError("user must be null or contain a non-empty login")
            assignees_raw = item.get("assignees", [])
            if not isinstance(assignees_raw, list):
                raise ValueError("assignees must be a list")
            assignees: list[str] = []
            for assignee in assignees_raw:
                if not isinstance(assignee, dict) or not isinstance(assignee.get("login"), str) or not assignee["login"].strip():
                    raise ValueError("assignee entries must contain a login")
                assignees.append(assignee["login"])
            body = item.get("body") or ""
            if (
                isinstance(number, bool) or not isinstance(number, int) or number < 1
                or not isinstance(title, str) or not title.strip()
                or not isinstance(body, str)
                or state not in {"open", "closed"}
                or isinstance(comments_count, bool) or not isinstance(comments_count, int)
                or comments_count < 0
            ):
                raise ValueError("invalid issue fields")
            updated_at = updated_at.astimezone(timezone.utc)
            raw_content = json.dumps(
                item, sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
        except (KeyError, AttributeError, TypeError, ValueError) as exc:
            raise GitHubIssuePayloadError("GitHub API returned an issue with invalid fields") from exc

        opportunity = Opportunity(
            opportunity_id=f"github:{repository}#{number}",
            source="github_issues",
            source_id=f"{repository}#{number}",
            url=item["html_url"],
            title=title.strip(),
            discovered_at=observed_at.astimezone(timezone.utc),
            status=OpportunityStatus.DISCOVERED,
        )
        candidates.append(
            GitHubIssueCandidate(
                opportunity=opportunity,
                repository=repository,
                number=number,
                body=body,
                labels=tuple(labels_list),
                comments_count=comments_count,
                state=state,
                assignees=tuple(assignees),
                author_login=author_login,
                updated_at=updated_at,
                raw_content=raw_content,
            )
        )

    return GitHubIssueSearchResult(
        candidates=tuple(candidates),
        total_count=total_count,
        incomplete_results=incomplete_results,
        page=page,
        per_page=per_page,
    )
