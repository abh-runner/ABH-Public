"""Read-only GitHub pull-request and issue-comment competition verifier."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlencode, urlsplit

from autonomous_bounty_hunter.opportunity_trust import (
    CompetitionStatus, Evidence, EvidenceStatus,
)
from github_discovery import GitHubRuntimeError

MAX_RESPONSE_BYTES = 2 * 1024 * 1024
PER_PAGE = 100
MAX_PAGES = 1
GITHUB_HEADERS = {
    "Accept": "application/vnd.github+json",
    "User-Agent": "autonomous-bounty-hunter-cloudflare/0.1 read-only-competition-check",
    "X-GitHub-Api-Version": "2022-11-28",
}
CLAIM_PATTERNS = (
    re.compile(r"\b(?:i|we)\s*(?:will|'ll)\s+(?:take|claim|work on|handle)\s+(?:this|it|the issue)\b", re.I),
    re.compile(r"\b(?:i am|i'm)\s+working on\s+(?:this|it|the issue)\b", re.I),
    re.compile(r"\bclaiming\s+(?:this|the issue)\b", re.I),
)


@dataclass(frozen=True, slots=True)
class CompetitionAssessment:
    issue_open: bool
    listing_evidence: Evidence
    status: CompetitionStatus
    evidence: Evidence
    pull_requests_scanned: int
    comments_scanned: int
    scan_complete: bool
    competing_attempts: int


def _repository_parts(repository: str) -> tuple[str, str]:
    if not isinstance(repository, str) or not re.fullmatch(
        r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository
    ):
        raise ValueError("repository must be owner/name")
    owner, name = repository.split("/", 1)
    if owner in {".", ".."} or name in {".", ".."}:
        raise ValueError("repository owner and name must be valid path segments")
    return owner, name


def _validate_issue_url(issue_url: str, repository: str, issue_number: int) -> None:
    parsed = urlsplit(issue_url)
    owner, name = _repository_parts(repository)
    if (
        parsed.scheme != "https" or parsed.hostname != "github.com"
        or parsed.port is not None or parsed.username or parsed.password
        or parsed.query or parsed.fragment
        or parsed.path != f"/{owner}/{name}/issues/{issue_number}"
    ):
        raise ValueError("issue_url must be the canonical GitHub issue URL")


async def _fetch_json_list(fetcher: Callable[..., Any], url: str) -> list[dict[str, Any]]:
    response = await fetcher(url, headers=GITHUB_HEADERS)
    status = int(response.status)
    if status != 200:
        headers = response.headers
        remaining = headers.get("X-RateLimit-Remaining")
        retry_after = headers.get("Retry-After")
        reset = headers.get("X-RateLimit-Reset")
        try:
            remaining_value = int(remaining) if remaining is not None else None
        except (TypeError, ValueError):
            remaining_value = None
        try:
            reset_value = int(reset) if reset is not None else None
        except (TypeError, ValueError):
            reset_value = None
        if status == 403 and remaining_value == 0:
            kind = "primary"
        elif status == 429 or (status == 403 and retry_after is not None):
            kind = "secondary"
        else:
            kind = None
        raise GitHubRuntimeError(
            f"GitHub API returned HTTP {status}", status_code=status,
            rate_limit_kind=kind, retry_after=str(retry_after) if retry_after is not None else None,
            rate_limit_reset=reset_value,
        )

    content_length = response.headers.get("Content-Length")
    if content_length is not None:
        try:
            if int(content_length) > MAX_RESPONSE_BYTES:
                raise GitHubRuntimeError("GitHub API response exceeds the configured byte limit")
        except ValueError as exc:
            raise GitHubRuntimeError("GitHub API returned invalid Content-Length") from exc
    body = await response.text()
    if len(body.encode("utf-8")) > MAX_RESPONSE_BYTES:
        raise GitHubRuntimeError("GitHub API response exceeds the configured byte limit")
    try:
        payload = json.loads(body)
    except (TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise GitHubRuntimeError("GitHub API returned invalid JSON") from exc
    if not isinstance(payload, list) or any(not isinstance(item, dict) for item in payload):
        raise GitHubRuntimeError("GitHub API returned an invalid list payload")
    if len(payload) > PER_PAGE:
        raise GitHubRuntimeError("GitHub API returned more items than requested")
    return payload


async def _fetch_bounded_pages(
    fetcher: Callable[..., Any], base_url: str,
) -> tuple[list[dict[str, Any]], tuple[str, ...], bool]:
    items: list[dict[str, Any]] = []
    urls: list[str] = []
    complete = False
    for page in range(1, MAX_PAGES + 1):
        separator = "&" if "?" in base_url else "?"
        url = f"{base_url}{separator}{urlencode({'per_page': PER_PAGE, 'page': page})}"
        page_items = await _fetch_json_list(fetcher, url)
        urls.append(url)
        items.extend(page_items)
        if len(page_items) < PER_PAGE:
            complete = True
            break
    return items, tuple(urls), complete


def _references_issue(text: str, repository: str, issue_number: int) -> bool:
    owner, name = _repository_parts(repository)
    patterns = (
        rf"(?<!\d)#{issue_number}(?!\d)",
        rf"(?i){re.escape(owner)}/{re.escape(name)}#{issue_number}\b",
        rf"(?i)github\.com/{re.escape(owner)}/{re.escape(name)}/issues/{issue_number}\b",
    )
    return any(re.search(pattern, text) for pattern in patterns)


def _qualifying_login(user: Any) -> str | None:
    """Return a normalized human login; deleted and automation accounts are excluded."""
    if not isinstance(user, dict):
        return None
    login = user.get("login")
    if not isinstance(login, str) or not login.strip():
        return None
    normalized = login.strip().casefold()
    user_type = user.get("type")
    if normalized == "ghost" or (isinstance(user_type, str) and user_type.casefold() == "bot"):
        return None
    if normalized.endswith("[bot]") or "copilot" in normalized:
        return None
    return normalized


def _has_explicit_claim(body: str) -> bool:
    """Match affirmative claims only; ignore Markdown blockquotes and quoted text."""
    lines = [line for line in body.splitlines() if not re.match(r"^\s*>", line)]
    text = "\n".join(lines)
    text = re.sub(r"(?s)(\"[^\"]*\"|'[^']*'|“[^”]*”|‘[^’]*’)", " ", text)
    if re.search(r"\b(?:not|never|can't|cannot|won't|wouldn't|don't|do not|isn't|aren't)\b.{0,50}\b(?:working|take|claim|handle)\b", text, re.I):
        return False
    return any(pattern.search(text) for pattern in CLAIM_PATTERNS)


def _valid_github_html_url(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    parsed = urlsplit(value)
    return (
        parsed.scheme == "https" and parsed.hostname == "github.com"
        and parsed.port is None and parsed.username is None
        and parsed.password is None and not parsed.query and not parsed.fragment
    )


async def assess_github_competition(
    fetcher: Callable[..., Any],
    *,
    repository: str,
    issue_number: int,
    issue_url: str,
    comments_count: int,
    issue_state: str,
    assignees: tuple[str, ...] = (),
    observed_at: datetime | None = None,
    recognize_algora_attempts: bool = False,
    issue_author_login: str | None = None,
) -> CompetitionAssessment:
    """Check PR cross-references and claim comments; uncertainty never passes."""
    owner, name = _repository_parts(repository)
    if isinstance(issue_number, bool) or not isinstance(issue_number, int) or issue_number < 1:
        raise ValueError("issue_number must be a positive integer")
    if isinstance(comments_count, bool) or not isinstance(comments_count, int) or comments_count < 0:
        raise ValueError("comments_count must be a non-negative integer")
    if issue_state not in {"open", "closed"}:
        raise ValueError("issue_state must be open or closed")
    if not isinstance(assignees, tuple) or any(not isinstance(item, str) or not item.strip() for item in assignees):
        raise ValueError("assignees must be a tuple of non-empty logins")
    if not isinstance(recognize_algora_attempts, bool):
        raise ValueError("recognize_algora_attempts must be a boolean")
    if issue_author_login is not None and (not isinstance(issue_author_login, str) or not issue_author_login.strip()):
        raise ValueError("issue_author_login must be a non-empty login when provided")
    normalized_issue_author = issue_author_login.strip().casefold() if issue_author_login else None
    _validate_issue_url(issue_url, repository, issue_number)
    now = observed_at or datetime.now(timezone.utc)
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("observed_at must be timezone-aware")
    now = now.astimezone(timezone.utc)
    listing_evidence = Evidence(
        EvidenceStatus.PASS, (issue_url,), now.isoformat(),
        "issue_state_confirmed_from_GitHub_search_payload",
    )
    if issue_state == "closed":
        evidence = Evidence(
            EvidenceStatus.UNKNOWN, (issue_url,), now.isoformat(),
            "issue_is_closed_and_not_available",
        )
        return CompetitionAssessment(False, listing_evidence, CompetitionStatus.UNKNOWN, evidence, 0, 0, False, 0)
    if assignees:
        evidence = Evidence(
            EvidenceStatus.PASS, (issue_url,), now.isoformat(),
            "issue_assigned_to_contributor",
        )
        return CompetitionAssessment(True, listing_evidence, CompetitionStatus.COMPETED, evidence, 0, 0, True, 0)

    pulls_base = f"https://api.github.com/repos/{owner}/{name}/pulls?state=all&sort=updated&direction=desc"
    pulls, pull_urls, pulls_complete = await _fetch_bounded_pages(fetcher, pulls_base)
    comments: list[dict[str, Any]] = []
    comment_urls: tuple[str, ...] = ()
    comments_complete = True
    if comments_count:
        comments_base = f"https://api.github.com/repos/{owner}/{name}/issues/{issue_number}/comments"
        comments, comment_urls, comments_complete = await _fetch_bounded_pages(fetcher, comments_base)

    closed_unmerged_reference = False
    attempting_logins: set[str] = set()
    attempt_urls: list[str] = []

    for pull in pulls:
        title = pull.get("title") if isinstance(pull.get("title"), str) else ""
        body = pull.get("body") if isinstance(pull.get("body"), str) else ""
        if not _references_issue(f"{title}\n{body}", repository, issue_number):
            continue
        state = pull.get("state")
        merged_at = pull.get("merged_at")
        if state == "open" or merged_at is not None:
            login = _qualifying_login(pull.get("user"))
            if login is not None:
                attempting_logins.add(login)
                html_url = pull.get("html_url")
                if _valid_github_html_url(html_url):
                    attempt_urls.append(html_url)
        elif state == "closed":
            closed_unmerged_reference = True

    for comment in comments:
        body = comment.get("body") if isinstance(comment.get("body"), str) else ""
        algora_attempt = (
            recognize_algora_attempts
            and re.search(rf"(?im)^\s*/attempt\s+#?0*{issue_number}\b", body) is not None
        )
        if not (algora_attempt or _has_explicit_claim(body)):
            continue
        user = comment.get("user")
        login = _qualifying_login(user)
        if login is None or (normalized_issue_author is not None and login == normalized_issue_author):
            continue
        attempting_logins.add(login)
        html_url = comment.get("html_url")
        if _valid_github_html_url(html_url):
            attempt_urls.append(html_url)

    competing_attempts = len(attempting_logins)
    if competing_attempts:
        evidence = Evidence(
            EvidenceStatus.PASS, tuple(dict.fromkeys(attempt_urls)) or (issue_url,),
            now.isoformat(), "distinct_non_bot_competing_attempts_found",
        )
        return CompetitionAssessment(
            True, listing_evidence, CompetitionStatus.COMPETED, evidence,
            len(pulls), len(comments), pulls_complete and comments_complete,
            competing_attempts,
        )

    complete = pulls_complete and comments_complete
    urls = (issue_url,) + pull_urls + comment_urls
    if closed_unmerged_reference:
        evidence = Evidence(
            EvidenceStatus.UNKNOWN, urls, now.isoformat(),
            "closed_unmerged_pull_request_references_issue_requires_manual_review",
        )
        return CompetitionAssessment(
            True, listing_evidence, CompetitionStatus.UNKNOWN, evidence,
            len(pulls), len(comments), complete, 0,
        )
    if not complete:
        evidence = Evidence(
            EvidenceStatus.UNKNOWN, urls, now.isoformat(),
            "bounded_competition_scan_did_not_cover_all_pages",
        )
        return CompetitionAssessment(
            True, listing_evidence, CompetitionStatus.UNKNOWN, evidence,
        len(pulls), len(comments), False, 0,
        )
    evidence = Evidence(
        EvidenceStatus.PASS, urls, now.isoformat(),
        "no_open_or_merged_referencing_pull_request_or_explicit_claim_comment_found",
    )
    return CompetitionAssessment(
        True, listing_evidence, CompetitionStatus.AVAILABLE, evidence,
        len(pulls), len(comments), True, 0,
    )
