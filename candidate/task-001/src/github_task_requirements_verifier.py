"""Read-only, source-specific verification of requirements on public GitHub issues.

This module never claims a bounty, posts, comments, writes to GitHub, or executes
repository code. It emits a signed evidence item only when the original public
issue (or a trusted repository-owner / Algora bot comment) contains concrete
requirements. The HMAC key must exist only in the trusted verifier runtime.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import quote, urlencode, urlsplit

from evidence_attestation import sign_evidence_item

MAX_ISSUE_BODY_BYTES = 60_000
MAX_COMMENT_BODY_BYTES = 20_000
MAX_COMMENTS = 100
MAX_RESPONSE_BYTES = 1_000_000
_REQUIREMENT_HEADING = re.compile(
    r"(?im)^\s{0,3}#{1,6}\s*(?:requirements?|acceptance criteria|expected behavior|"
    r"steps to reproduce|steps to solve|definition of done|what needs to be done)\b"
)
_REQUIREMENT_ACTION = re.compile(
    r"\b(?:implement|add|fix|update|remove|support|ensure|allow|prevent|reproduce|"
    r"should|must|when|then|expected behavior)\b", re.I
)
_REPOSITORY = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_RUN_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_VERIFIER = "github_task_requirements_verifier"


def _api_url(value: str) -> str:
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or parsed.hostname != "api.github.com"
            or parsed.port is not None or parsed.username is not None
            or parsed.password is not None or parsed.fragment):
        raise ValueError("github_api_host_rejected")
    return value


def _requirements_excerpt(value: Any) -> str | None:
    if not isinstance(value, str) or len(value.encode("utf-8")) > MAX_ISSUE_BODY_BYTES:
        return None
    normalized = value.strip()
    if len(normalized) < 60:
        return None
    if _REQUIREMENT_HEADING.search(normalized):
        return " ".join(normalized.split())[:400]
    has_bullets = bool(re.search(r"(?m)^\s*[-*]\s+\S", normalized))
    if has_bullets and len(normalized) >= 100 and _REQUIREMENT_ACTION.search(normalized):
        return " ".join(normalized.split())[:400]
    return None


def has_task_requirements(value: Any) -> bool:
    """Return whether bounded issue text contains structured requirements evidence."""
    return _requirements_excerpt(value) is not None


def _bounded_json(value: Any) -> bool:
    try:
        return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) <= MAX_RESPONSE_BYTES
    except (TypeError, ValueError):
        return False


def verify_github_task_requirements(
    fetch_json: Callable[[str], Any], *, repository: str, issue_number: int,
    canonical_url: str, verification_run_id: str,
    attestation_key: str | bytes | None, now: datetime | None = None,
) -> dict[str, Any]:
    """Return a signed task_requirements evidence item, or HOLD without evidence.

    fetch_json must be a read-only adapter for https://api.github.com that returns
    decoded JSON and raises on transport/non-2xx failures. Only public, open,
    unassigned issues with an exact canonical URL are considered.
    """
    if not isinstance(repository, str) or not _REPOSITORY.fullmatch(repository):
        raise ValueError("repository_invalid")
    owner, name = repository.split("/", 1)
    if owner in {".", ".."} or name in {".", ".."}:
        raise ValueError("repository_invalid")
    if isinstance(issue_number, bool) or not isinstance(issue_number, int) or issue_number < 1:
        raise ValueError("issue_number_invalid")
    if not isinstance(verification_run_id, str) or not _RUN_ID.fullmatch(verification_run_id):
        raise ValueError("verification_run_id_invalid")
    if not isinstance(canonical_url, str) or len(canonical_url) > 2048:
        raise ValueError("canonical_url_invalid")

    observed = now or datetime.now(timezone.utc)
    if not isinstance(observed, datetime) or observed.tzinfo is None or observed.utcoffset() is None:
        raise ValueError("now_must_be_timezone_aware")
    observed = observed.astimezone(timezone.utc)

    base = f"https://api.github.com/repos/{quote(owner, safe='')}/{quote(name, safe='')}"
    repo_doc = fetch_json(_api_url(base))
    if not isinstance(repo_doc, dict) or not _bounded_json(repo_doc):
        return {"status": "HOLD", "reason": "repository_response_invalid", "evidence_item": None}
    if str(repo_doc.get("full_name", "")).casefold() != repository.casefold():
        return {"status": "HOLD", "reason": "repository_identity_mismatch", "evidence_item": None}
    if repo_doc.get("private") is not False or repo_doc.get("archived") is not False or repo_doc.get("disabled") is not False:
        return {"status": "HOLD", "reason": "repository_not_public_and_active", "evidence_item": None}

    issue_url = f"{base}/issues/{issue_number}"
    issue = fetch_json(_api_url(issue_url))
    expected_html = f"https://github.com/{repo_doc['full_name']}/issues/{issue_number}"
    if not isinstance(issue, dict) or not _bounded_json(issue):
        return {"status": "HOLD", "reason": "issue_response_invalid", "evidence_item": None}
    if (issue.get("pull_request") is not None
            or issue.get("html_url") != expected_html
            or canonical_url != expected_html):
        return {"status": "HOLD", "reason": "canonical_issue_mismatch_or_not_issue", "evidence_item": None}
    if issue.get("state") != "open" or not isinstance(issue.get("assignees"), list) or issue.get("assignees") or issue.get("locked") is not False:
        return {"status": "HOLD", "reason": "issue_not_open_unassigned", "evidence_item": None}

    body = issue.get("body") if isinstance(issue.get("body"), str) else ""
    if len(body.encode("utf-8")) > MAX_ISSUE_BODY_BYTES:
        return {"status": "HOLD", "reason": "issue_body_too_large", "evidence_item": None}
    excerpt = _requirements_excerpt(body)
    source_kind = "original_issue"
    source_text = body
    source_updated_at = issue.get("updated_at")

    if excerpt is None:
        comments_url = _api_url(issue_url + "/comments?" + urlencode({"per_page": MAX_COMMENTS}))
        comments = fetch_json(comments_url)
        if not isinstance(comments, list) or not _bounded_json(comments) or len(comments) > MAX_COMMENTS:
            return {"status": "HOLD", "reason": "issue_comments_response_invalid", "evidence_item": None}
        owner_data = repo_doc.get("owner")
        owner_login = str(owner_data.get("login", "")).casefold() if isinstance(owner_data, dict) else ""
        for comment in comments:
            if not isinstance(comment, dict):
                continue
            login = str((comment.get("user") or {}).get("login", "")).casefold()
            if not owner_login or login not in {owner_login, "algora-pbc[bot]", "algora[bot]"}:
                continue
            comment_body = comment.get("body")
            if not isinstance(comment_body, str) or len(comment_body.encode("utf-8")) > MAX_COMMENT_BODY_BYTES:
                continue
            found = _requirements_excerpt(comment_body)
            if found:
                excerpt = found
                source_kind = "trusted_repository_owner_comment" if login == owner_login else "algora_funder_comment"
                source_text = comment_body
                source_updated_at = comment.get("updated_at") or issue.get("updated_at")
                break

    if excerpt is None:
        return {"status": "HOLD", "reason": "task_requirements_not_found_in_trusted_source", "evidence_item": None}
    if not isinstance(attestation_key, (str, bytes)) or len(attestation_key) < 32:
        return {"status": "HOLD", "reason": "attestation_key_unavailable", "evidence_item": None}

    item = {
        "type": "task_requirements",
        "verifier": _VERIFIER,
        "verification_run_id": verification_run_id,
        "url": expected_html,
        "observed_at": observed.isoformat().replace("+00:00", "Z"),
        "verified": True,
        "subject": expected_html,
        "source_kind": source_kind,
        "source_sha256": hashlib.sha256(source_text.encode("utf-8")).hexdigest(),
        "source_updated_at": source_updated_at,
        "requirements_excerpt": excerpt,
        "issue_state": "open",
        "repository_public": True,
    }
    try:
        signed = sign_evidence_item(item, attestation_key)
    except (TypeError, ValueError):
        return {"status": "HOLD", "reason": "attestation_key_invalid", "evidence_item": None}
    return {"status": "VERIFIED",
            "reason": "public_open_issue_contains_trusted_task_requirements",
            "evidence_item": signed}
