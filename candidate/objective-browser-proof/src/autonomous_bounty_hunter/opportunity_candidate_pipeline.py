"""Bridge raw public-browser search results into durable opportunity candidate reads.

Search listings are leads only. This module records them as UNVERIFIED and queues
bounded read-only source retrieval; it never asserts eligibility or economic value.
"""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone
from typing import Any, Mapping
from urllib.parse import urlparse, parse_qs

from .public_web_browser import validate_public_url
from .safe_text import sanitize_evidence
from .blocker_recovery import classify_blocker
from .qualification_clue_extractor import extract_qualification_clues

MAX_CANDIDATES = 10
MIN_QUERY_RELEVANCE_SCORE = 0.5
_RELEVANCE_STOPWORDS = {"the", "and", "for", "with", "from", "into", "this", "that", "how",
                       "official", "platform", "site", "online", "current", "find", "discover",
                       "open", "available", "best", "any", "all", "task", "tasks", "job", "jobs",
                       "work", "worker", "workers", "online", "earn", "earning", "money"}
_AUTH_WORDS = ("login", "log-in", "signin", "sign-in", "register", "registration", "signup", "sign-up")


def _ensure_candidate_table(connection: sqlite3.Connection) -> None:
    connection.executescript("""
        CREATE TABLE IF NOT EXISTS opportunity_candidates (
            task_id TEXT NOT NULL,
            candidate_id TEXT NOT NULL,
            title TEXT NOT NULL,
            source_url TEXT NOT NULL,
            search_provider TEXT NOT NULL,
            discovered_at TEXT NOT NULL,
            read_job_id TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('READ_QUEUED','READ_COMPLETED','READ_BLOCKED','READ_FAILED')),
            PRIMARY KEY(task_id,candidate_id),
            UNIQUE(task_id,source_url)
        );
        CREATE INDEX IF NOT EXISTS idx_opportunity_candidates_task
          ON opportunity_candidates(task_id,discovered_at);
        CREATE TABLE IF NOT EXISTS opportunity_qualification_clues (
            task_id TEXT NOT NULL,
            candidate_id TEXT NOT NULL,
            source_url TEXT NOT NULL,
            clue_packet_json TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY(task_id,candidate_id,source_url)
        );
    """)


def _candidate_id(task_id: str, url: str) -> str:
    return "cand-" + hashlib.sha256((task_id + "\n" + url).encode()).hexdigest()[:20]


def _candidate_relevance(query: Any, title: str, url: str) -> dict[str, Any]:
    """Transparent normalized token overlap; relevance is not a legitimacy claim."""
    if not isinstance(query, str) or not query.strip():
        return {"status": "UNKNOWN_QUERY", "score": None, "matched_terms": []}

    def normalize(token: str) -> str:
        if token.endswith("ies") and len(token) > 4:
            return token[:-3] + "y"
        if token.endswith("s") and len(token) > 3 and not token.endswith("ss"):
            return token[:-1]
        return token

    query_terms = {normalize(token) for token in re.findall(r"[a-z0-9]+", query.casefold())
                   if len(token) >= 3 and token not in _RELEVANCE_STOPWORDS}
    if not query_terms:
        return {"status": "UNKNOWN_QUERY", "score": None, "matched_terms": []}
    parsed = urlparse(url)
    result_terms = {normalize(token) for token in re.findall(
        r"[a-z0-9]+", (title + " " + parsed.netloc + " " + parsed.path).casefold())}
    matched = sorted(query_terms.intersection(result_terms))
    score = round(len(matched) / len(query_terms), 3)
    return {"status": "RELEVANT" if score >= MIN_QUERY_RELEVANCE_SCORE else "IRRELEVANT",
            "score": score, "matched_terms": matched}


_NON_TASK_TITLE_MARKERS = (
    "template", "employer", "campaign", "api documentation", "api docs",
    "documentation", "sign in", "log in", "login", "register", "registration",
    "sign up", "dashboard", "account settings", "billing", "privacy policy",
    "terms of service", "review -", "reviews", "blog", "help center",
)
_NON_TASK_PATH_SEGMENTS = {
    "login", "log-in", "signin", "sign-in", "register", "registration",
    "signup", "sign-up", "account", "dashboard", "api", "docs",
    "documentation", "template", "templates", "employer", "campaign",
    "blog", "review", "reviews", "article", "articles", "news", "help",
    "support", "privacy", "terms", "billing",
}
_TASK_PATH_PREFIXES = (
    "task", "job", "project", "opportunit", "study", "participant",
    "search", "browse", "work",
)
_EXPLICIT_LISTING_TITLES = (
    "open tasks", "available tasks", "browse jobs", "task board",
    "available projects", "open positions", "available studies",
    "available jobs", "open opportunities", "remote tasks", "remote jobs", "tasks listing",
    "microtask jobs", "microtask tasks", "micro jobs", "task listing", "job listing",
)


def _candidate_destination_block_reason(title: str, url: str) -> str | None:
    """Reject auth, employer, editorial and generic landing pages before source reads."""
    title_text = title.casefold()
    parsed = urlparse(url)
    segments = [segment.casefold() for segment in parsed.path.split("/") if segment]
    query_text = (parsed.query or "").casefold()
    if any(marker in title_text for marker in _NON_TASK_TITLE_MARKERS):
        return "non_worker_or_editorial_title"
    if any(segment in _NON_TASK_PATH_SEGMENTS for segment in segments):
        return "non_worker_or_editorial_path"
    explicit_listing_title = any(marker in title_text for marker in _EXPLICIT_LISTING_TITLES)
    task_route = (
        any(segment.startswith(_TASK_PATH_PREFIXES) for segment in segments)
        or any(marker in query_text for marker in ("task", "job", "study", "participant", "opportunity"))
    )
    if not task_route and not explicit_listing_title:
        return "homepage_or_non_task_route"
    return None


def collect_public_candidates(store: Any, *, task_id: str, search_result: Mapping[str, Any],
                             max_candidates: int = 5) -> list[dict[str, Any]]:
    """Persist up to N relevant public result links and queue source-page reads.

    A search result is not evidence of eligibility or a valid opportunity. Auth,
    employer/template, documentation, editorial and generic landing pages are
    skipped; every retained candidate remains UNVERIFIED in the ledger.
    """
    store.get_task(task_id)
    if isinstance(max_candidates, bool) or not isinstance(max_candidates, int) or not 1 <= max_candidates <= MAX_CANDIDATES:
        raise ValueError("max_candidates_out_of_range")
    if not isinstance(search_result, Mapping):
        raise TypeError("search_result_must_be_mapping")
    raw_links = search_result.get("links", [])
    if not isinstance(raw_links, list):
        raise ValueError("search_links_invalid")
    provider = sanitize_evidence(str(search_result.get("search_provider") or "public search"), limit=100)
    query = search_result.get("query", search_result.get("search_query"))
    now = datetime.now(timezone.utc).isoformat()
    _ensure_candidate_table(store.connection)
    output: list[dict[str, Any]] = []
    seen: set[str] = set()
    ranked: list[tuple[float, int, str, str, dict[str, Any]]] = []
    for position, item in enumerate(raw_links):
        if not isinstance(item, Mapping):
            continue
        title = sanitize_evidence(str(item.get("title") or ""), limit=250).strip()
        url = item.get("url")
        if not title or not isinstance(url, str):
            continue
        try:
            validate_public_url(url)
        except ValueError:
            continue
        parsed = urlparse(url)
        auth_text = (title + " " + parsed.path).lower()
        query_keys = {key.casefold() for key in parse_qs(parsed.query)}
        sensitive_query_keys = {"token", "access_token", "auth", "authorization", "key", "api_key",
                                "password", "session", "sessionid", "code", "secret"}
        if any(term in auth_text for term in _AUTH_WORDS) or query_keys.intersection(sensitive_query_keys):
            continue
        if _candidate_destination_block_reason(title, url):
            continue
        if url in seen:
            continue
        relevance = _candidate_relevance(query, title, url)
        # When a query is known, discard zero-overlap results instead of reading
        # unrelated pages. Missing query metadata preserves backward compatibility.
        if relevance["status"] == "IRRELEVANT":
            continue
        seen.add(url)
        score = relevance["score"] if isinstance(relevance["score"], (int, float)) else -1.0
        ranked.append((float(score), position, title, url, relevance))

    # Search-engine order is not a quality ranking. Read the strongest query
    # matches first; preserve original order for ties and unknown query metadata.
    ranked.sort(key=lambda item: (-item[0], item[1]))
    for _, _, title, url, relevance in ranked[:max_candidates]:
        candidate_id = _candidate_id(task_id, url)
        read_job = store.enqueue_public_read(task_id, url)
        inserted = store.connection.execute("""
            INSERT OR IGNORE INTO opportunity_candidates
            (task_id,candidate_id,title,source_url,search_provider,discovered_at,read_job_id,status)
            VALUES(?,?,?,?,?,?,?,'READ_QUEUED')
        """, (task_id,candidate_id,title,url,provider,now,read_job["job_id"]))
        store.connection.commit()
        if inserted.rowcount == 1:
            store.add_evidence(task_id=task_id, claim="Opportunity lead discovered: " + title,
                source_name=provider + " search listing", source_uri=url, excerpt=title,
                observed_at=datetime.now(timezone.utc), confidence=0.35, status="UNVERIFIED",
                notes=("Search-result lead only; eligibility, terms, payout, legitimacy and availability remain unverified. "
                      + ("Query relevance matched: " + ", ".join(relevance["matched_terms"]) if relevance["matched_terms"]
                         else "Search query relevance was not provided.")))
        row = store.connection.execute("""
            SELECT * FROM opportunity_candidates WHERE task_id=? AND candidate_id=?
        """, (task_id,candidate_id)).fetchone()
        candidate = dict(row)
        candidate["relevance"] = relevance
        output.append(candidate)
    return output


def refresh_candidate_read_status(store: Any, *, task_id: str, candidate_id: str) -> dict[str, Any]:
    """Refresh the status from the existing public-web queue worker's persisted job."""
    _ensure_candidate_table(store.connection)
    row = store.connection.execute("""
        SELECT * FROM opportunity_candidates WHERE task_id=? AND candidate_id=?
    """, (task_id,candidate_id)).fetchone()
    if row is None:
        raise KeyError(candidate_id)
    job = store.queue.get(row["read_job_id"])
    if job.status == "DEAD":
        blocker = classify_blocker(job.last_error_code or "")
        status = "READ_BLOCKED" if blocker.stop_required else "READ_FAILED"
    else:
        status = {"COMPLETED": "READ_COMPLETED"}.get(job.status, "READ_QUEUED")
    if job.status == "COMPLETED":
        try:
            from .public_web_browser import get_public_web_output
            page = get_public_web_output(store.queue, job.job_id)["output"]
            if page.get("http_status", 0) >= 400 or not page.get("text", "").strip():
                status = "READ_FAILED"
            else:
                clue_packet = extract_qualification_clues(
                    source_url=row["source_url"], text=page.get("text", ""),
                )
                store.connection.execute("""
                    INSERT OR REPLACE INTO opportunity_qualification_clues
                    (task_id,candidate_id,source_url,clue_packet_json,updated_at)
                    VALUES(?,?,?,?,?)
                """, (task_id,candidate_id,row["source_url"],
                      json.dumps(clue_packet,sort_keys=True),datetime.now(timezone.utc).isoformat()))
                store.connection.commit()
        except KeyError:
            status = "READ_FAILED"
    store.connection.execute("""
        UPDATE opportunity_candidates SET status=? WHERE task_id=? AND candidate_id=?
    """, (status,task_id,candidate_id))
    store.connection.commit()
    updated = store.connection.execute("""
        SELECT * FROM opportunity_candidates WHERE task_id=? AND candidate_id=?
    """, (task_id,candidate_id)).fetchone()
    return dict(updated)


def list_candidates(store: Any, *, task_id: str) -> list[dict[str, Any]]:
    _ensure_candidate_table(store.connection)
    rows = store.connection.execute("""
        SELECT * FROM opportunity_candidates WHERE task_id=? ORDER BY discovered_at,candidate_id
    """, (task_id,)).fetchall()
    return [dict(row) for row in rows]


def get_candidate_qualification_clues(store: Any, *, task_id: str, candidate_id: str) -> list[dict[str, Any]]:
    """Return persisted clue packets; their extracted findings remain UNVERIFIED."""
    _ensure_candidate_table(store.connection)
    rows = store.connection.execute("""
        SELECT clue_packet_json FROM opportunity_qualification_clues
        WHERE task_id=? AND candidate_id=? ORDER BY source_url
    """, (task_id,candidate_id)).fetchall()
    return [json.loads(row["clue_packet_json"]) for row in rows]
