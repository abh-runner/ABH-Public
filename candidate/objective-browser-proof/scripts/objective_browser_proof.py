#!/usr/bin/env python3
"""Bounded, read-only live proof of ABH objective -> public browser -> evidence."""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.request
from datetime import datetime, timezone
from uuid import uuid4
from pathlib import Path
from urllib.parse import urlparse
from typing import Any


from autonomous_bounty_hunter.objective_runtime import ObjectiveRuntimeStore
from autonomous_bounty_hunter.opportunity_qualification import rank_qualification_assessments
from autonomous_bounty_hunter.open_task_verifier import (
    NOT_VERIFIED as OPEN_TASK_NOT_VERIFIED,
    ActorContext,
    assess_opportunity as assess_open_task,
    classify_source_page as classify_terms_page,
    discover_github_bounties,
    extract_terms_facts,
    merge_facts,
    summarize_mission,
)
from autonomous_bounty_hunter.public_web_browser import (
    PlaywrightLocalPublicBrowser,
    process_one_public_web_job,
)

MARKET_SEEDS = {
    "algora": {
        "official_hosts": ["algora.io", "docs.algora.io"],
        "terms_urls": ["https://docs.algora.io/bounties/payments", "https://algora.io/terms"],
    },
    "microworkers": {
        "official_hosts": ["microworkers.com", "www.microworkers.com"],
        "terms_urls": ["https://www.microworkers.com/faq.php"],
    },
    "toloka": {
        "official_hosts": ["toloka.ai"],
        "terms_urls": ["https://toloka.ai/legal/eligibility-and-geographic-restrictions"],
    },
    "clickworker": {
        "official_hosts": ["clickworker.com", "support-workplace.clickworker.com"],
        "terms_urls": [
            "https://support-workplace.clickworker.com/support/solutions/articles/80000671469-",
            "https://support-workplace.clickworker.com/support/solutions/articles/80000672350/thumbs_down",
        ],
    },
    "oneforma": {
        "official_hosts": ["oneforma.com", "www.oneforma.com"],
        "terms_urls": [
            "https://www.oneforma.com/projects/",
            "https://www.oneforma.com/brand/prototyping/website/helpcenter-article.html",
        ],
    },
    "prolific": {
        "official_hosts": ["participant-help.prolific.com"],
        "terms_urls": [
            "https://participant-help.prolific.com/en/articles/445007-who-can-participate-in-studies-on-prolific",
        ],
    },
}
_GITHUB_API_HOST = "api.github.com"


def make_public_github_fetcher(token: str | None):
    """Read-only JSON fetch pinned to api.github.com; any token is sent only there."""
    def fetch_json(url: str):
        parsed = urlparse(url)
        if parsed.scheme != "https" or parsed.hostname != _GITHUB_API_HOST:
            raise RuntimeError("github_fetch_host_not_allowed")
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "abh-multi-market-proof/1.0",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if token:
            headers["Authorization"] = "Bearer " + token
        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, request, fp, code, msg, response_headers, new_url):
                return None
        opener = urllib.request.build_opener(_NoRedirect())
        with opener.open(urllib.request.Request(url, headers=headers), timeout=25) as response:
            return json.loads(response.read(2_000_000).decode("utf-8", "replace"))
    return fetch_json


PROOF_CAPABILITIES = (
    "objective_planner",
    "public_web_search",
    "public_web_read",
    "verification",
    "artifact_output",
)

def collect_official_market_facts(browser: Any, store: Any, task_id: str, actor_context: ActorContext | None = None):
    """Read bounded official terms pages and retain fact provenance per market."""
    page_kinds: dict[str, str] = {}
    facts_by_platform: dict[str, dict] = {}
    reads = []
    for market, seed in MARKET_SEEDS.items():
        fact_sets = []
        for url in seed["terms_urls"]:
            entry = {"market": market, "url": url}
            try:
                page = browser.read(url)
                classification = classify_terms_page(
                    url=page["url"], title=page["title"], text=page["text"],
                    http_status=page["http_status"],
                )
                entry.update({
                    "http_status": page["http_status"],
                    "page_kind": classification["kind"],
                    "chars": len(page["text"]),
                })
                fact_sets.append(extract_terms_facts(
                    page["text"], page["url"], seed["official_hosts"],
                    actor_context=actor_context,
                ))
                store.add_evidence(
                    task_id=task_id,
                    claim=f"{market} official terms page {classification['kind']}",
                    source_name=market + " official page",
                    source_uri=page["url"],
                    excerpt=page["text"][:300],
                    status="UNVERIFIED",
                    confidence=0.4,
                )
            except Exception as exc:
                entry.update({
                    "page_kind": "UNREADABLE",
                    "error": type(exc).__name__,
                })
            page_kinds[url] = entry["page_kind"]
            reads.append(entry)
        facts_by_platform[market] = merge_facts(*fact_sets) if fact_sets else {}
    return facts_by_platform, page_kinds, reads


def discover_structured_github_bounties(token: str | None, facts_by_platform: dict,
                                         page_kinds: dict, actor_context: ActorContext | None = None):
    """Read original public GitHub bounty issues and calculate a conservative verdict."""
    fetch_json = make_public_github_fetcher(token)
    candidates = discover_github_bounties(fetch_json, limit=12, now=datetime.now(timezone.utc))
    assessed = []
    for candidate in candidates:
        platform_facts = facts_by_platform.get(candidate.get("funder_platform") or "", {})
        assessed.append({
            "candidate": candidate,
            "assessment": assess_open_task(candidate, platform_facts, actor_context=actor_context),
        })
    mission = summarize_mission(assessed, page_kinds)
    return candidates, assessed, mission


def build_market_queries(primary: str, fallback: str = "",
                        additional: list[str] | None = None, limit: int = 5) -> list[str]:
    if not isinstance(primary, str) or not primary.strip():
        raise ValueError("primary_market_query_required")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 10:
        raise ValueError("market_query_limit_invalid")
    candidates = [primary.strip()]
    if isinstance(fallback, str) and fallback.strip():
        candidates.append(fallback.strip())
    candidates.extend(
        item.strip() for item in (additional or [])
        if isinstance(item, str) and item.strip()
    )
    unique = []
    seen = set()
    for item in candidates:
        key = item.casefold()
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique[:limit]


def market_search_result_allows_next_query(search: dict | None, expected_job_id: str) -> bool:
    """Only a completed or terminally dead expected job permits queue progression."""
    return (
        isinstance(search, dict)
        and search.get("job_id") == expected_job_id
        and search.get("status") in {"COMPLETED", "DEAD"}
    )


def select_candidate_for_review(
    successful_reads: list[dict], qualification_ranking: list[dict]
) -> tuple[dict, str]:
    """Choose highest verified EV/hour candidate, otherwise a clearly unverified lead."""
    if not successful_reads:
        raise ValueError("successful_candidate_reads_required")
    eligible = next((
        item for item in qualification_ranking
        if item.get("decision") == "ELIGIBLE"
        and str(item.get("ranking_basis", "")).startswith("verified_expected_value_per_hour_desc:")
    ), None)
    if eligible is not None:
        selected = next((
            item for item in successful_reads
            if item.get("candidate_id") == eligible.get("candidate_id")
        ), None)
        if selected is None:
            raise ValueError("ranked_candidate_missing_from_successful_reads")
        return selected, "verified_expected_value_per_hour_desc"

    priority = {
        "POTENTIAL_LISTING_UNVERIFIED": 3,
        "TASK_DETAILS_WITHOUT_OPEN_SIGNAL": 2,
        "PLATFORM_PAGE_ONLY": 1,
        "CLOSED_OR_UNAVAILABLE_UNVERIFIED": 0,
    }
    selected = max(
        successful_reads,
        key=lambda item: priority.get(item["opportunity_validation"]["classification"], 0),
    )
    return selected, "listing_signal_only_unverified"


def candidate_relevance_score(candidate: dict) -> float:
    relevance = candidate.get("relevance")
    if isinstance(relevance, dict):
        relevance = relevance.get("score", 0)
    try:
        return float(relevance or 0)
    except (TypeError, ValueError):
        return 0.0


def classify_live_opportunity_page(page: dict) -> dict:
    """Conservatively classify a task-specific listing; text signals are never verification."""
    title = str(page.get("title", ""))
    body = str(page.get("text", ""))
    text = (title + " " + body).casefold()
    listing_signals = (
        "open tasks", "available tasks", "browse jobs", "task board",
        "available projects", "open positions", "currently accepting",
    )
    availability_signals = (
        "available now", "currently open", "accepting workers",
        "slots available", "slots remaining", "apply now",
        "open for applications", "tasks available", "accepting submissions",
    )
    closed_signals = (
        "no longer available", "fully claimed", "task closed",
        "submissions closed", "deadline passed", "task expired",
        "not accepting submissions", "position filled",
    )
    found_listing = [signal for signal in listing_signals if signal in text]
    found_open = [signal for signal in availability_signals if signal in text]
    found_closed = [signal for signal in closed_signals if signal in text]
    task_id_match = re.search(
        r"\b(?:task|job|project)\s*(?:id|number|#)\s*[:#]?\s*[a-z0-9][a-z0-9_-]{2,}\b",
        text,
    )
    reward_match = re.search(
        r"(?:reward|pays?|payment|bounty)\s*(?:is|:)?\s*(?:[$€£]\s*\d+(?:[.,]\d{1,2})?|\d+(?:[.,]\d{1,2})?\s*(?:usd|eur|gbp|usdt|usdc|btc))",
        text,
    )
    task_records = bool(task_id_match and reward_match)
    if found_closed:
        state = "CLOSED_OR_UNAVAILABLE_UNVERIFIED"
    elif found_listing and found_open and task_records:
        state = "POTENTIAL_LISTING_UNVERIFIED"
    elif found_listing and task_records:
        state = "TASK_DETAILS_WITHOUT_OPEN_SIGNAL"
    else:
        state = "PLATFORM_PAGE_ONLY"
    return {
        "status": "UNVERIFIED",
        "availability": "UNKNOWN",
        "classification": state,
        "listing_signals": found_listing,
        "availability_signals": found_open,
        "closed_signals": found_closed,
        "task_id_detected": bool(task_id_match),
        "reward_detected": bool(reward_match),
        "reward_amount_detected": bool(reward_match),
        "open_status_detected": bool(found_open),
        "task_record_details_detected": task_records,
        "qualification_ready": False,
        "reason": "Task-specific text signals are leads only; current availability, eligibility, payout and net economics require independent primary-source verification.",
    }



REQUIRED_VERIFIED_TASK_FIELDS = (
    "task_id", "availability", "reward", "requirements",
    "payout_method", "fees", "net_economics",
)


def determine_mission_acceptance(opportunity_validation: dict,
                                 verified_facts: dict, *,
                                 actor_country_context_supplied: bool = False) -> str:
    """Return PASS only for a task-specific, independently verified positive opportunity."""
    if not isinstance(opportunity_validation, dict) or not isinstance(verified_facts, dict):
        return "NOT_VERIFIED"
    if opportunity_validation.get("classification") != "VERIFIED_OPEN_TASK":
        return "NOT_VERIFIED"
    for field in REQUIRED_VERIFIED_TASK_FIELDS:
        fact = verified_facts.get(field)
        if not isinstance(fact, dict) or fact.get("status") != "VERIFIED":
            return "NOT_VERIFIED"
        if fact.get("value") is None or fact.get("value") == "":
            return "NOT_VERIFIED"
    if verified_facts["availability"]["value"] is not True:
        return "NOT_VERIFIED"
    # Country is not a global acceptance prerequisite. A verified negative
    # restriction blocks only when an acting-account context is being assessed.
    country_fact = verified_facts.get("country_eligibility")
    if actor_country_context_supplied:
        if (not isinstance(country_fact, dict)
                or country_fact.get("status") != "VERIFIED"
                or country_fact.get("value") is not True):
            return "NOT_VERIFIED"
    try:
        if float(verified_facts["net_economics"]["value"]) <= 0:
            return "NOT_VERIFIED"
    except (TypeError, ValueError):
        return "NOT_VERIFIED"
    return "PASS"

def finalize_proof_status(report: dict) -> int:
    """Finalize the process independently from commercial mission acceptance.

    Exit zero means the bounded proof ran to completion. The report's
    top-level status remains NOT_VERIFIED unless a genuine task is verified.
    """
    if report.get("mission_acceptance") != "PASS":
        report.setdefault("technical_status", "COMPLETED")
        report["status"] = "NOT_VERIFIED"
        report.setdefault("mission_acceptance_reason", (
            "No task-specific primary-source facts independently verified for task ID, "
            "current availability, reward, requirements, payout method, fees and "
            "positive net economics. Country restrictions are checked only when "
            "the task terms and acting-account context require them."
        ))
        return 0
    report["technical_status"] = "COMPLETED"
    report["status"] = "PASS"
    return 0


def finalize_no_relevant_candidates(
    report: dict, store: Any, task_id: str, *, reason: str | None = None,
    search_status: str = "COMPLETED_NO_RELEVANT_CANDIDATES",
) -> int:
    """Finish honestly when browser search yields no candidate records."""
    verified = report.get("mission_acceptance") == "PASS"
    if not verified:
        reason = reason or (
            "All completed market searches returned no relevant task-specific destination; "
            "no generic candidate source could be read. No earning opportunity is verified."
        )
        report["mission_acceptance"] = "NOT_VERIFIED"
        report["technical_status"] = "PARTIAL"
        report["mission_acceptance_reason"] = reason
    else:
        report["technical_status"] = "COMPLETED"
    report.setdefault("steps", []).append({
        "step": "live_search",
        "status": "STRUCTURED_VERIFIED" if verified else search_status,
        "detail": reason or "No generic search candidate; structured original-source verifier established a genuine opportunity.",
    })
    checkpoint_status = "COMPLETED" if verified else "BLOCKED"
    store.checkpoint(
        task_id, "02-discover", status=checkpoint_status,
        note=("structured original-source opportunity verified" if verified
              else "no generic task-specific candidates retained"),
    )
    saved = store.get_task(task_id)
    report["failure_checkpoint"] = {
        "step_id": "02-discover",
        "status": saved["checkpoints"]["02-discover"]["status"],
        "queue_status": saved["queue_job"]["status"],
    }
    report["execution_policy"] = "DISABLED"
    report["external_actions"] = "NONE"
    return finalize_proof_status(report)


def parse_actor_context_json(raw: str | None) -> ActorContext | None:
    """Parse optional owner-supplied actor/account context; never infer it from device location."""
    if raw is None or not raw.strip():
        return None
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("actor_context_must_be_json_object")
    if isinstance(value.get("payout_methods"), list):
        value["payout_methods"] = tuple(value["payout_methods"])
    return ActorContext(**value)


def write_report(path: Path, report: dict) -> None:
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--objective", required=True)
    parser.add_argument("--query", required=True)
    parser.add_argument("--fallback-query", default="")
    parser.add_argument("--market-query", action="append", default=[],
                        help="additional public task-market search query (repeatable; max five total)")
    parser.add_argument("--report", required=True)
    parser.add_argument("--actor-context-json", default=os.environ.get("ABH_ACTOR_CONTEXT_JSON"),
                        help="optional explicit applicant/residency/work/entity/payout context JSON; no country is inferred")
    args = parser.parse_args()
    actor_context = parse_actor_context_json(args.actor_context_json)
    report = {"proof": "ABH objective-to-public-browser end-to-end", "read_only": True,
              "actor_context_supplied": actor_context is not None,
              "objective": args.objective, "search_query": args.query,
              "steps": [], "status": "STARTED"}
    configured_db_path = os.environ.get("ABH_PROOF_DB")
    db_path = Path(configured_db_path) if configured_db_path else Path(f"abh-proof-{uuid4().hex}.sqlite")
    report["database_path"] = str(db_path)
    if db_path.exists():
        report["status"] = "FAIL"
        report["failure"] = "proof_database_path_must_be_fresh_to_avoid_stale_queue_jobs"
        write_report(Path(args.report), report)
        return 1
    store = None
    task_id = None
    active_checkpoint = None
    try:
        store = ObjectiveRuntimeStore(db_path)
        submitted = store.submit_objective(args.objective, available_capabilities=list(PROOF_CAPABILITIES))
        plan = submitted["plan"]
        task_id = plan["task_id"]
        active_checkpoint = "01-understand"
        report["task_id"] = task_id
        report["plan_id"] = task_id
        report["queue_intake"] = {"created": submitted["created"], "job_id": submitted["job_id"],
                                  "status": store.get_task(task_id)["queue_job"]["status"]}
        report["steps"].append({"step": "objective_intake", "status": "PASS", "detail": "durably queued"})
        plan_worker = store.process_one_plan_job(worker_id="github-actions-proof-planner")
        report["plan_worker"] = plan_worker
        if not plan_worker or plan_worker.get("status") != "COMPLETED":
            raise RuntimeError("objective_plan_worker_failed")
        report["steps"].append({"step": "plan_queue_worker", "status": "PASS",
                                "detail": "validated stored plan payload and completed plan job"})
        # Mark only planning checkpoints; executor remains disabled in plan policy.
        store.checkpoint(task_id, "01-understand", status="IN_PROGRESS", note="scope parsed by deterministic planner")
        store.checkpoint(task_id, "01-understand", status="COMPLETED", note="objective and acceptance criteria captured")
        active_checkpoint = "02-discover"
        store.checkpoint(task_id, "02-discover", status="IN_PROGRESS", note="live public-web search starting")
        report["plan"] = {"schema_version": plan["schema_version"], "stages": [s["stage"] for s in plan["steps"]],
                          "execution_enabled": plan.get("execution_enabled", False),
                          "capability_gaps": plan.get("missing_capabilities", [])}
        browser = PlaywrightLocalPublicBrowser()
        search_attempts = []
        search_outputs = []
        queries = build_market_queries(args.query, args.fallback_query, args.market_query, limit=5)
        report["market_queries"] = queries
        report["market_query_limit"] = 5

        # Complete every bounded search before enqueuing source reads. This
        # prevents the shared public-web queue from returning an earlier read
        # job when the next search query is expected.
        for query in queries:
            search_job = store.enqueue_public_search(task_id, query)
            search = process_one_public_web_job(
                store.queue, worker_id="github-actions-proof", browser=browser
            )
            search_attempt = {
                "query": query,
                "job_id": search_job["job_id"],
                "worker_status": search.get("status") if search else None,
                "failure_code": search.get("failure_code") if search else None,
            }
            search_attempts.append(search_attempt)
            if not search or search.get("job_id") != search_job["job_id"]:
                search_attempt["queue_mismatch"] = True
                report["search_stop_reason"] = "unexpected_public_search_job_claimed"
                break
            if search.get("status") != "COMPLETED":
                report["search_stop_reason"] = search.get("failure_code") or search.get("status") or "search_not_completed"
                # A terminal DEAD result no longer occupies the shared queue;
                # retryable/nonterminal jobs may still be at its head.
                if market_search_result_allows_next_query(search, search_job["job_id"]):
                    continue
                break
            search_output = search["output"]
            search_attempt.update({
                "provider": search_output.get("search_provider"),
                "page_url": search_output["url"],
                "page_title": search_output["title"],
                "result_count": len(search_output.get("links", [])),
                "links": search_output.get("links", [])[:5],
            })
            search_outputs.append((query, search_output, search_attempt))

        report["search_attempts"] = search_attempts
        report["successful_market_searches"] = len(search_outputs)
        # Read official platform terms separately from worker task listings.
        # Search-engine failure must not prevent independent official/API reads.
        # A platform homepage or policy page can never become an open-task proof.
        facts_by_platform, terms_page_kinds, terms_reads = collect_official_market_facts(
            browser, store, task_id, actor_context=actor_context
        )
        report["official_market_terms_reads"] = terms_reads
        report["official_platform_facts"] = facts_by_platform
        try:
            bounty_candidates, bounty_assessments, bounty_mission = discover_structured_github_bounties(
                os.environ.get("GITHUB_TOKEN") or None, facts_by_platform, terms_page_kinds,
                actor_context=actor_context,
            )
            report["structured_github_bounty_candidates"] = bounty_assessments
            report["structured_github_bounty_mission"] = {
                key: value for key, value in bounty_mission.items() if key != "best_candidate"
            }
            report["best_structured_github_bounty"] = bounty_mission.get("best_candidate")
            report["structured_github_bounty_discovery"] = {
                "status": "COMPLETED",
                "candidate_count": len(bounty_candidates),
            }
            if bounty_mission.get("mission_verdict") == "VERIFIED":
                report["mission_acceptance"] = "PASS"
                report["mission_acceptance_reason"] = (
                    "Structured original GitHub issue, task requirements, availability, "
                    "funder reward, actor-specific eligibility, payout-country support, "
                    "payout method/account availability, fees and positive net economics are verified."
                )
                report["mission_acceptance_source"] = "structured_original_github_bounty_verifier"
        except Exception as exc:
            report["structured_github_bounty_discovery"] = {
                "status": "NOT_VERIFIED",
                "error": type(exc).__name__,
            }

        candidate_map = {}
        for query, search_output, search_attempt in search_outputs:
            market_candidates = store.collect_opportunity_candidates(task_id, {
                "search_provider": search_output.get("search_provider"),
                "query": query,
                "links": search_output.get("links", []),
            }, max_candidates=2)
            search_attempt["relevant_candidates"] = [
                {"title": c["title"], "url": c["source_url"], "relevance": c.get("relevance")}
                for c in market_candidates
            ]
            search_attempt["candidate_retention"] = {
                "result_links": len(search_output.get("links", [])),
                "retained_candidates": len(market_candidates),
                "not_retained_or_beyond_limit": max(
                    0, len(search_output.get("links", [])) - len(market_candidates)
                ),
            }
            for candidate in market_candidates:
                candidate_id = candidate.get("candidate_id")
                if not candidate_id:
                    continue
                current = candidate_map.get(candidate_id)
                if current is None or candidate_relevance_score(candidate) > candidate_relevance_score(current):
                    candidate_map[candidate_id] = candidate

        candidate_records = sorted(
            candidate_map.values(),
            key=lambda item: (candidate_relevance_score(item), item.get("title") or ""),
            reverse=True,
        )
        report["candidate_intake"] = {
            "count": len(candidate_records),
            "candidates": [
                {"candidate_id": c["candidate_id"], "title": c["title"],
                 "url": c["source_url"], "relevance": c.get("relevance"),
                 "read_job_id": c["read_job_id"]}
                for c in candidate_records
            ],
        }
        report["search_result"] = next(
            (attempt for attempt in reversed(search_attempts) if attempt.get("worker_status") == "COMPLETED"),
            {},
        )
        if not candidate_records:
            reason = None
            search_status = "COMPLETED_NO_RELEVANT_CANDIDATES"
            if not search_outputs:
                reason = (
                    "All browser search engines failed or returned no completed searches. "
                    "Independent official terms and original public GitHub bounty verification still ran; "
                    "no generic candidate source was available."
                )
                search_status = "SEARCH_UNAVAILABLE"
            return finalize_no_relevant_candidates(
                report, store, task_id, reason=reason, search_status=search_status
            )
        report["steps"].append({
            "step": "live_search", "status": "PASS",
            "detail": f"searched {len(search_outputs)} public task-market queries; retained {len(candidate_records)} relevant candidate(s)",
        })

        active_checkpoint = "02-discover"
        primary_page_reads = []
        expected_read_job_ids = {
            candidate.get("read_job_id") for candidate in candidate_records
            if candidate.get("read_job_id")
        }
        if not expected_read_job_ids:
            raise RuntimeError("candidate_read_jobs_missing")
        seen_read_job_ids = set()
        for _ in range(min(5, len(expected_read_job_ids))):
            read = store.process_one_candidate_source_read(
                worker_id="github-actions-proof", browser=browser
            )
            if not read:
                primary_page_reads.append({
                    "worker_status": None, "failure_code": "no_read_job",
                })
                break
            read_job_id = read.get("job_id")
            if read_job_id not in expected_read_job_ids or read_job_id in seen_read_job_ids:
                primary_page_reads.append({
                    "read_job_id": read_job_id,
                    "worker_status": read.get("status"),
                    "failure_code": "unexpected_or_retried_candidate_read_job",
                })
                break
            seen_read_job_ids.add(read_job_id)
            if read.get("status") != "COMPLETED":
                primary_page_reads.append({
                    "read_job_id": read_job_id,
                    "worker_status": read.get("status"),
                    "failure_code": read.get("failure_code") or "candidate_read_not_completed",
                })
                # Permanent per-source blockers (including CAPTCHA) do not
                # prevent inspecting a different public source. A retryable
                # job remains queued, so stop rather than claim it repeatedly.
                if read.get("status") != "DEAD":
                    break
                continue
            page = read["output"]
            candidate_info = read.get("candidate") or {}
            candidate_id = candidate_info.get("candidate_id")
            clues = store.get_opportunity_qualification_clues(task_id, candidate_id) if candidate_id else []
            validation = classify_live_opportunity_page(page)
            qualification_assessment = {
                "status": "NOT_EVALUATED",
                "decision": "NOT_EVALUATED",
                "reason": "candidate_id_or_primary_source_clues_missing",
            }
            if candidate_id and clues:
                queued_qualification = store.enqueue_candidate_clue_qualification(
                    task_id, candidate_id,
                    country_code=(actor_context.applicant_country_code if actor_context else None)
                )
                qualification_result = store.process_one_opportunity_qualification(
                    worker_id="github-actions-proof-qualification"
                )
                if (not qualification_result
                        or qualification_result.get("status") != "COMPLETED"
                        or qualification_result.get("decision") != "BLOCKED_EVIDENCE"):
                    raise RuntimeError("clue_qualification_did_not_fail_closed")
                saved_qualification = store.get_opportunity_qualification(task_id, candidate_id)
                if not saved_qualification:
                    raise RuntimeError("qualification_result_not_persisted")
                saved_assessment = saved_qualification["assessment"]
                qualification_assessment = {
                    "status": qualification_result["status"],
                    "decision": qualification_result["decision"],
                    "economic_decision": saved_assessment.get("economic_decision"),
                    "job_id": queued_qualification["job_id"],
                    "created": queued_qualification["created"],
                    "reason_codes": saved_assessment.get("reason_codes", []),
                }
            primary_page_reads.append({
                "candidate_id": candidate_id,
                "candidate_title": candidate_info.get("title"),
                "read_job_id": read.get("job_id"),
                "worker_status": read.get("status"),
                "candidate_status": candidate_info.get("status"),
                "url": page["url"],
                "title": page["title"],
                "http_status": page["http_status"],
                "text_excerpt": page["text"][:1200],
                "qualification_clues": clues,
                "qualification_assessment": qualification_assessment,
                "opportunity_validation": validation,
            })

        successful_reads = [item for item in primary_page_reads if item.get("worker_status") == "COMPLETED"]
        report["primary_page_reads"] = primary_page_reads
        if not successful_reads:
            raise RuntimeError("no_candidate_source_read_completed")
        report["read_job"] = successful_reads[0]
        report["primary_page_read"] = {
            key: successful_reads[0][key]
            for key in ("url", "title", "http_status", "text_excerpt")
        }
        report["qualification_clues"] = [
            {"candidate_id": item.get("candidate_id"), "clues": item.get("qualification_clues", [])}
            for item in successful_reads
        ]
        report["qualification_country_code"] = actor_context.applicant_country_code if actor_context else None
        report["qualification_assessments"] = [
            {"candidate_id": item.get("candidate_id"), **item.get("qualification_assessment", {})}
            for item in successful_reads
        ]
        report["final_qualification_ranking"] = rank_qualification_assessments(
            report["qualification_assessments"]
        )
        report["opportunity_validations"] = [
            {"candidate_id": item.get("candidate_id"), **item["opportunity_validation"]}
            for item in successful_reads
        ]
        selected, selected_basis = select_candidate_for_review(
            successful_reads, report["final_qualification_ranking"]
        )
        report["selected_candidate_basis"] = selected_basis
        report["opportunity_validation"] = selected["opportunity_validation"]
        report["verified_task_facts"] = {}
        if report.get("mission_acceptance") != "PASS":
            report["mission_acceptance"] = determine_mission_acceptance(
                report["opportunity_validation"], report["verified_task_facts"],
                actor_country_context_supplied=actor_context is not None,
            )
        report["steps"].append({
            "step": "live_read", "status": "PASS",
            "detail": f"read {len(successful_reads)} original candidate page(s); extracted clues remain UNVERIFIED",
        })
        qualification_decisions = [
            item.get("qualification_assessment", {}).get("decision")
            for item in successful_reads
        ]
        report["steps"].append({
            "step": "qualification_evaluation",
            "status": "BLOCKED" if all(
                value in {"BLOCKED_EVIDENCE", "NOT_EVALUATED"} for value in qualification_decisions
            ) else "FAIL",
            "detail": "source clues are UNKNOWN; evaluated candidates remain BLOCKED_EVIDENCE and candidates without provenance remain NOT_EVALUATED",
        })
        report["steps"].append({"step": "open_opportunity_validation", "status": "BLOCKED",
            "detail": "no direct, currently open task listing with reward/availability was verified"})
        store.checkpoint(task_id, "02-discover", status="COMPLETED", note="multi-market search and original candidate page reads completed")
        active_checkpoint = "03-plan"
        store.checkpoint(task_id, "03-plan", status="IN_PROGRESS", note="evidence inventory reviewed")
        evidence = store.list_evidence(task_id)
        report["evidence"] = [{"claim": e["claim"], "source": e["source_name"], "url": e["source_uri"],
                                "status": e["status"], "excerpt": e["excerpt"][:400]}
                               for e in evidence]
        if len(evidence) < 2 or any(e["status"] != "UNVERIFIED" for e in evidence):
            raise RuntimeError("evidence_ledger_check_failed")
        report["steps"].append({"step": "evidence_ledger", "status": "PASS",
                                "detail": f"{len(evidence)} records persisted; kept UNVERIFIED"})
        store.checkpoint(task_id, "03-plan", status="COMPLETED", note="read-only proof report assembled")
        saved = store.get_task(task_id)
        report["persisted_after_execution"] = {"work_state": saved["work_state"],
            "queue_status": saved["queue_job"]["status"],
            "checkpoint_statuses": {k:v["status"] for k,v in saved["checkpoints"].items()}}
        report["execution_policy"] = "DISABLED"
        report["external_actions"] = "NONE"
        # The process exit code describes proof execution only; the JSON
        # status describes whether the objective was commercially verified.
        return finalize_proof_status(report)
    except Exception as exc:
        report["status"] = "FAIL"
        report["failure"] = str(exc)[:300]
        if store is not None and task_id and active_checkpoint:
            try:
                current = store.get_task(task_id)["checkpoints"][active_checkpoint]["status"]
                if current == "IN_PROGRESS":
                    store.checkpoint(task_id, active_checkpoint, status="BLOCKED",
                                     note=("proof stopped: " + str(exc))[:450])
                saved = store.get_task(task_id)
                report["failure_checkpoint"] = {"step_id": active_checkpoint,
                    "status": saved["checkpoints"][active_checkpoint]["status"],
                    "queue_status": saved["queue_job"]["status"]}
            except Exception:
                report["failure_checkpoint"] = {"step_id": active_checkpoint, "status": "NOT_RECORDED"}
        return 1
    finally:
        if store is not None:
            try:
                store.close()
            except Exception:
                pass
        write_report(Path(args.report), report)

if __name__ == "__main__":
    sys.exit(main())
