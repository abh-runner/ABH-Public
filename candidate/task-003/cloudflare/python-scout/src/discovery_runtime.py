"""Scheduled, bounded, read-only GitHub discovery backed by D1."""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Callable

from d1_store import D1DiscoveryStore
from github_competition import assess_github_competition
from github_discovery import GitHubRuntimeError, fetch_github_issue_page
from github_repository_safety import fetch_github_repository_safety
from autonomous_bounty_hunter.opportunity_trust import (
    CompetitionStatus, EvidenceStatus, GateResult,
)

QUERY = "is:issue is:open is:public label:bounty"
PROVIDER = "github_issues"
PER_PAGE = 10



async def _assess_candidate_competition(store, candidate, *, fetcher, assessed_at) -> int:
    if assessed_at.tzinfo is None or assessed_at.utcoffset() is None:
        raise ValueError("assessed_at must be timezone-aware")
    issue_url = candidate.opportunity.url
    updates = 0
    try:
        competition = await assess_github_competition(
            fetcher,
            repository=candidate.repository,
            issue_number=candidate.number,
            issue_url=issue_url,
            comments_count=candidate.comments_count,
            issue_state=candidate.state,
            assignees=candidate.assignees,
            observed_at=assessed_at,
            issue_author_login=candidate.author_login,
        )
        if not competition.issue_open:
            await store.record_gate_update(
                source=candidate.opportunity.source,
                source_id=candidate.opportunity.source_id,
                assessed_at=assessed_at,
                gate=GateResult(
                    "listing_state", False, False, "issue_is_not_open",
                    competition.listing_evidence.source_urls,
                ),
            )
            updates += 1
        availability_gate = GateResult(
            "practical_availability",
            competition.status is CompetitionStatus.AVAILABLE,
            competition.status is CompetitionStatus.UNKNOWN,
            competition.evidence.reason,
            competition.evidence.source_urls,
        )
    except (GitHubRuntimeError, TimeoutError, OSError):
        availability_gate = GateResult(
            "practical_availability", False, True,
            "github_competition_verification_unavailable", (issue_url,),
        )
    await store.record_gate_update(
        source=candidate.opportunity.source,
        source_id=candidate.opportunity.source_id,
        assessed_at=assessed_at,
        gate=availability_gate,
    )
    return updates + 1


async def run_scheduled_discovery(
    database: Any, scheduled_time_ms: int, *, fetcher: Callable[..., Any],
    clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
) -> dict[str, Any]:
    """Revisit page one and rotate one older page in each bounded Cron cycle."""
    if isinstance(scheduled_time_ms, bool) or not isinstance(scheduled_time_ms, int) or scheduled_time_ms < 0:
        raise ValueError("scheduled_time_ms must be a non-negative integer")
    now = clock()
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("clock must return a timezone-aware datetime")
    now = now.astimezone(timezone.utc)
    scheduled_at = datetime.fromtimestamp(scheduled_time_ms / 1000, tz=timezone.utc)
    query_hash = hashlib.sha256(QUERY.encode("utf-8")).hexdigest()
    run_id = f"{PROVIDER}:{scheduled_time_ms}"
    store = D1DiscoveryStore(database)

    created = await store.start_run(
        run_id=run_id, provider=PROVIDER, query_hash=query_hash,
        query_text=QUERY, scheduled_at=scheduled_at.isoformat(),
        started_at=now.isoformat(),
    )
    if not created:
        return {"run_id": run_id, "status": "DUPLICATE"}

    try:
        checkpoint_page = await store.get_next_page(provider=PROVIDER, query_hash=query_hash)
        first = await fetch_github_issue_page(
            fetcher, query=QUERY, page=1, per_page=PER_PAGE, clock=clock
        )
        total_count = first.total_count
        total_pages = (total_count + PER_PAGE - 1) // PER_PAGE
        pages = [first]
        cursor_page = 2
        if total_pages > 1:
            cursor_page = checkpoint_page if 2 <= checkpoint_page <= total_pages else 2
            second = await fetch_github_issue_page(
                fetcher, query=QUERY, page=cursor_page, per_page=PER_PAGE, clock=clock
            )
            pages.append(second)
            total_count = max(total_count, second.total_count)
            total_pages = (total_count + PER_PAGE - 1) // PER_PAGE

        candidates = tuple(candidate for result in pages for candidate in result.candidates)
        ingestion = await store.persist_candidates(candidates)
        assessment_updates = 0
        verified_keys: set[tuple[str, str]] = set()
        for candidate in candidates:
            key = (candidate.opportunity.source, candidate.opportunity.source_id)
            if key in verified_keys:
                continue
            verified_keys.add(key)
            assessed_at = clock()
            if not await store.needs_competition_verification(
                source=key[0], source_id=key[1], now=assessed_at,
            ):
                continue
            assessment_updates += await _assess_candidate_competition(
                store, candidate, fetcher=fetcher, assessed_at=assessed_at,
            )
        scanned_repositories: set[str] = set()
        for candidate in candidates:
            repository = candidate.repository
            if repository in scanned_repositories:
                continue
            if not await store.needs_repository_safety_verification(
                source=candidate.opportunity.source,
                source_id=candidate.opportunity.source_id,
                now=clock(),
            ):
                continue
            scanned_repositories.add(repository)
            safety_time = clock()
            try:
                safety_report = await fetch_github_repository_safety(
                    fetcher, candidate, observed_at=safety_time,
                )
                if safety_report.status is EvidenceStatus.PASS:
                    safety_gate = GateResult(
                        "repository_safety", True, False,
                        safety_report.evidence.reason,
                        safety_report.evidence.source_urls,
                    )
                elif safety_report.status is EvidenceStatus.FAIL:
                    safety_gate = GateResult(
                        "repository_safety", False, False,
                        safety_report.evidence.reason,
                        safety_report.evidence.source_urls,
                    )
                else:
                    safety_gate = GateResult(
                        "repository_safety", False, True,
                        safety_report.evidence.reason,
                        safety_report.evidence.source_urls,
                    )
            except (GitHubRuntimeError, TimeoutError, OSError, ValueError, TypeError):
                safety_gate = GateResult(
                    "repository_safety", False, True,
                    "repository_safety_verification_unavailable",
                    (candidate.opportunity.url,),
                )
            for same_repo in candidates:
                if same_repo.repository != repository:
                    continue
                if not await store.needs_repository_safety_verification(
                    source=same_repo.opportunity.source,
                    source_id=same_repo.opportunity.source_id,
                    now=safety_time,
                ):
                    continue
                await store.record_gate_update(
                    source=same_repo.opportunity.source,
                    source_id=same_repo.opportunity.source_id,
                    assessed_at=safety_time,
                    gate=safety_gate,
                )
                assessment_updates += 1
            break

        assessments_recorded = ingestion.assessments_recorded + assessment_updates
        incomplete = any(result.incomplete_results for result in pages)
        stalled = any(
            result.page > 1 and not result.candidates
            and result.page * PER_PAGE < total_count
            for result in pages
        )
        scanned_pages = {result.page for result in pages}
        exhausted = all(page in scanned_pages for page in range(1, total_pages + 1))
        truncated = not exhausted or stalled
        complete = exhausted and not incomplete and not stalled

        if incomplete or stalled:
            next_page = cursor_page
        elif total_pages <= 1 or cursor_page >= total_pages:
            next_page = 2
        else:
            next_page = cursor_page + 1

        status = "SUCCEEDED" if complete else "PARTIAL"
        finished_at = clock().astimezone(timezone.utc).isoformat()
        report = {
            "run_id": run_id, "status": status, "pages_requested": len(pages),
            "candidates_received": ingestion.candidates_received,
            "inserted": ingestion.inserted, "already_known": ingestion.already_known,
            "observations_recorded": ingestion.observations_recorded,
            "assessments_recorded": assessments_recorded,
            "total_count": total_count, "incomplete_results": incomplete,
            "truncated": truncated, "stalled": stalled,
            "complete": complete, "next_page": next_page,
        }
        await store.finish_run(
            run_id=run_id, provider=PROVIDER, query_hash=query_hash,
            next_page=next_page, updated_at=finished_at, status=status,
            pages_requested=len(pages), candidates_received=ingestion.candidates_received,
            inserted=ingestion.inserted, already_known=ingestion.already_known,
            observations_recorded=ingestion.observations_recorded,
            assessments_recorded=assessments_recorded,
            total_count=total_count, incomplete_results=incomplete,
            truncated=truncated, stalled=stalled,
        )
        return report
    except Exception as exc:
        await store.fail_run(
            run_id=run_id,
            finished_at=clock().astimezone(timezone.utc).isoformat(),
            error_kind=type(exc).__name__,
        )
        raise
