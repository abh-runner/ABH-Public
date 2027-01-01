"""Bounded HN story qualification and internal commercial offer draft creation."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from hn_commercial_offer_drafts import build_hn_commercial_offer_draft
from commercial_offer_draft_store import persist_prebuilt_commercial_offer_drafts

MAX_STORIES = 10
MAX_SIGNAL_AGE_DAYS = 14
HOLD_RETRY_HOURS = 6


def _rows(result: Any) -> list[dict[str, Any]]:
    rows = getattr(result, "results", None)
    if rows is None and isinstance(result, dict):
        rows = result.get("results", [])
    return rows if isinstance(rows, list) else []


async def run_hn_commercial_offer_drafts(
    database: Any, fetcher: Callable[..., Any], *, now: datetime | None = None,
    limit: int = MAX_STORIES,
) -> dict[str, Any]:
    """Fetch at most ten recent Ask HN stories, qualify, and persist internal drafts."""
    observed = now or datetime.now(timezone.utc)
    if observed.tzinfo is None or observed.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_STORIES:
        raise ValueError("limit must be between 1 and 10")
    result = await database.prepare(
        """SELECT signal_id,hn_id,canonical_url,title,signal_type,points,comments_count,created_at
           FROM abh_hn_market_signals
           WHERE signal_type='ASK_HN'
             AND lifecycle_status IN ('NEW','VERIFY','HOLD')
             AND julianday(created_at) >= julianday(?)
             AND julianday(created_at) <= julianday(?)
             AND (lifecycle_status!='HOLD' OR julianday(updated_record_at) <= julianday(?))
           ORDER BY points DESC,comments_count DESC,story_chars DESC,created_at DESC LIMIT ?"""
    ).bind(
        (observed - timedelta(days=MAX_SIGNAL_AGE_DAYS)).isoformat(),
        observed.isoformat(),
        (observed - timedelta(hours=HOLD_RETRY_HOURS)).isoformat(),
        limit,
    ).all()
    signals = _rows(result)
    drafts: list[dict[str, Any]] = []
    failed = 0
    rejected = 0
    qualified_signal_ids: list[str] = []
    rejected_signal_ids: list[str] = []
    held_signal_ids: list[str] = []
    for signal in signals:
        hn_id = signal.get("hn_id")
        signal_id = signal.get('signal_id')
        if not isinstance(hn_id, str) or not hn_id.isdigit():
            rejected += 1
            if isinstance(signal_id, str) and signal_id:
                rejected_signal_ids.append(signal_id)
            continue
        url = f"https://hn.algolia.com/api/v1/items/{hn_id}"
        try:
            response = await fetcher(url, headers={
                "Accept": "application/json",
                "User-Agent": "autonomous-bounty-hunter/0.1 read-only-hn-qualifier",
            })
            if int(response.status) != 200:
                failed += 1
                if isinstance(signal_id, str) and signal_id:
                    held_signal_ids.append(signal_id)
                continue
            body = await response.text()
            if len(body.encode("utf-8")) > 512 * 1024:
                failed += 1
                continue
            document = json.loads(body)
            if not isinstance(document, dict) or str(document.get("id", "")) != hn_id:
                failed += 1
                continue
            candidate = {
                **signal,
                "author": document.get("author"),
                "story_text": document.get("text") or "",
            }
            try:
                drafts.append(build_hn_commercial_offer_draft(candidate))
                if isinstance(signal_id, str) and signal_id:
                    qualified_signal_ids.append(signal_id)
            except ValueError:
                rejected += 1
                if isinstance(signal_id, str) and signal_id:
                    rejected_signal_ids.append(signal_id)
        except (TimeoutError, OSError, RuntimeError, ValueError, TypeError):
            failed += 1
            if isinstance(signal_id, str) and signal_id:
                held_signal_ids.append(signal_id)
    persistence = await persist_prebuilt_commercial_offer_drafts(database, drafts, now=observed)
    persistence_verified = persistence.get('status') == 'VERIFIED'
    held_signal_ids.extend(qualified_signal_ids if not persistence_verified else [])
    qualified_signal_ids = qualified_signal_ids if persistence_verified else []
    lifecycle_updates = [(signal_id, 'PROPOSAL_DRAFT') for signal_id in qualified_signal_ids]
    lifecycle_updates.extend((signal_id, 'REJECTED') for signal_id in rejected_signal_ids)
    lifecycle_updates.extend((signal_id, 'HOLD') for signal_id in held_signal_ids)
    for signal_id, lifecycle_status in lifecycle_updates:
        await database.prepare(
            'UPDATE abh_hn_market_signals SET lifecycle_status=?,updated_record_at=? WHERE signal_id=?'
        ).bind(lifecycle_status, observed.isoformat(), signal_id).run()
    return {
        "status": "VERIFIED" if persistence.get("status") == "VERIFIED" else "PARTIAL",
        "signals_examined": len(signals),
        "qualified": len(drafts),
        "rejected": rejected,
        "fetch_failed": failed,
        "drafts_inserted": persistence.get("inserted", 0),
        "drafts_verified": persistence.get("verified", 0),
        "lifecycle_updates": len(lifecycle_updates),
        "draft_ids": persistence.get("draft_ids", []),
        "external_actions": False,
    }
