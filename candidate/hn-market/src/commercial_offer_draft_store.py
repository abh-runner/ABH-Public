"""Append-only D1 persistence for internal commercial offer drafts."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from commercial_offer_drafts import build_commercial_offer_draft


def _changes(result: Any) -> int:
    meta = getattr(result, "meta", None)
    if meta is None and isinstance(result, dict):
        meta = result.get("meta", {})
    value = getattr(meta, "changes", None)
    if value is None and isinstance(meta, dict):
        value = meta.get("changes", 0)
    return int(value or 0)


async def persist_prebuilt_commercial_offer_drafts(
    database: Any, drafts: list[dict[str, Any]], *, now: datetime | None = None,
) -> dict[str, Any]:
    """Persist already-built drafts; idempotent by lead ID and content hash."""
    observed = now or datetime.now(timezone.utc)
    if observed.tzinfo is None or observed.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    stamp = observed.astimezone(timezone.utc).isoformat()
    inserted = 0
    verified = 0
    ids: list[str] = []
    for draft in drafts:
        required = ("lead_id", "source_url", "source_title", "content_hash")
        if not all(isinstance(draft.get(key), str) and draft[key] for key in required):
            raise ValueError("prebuilt_commercial_draft_missing_required_fields")
        draft_id = f"{draft['lead_id']}:{draft['content_hash']}"
        encoded = json.dumps(draft, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        result = await database.prepare(
            """INSERT OR IGNORE INTO abh_commercial_offer_drafts
               (draft_id,lead_id,source_url,source_title,content_hash,draft_json,status,created_at)
               VALUES(?,?,?,?,?,?,'DRAFT_NEEDS_OWNER_REVIEW',?)"""
        ).bind(
            draft_id, draft["lead_id"], draft["source_url"], draft["source_title"],
            draft["content_hash"], encoded, stamp,
        ).run()
        inserted += _changes(result)
        row = await database.prepare(
            """SELECT draft_id,content_hash,status FROM abh_commercial_offer_drafts
               WHERE draft_id=? LIMIT 1"""
        ).bind(draft_id).first()
        if not isinstance(row, dict) or row.get("content_hash") != draft["content_hash"]:
            raise RuntimeError("commercial_offer_draft_readback_mismatch")
        verified += 1
        ids.append(draft_id)
    return {
        "status": "VERIFIED" if verified == len(drafts) else "PARTIAL",
        "inserted": inserted,
        "verified": verified,
        "draft_ids": ids,
        "external_actions": False,
    }


async def persist_commercial_offer_drafts(
    database: Any, candidates: list[dict[str, Any]], *, now: datetime | None = None,
) -> dict[str, Any]:
    """Persist drafts only for already-cleared GitHub shortlist rows."""
    drafts = [build_commercial_offer_draft(candidate) for candidate in candidates]
    result = await persist_prebuilt_commercial_offer_drafts(database, drafts, now=now)
    return {**result, "drafts": drafts}
