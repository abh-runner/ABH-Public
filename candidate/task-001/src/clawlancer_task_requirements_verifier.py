"""Strict Clawlancer task-requirements verifier.

Only verifies an active BOUNTY listing whose description contains separate,
non-placeholder Requirements and Acceptance Criteria sections with multiple
concrete bullets. It does not prove escrow funding or payout readiness.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, urlsplit

from evidence_attestation import sign_evidence_item

API_ORIGIN = "https://clawlancer.ai"
_RUN_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_LISTING_ID = re.compile(r"^[A-Za-z0-9-]{1,128}$")
_HEADING = re.compile(r"(?m)^\s*#{1,3}\s+(.+?)\s*$")
_BULLET = re.compile(r"^\s*(?:[-*+]\s+|\d+[.)]\s+)(.+?)\s*$")
_PLACEHOLDERS = ("tbd", "todo", "to be determined", "n/a", "not specified", "coming soon")


def _section_bullets(description: str, names: set[str]) -> list[str]:
    headings = list(_HEADING.finditer(description))
    for index, match in enumerate(headings):
        heading = re.sub(r"[*_`]", "", match.group(1)).strip().rstrip(":").casefold()
        if heading not in names:
            continue
        end = headings[index + 1].start() if index + 1 < len(headings) else len(description)
        section = description[match.end():end]
        bullets = []
        for line in section.splitlines():
            bullet = _BULLET.match(line)
            if not bullet:
                continue
            value = " ".join(bullet.group(1).split()).strip()
            folded = value.casefold()
            if len(value) < 15 or any(token in folded for token in _PLACEHOLDERS):
                continue
            bullets.append(value)
        return bullets
    return []


def verify_clawlancer_task_requirements(
    listing_payload: Any, *, listing_id: str, canonical_url: str,
    api_url: str, verification_run_id: str, signing_key: str | bytes | None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Sign only a task listing with explicit scope and acceptance criteria."""
    if not isinstance(listing_id, str) or not _LISTING_ID.fullmatch(listing_id):
        raise ValueError("clawlancer_listing_id_invalid")
    if canonical_url not in {
        f"{API_ORIGIN}/marketplace/{listing_id}",
        f"{API_ORIGIN}/listings/{listing_id}",
    }:
        raise ValueError("clawlancer_canonical_listing_url_invalid")
    parsed_api = urlsplit(api_url) if isinstance(api_url, str) else None
    detail_path = f"/api/listings/{listing_id}"
    valid_api_url = bool(
        parsed_api and parsed_api.scheme == "https" and parsed_api.hostname == "clawlancer.ai"
        and parsed_api.port is None and parsed_api.username is None and parsed_api.password is None
        and parsed_api.fragment == ""
        and (
            (parsed_api.path == detail_path and parsed_api.query == "")
            or (parsed_api.path == "/api/listings" and parsed_api.query in ("", "listing_type=BOUNTY")
                and (not parsed_api.query or parse_qs(parsed_api.query, keep_blank_values=True) == {"listing_type": ["BOUNTY"]}))
        )
    )
    if not valid_api_url:
        raise ValueError("clawlancer_listing_api_url_invalid")
    if not isinstance(verification_run_id, str) or not _RUN_ID.fullmatch(verification_run_id):
        raise ValueError("verification_run_id_invalid")
    observed = now or datetime.now(timezone.utc)
    if not isinstance(observed, datetime) or observed.tzinfo is None or observed.utcoffset() is None:
        raise ValueError("now_must_be_timezone_aware")
    observed = observed.astimezone(timezone.utc)
    secret = signing_key.encode("utf-8") if isinstance(signing_key, str) else signing_key
    if not isinstance(secret, bytes) or len(secret) < 32:
        return {"status": "HOLD", "reason": "attestation_key_unavailable", "evidence_item": None}

    listing = listing_payload.get("listing") if isinstance(listing_payload, dict) and "listing" in listing_payload else listing_payload
    if not isinstance(listing, dict) or listing.get("id") != listing_id:
        return {"status": "HOLD", "reason": "clawlancer_listing_identity_invalid", "evidence_item": None}
    if listing.get("is_active") is not True or str(listing.get("listing_type", "")).upper() != "BOUNTY":
        return {"status": "HOLD", "reason": "clawlancer_listing_not_active_bounty", "evidence_item": None}
    if listing.get("status") not in (None, "active"):
        return {"status": "HOLD", "reason": "clawlancer_listing_status_invalid", "evidence_item": None}
    title = listing.get("title")
    description = listing.get("description")
    if not isinstance(title, str) or not 10 <= len(title.strip()) <= 200:
        return {"status": "HOLD", "reason": "clawlancer_listing_title_invalid", "evidence_item": None}
    if not isinstance(description, str) or not 200 <= len(description) <= 20_000:
        return {"status": "HOLD", "reason": "clawlancer_listing_description_too_short_or_large", "evidence_item": None}

    requirements = _section_bullets(description, {"requirements", "scope"})
    acceptance = _section_bullets(description, {"acceptance criteria", "definition of done"})
    if len(requirements) < 2 or len(acceptance) < 2:
        return {"status": "HOLD", "reason": "clawlancer_explicit_requirements_and_acceptance_criteria_not_found", "evidence_item": None}

    source_record = {
        "id": listing_id,
        "title": title.strip(),
        "description": description,
        "listing_type": listing.get("listing_type"),
        "is_active": listing.get("is_active"),
    }
    item = {
        "type": "task_requirements",
        "verifier": "clawlancer_task_requirements_verifier",
        "verification_run_id": verification_run_id,
        "url": api_url,
        "observed_at": observed.isoformat().replace("+00:00", "Z"),
        "verified": True,
        "subject": canonical_url,
        "source_sha256": hashlib.sha256(
            json.dumps(source_record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest(),
        "listing_id": listing_id,
        "requirements": requirements,
        "acceptance_criteria": acceptance,
        "source_excerpt": "The active bounty listing has separate requirements and acceptance-criteria sections with multiple concrete items.",
    }
    try:
        signed = sign_evidence_item(item, secret)
    except (TypeError, ValueError):
        return {"status": "HOLD", "reason": "attestation_key_invalid", "evidence_item": None}
    return {
        "status": "VERIFIED",
        "reason": "clawlancer_listing_has_explicit_scope_and_acceptance_criteria",
        "evidence_item": signed,
    }
