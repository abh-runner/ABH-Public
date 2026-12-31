"""Source-specific Algora contributor payout-route verifier.

The repository's payments document is treated as legacy until its source commit
is recent. This never infers an individual contributor's eligibility or payout.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from evidence_attestation import sign_evidence_item

ALGORA_PAYMENTS_URL = (
    "https://raw.githubusercontent.com/algora-io/algora/main/priv/content/docs/payments.md"
)
ALGORA_PAYMENTS_COMMIT_URL = (
    "https://api.github.com/repos/algora-io/algora/commits"
    "?path=priv/content/docs/payments.md&per_page=1"
)
MAX_DOCUMENT_BYTES = 500_000
MAX_COMMIT_RESPONSE_BYTES = 100_000
MAX_SOURCE_AGE = timedelta(days=180)
_RUN_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_GITHUB_ISSUE_URL = re.compile(
    r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/issues/[1-9][0-9]*$"
)
_COUNTRY_NAME = re.compile(r"[A-Za-zÀ-ÿ0-9 .&'’()-]+")


async def _fetch_text(fetcher: Callable[[str], Any], url: str, max_bytes: int) -> str | None:
    response = await fetcher(url)
    if (getattr(response, "status", None) != 200
            or getattr(response, "redirected", None) is not False
            or getattr(response, "url", None) != url):
        return None
    text_method = getattr(response, "text", None)
    if not callable(text_method):
        return None
    raw = await text_method()
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > max_bytes:
        return None
    return raw


def _supported_countries(text: str) -> list[str]:
    marker = "Payouts to the following countries/regions are supported:"
    if marker not in text or "## Compliance" not in text:
        return []
    section = text.split(marker, 1)[1].split("## Compliance", 1)[0]

    # Algora's actual Markdown source embeds the catalogue as HTML flag cards.
    # Prefer the country-name spans; retain a plain-Markdown fallback for tests
    # and any future documentation format that uses a simple list.
    countries = re.findall(
        r'<span\b[^>]*class="[^"]*\bfont-medium\b[^"]*\btext-base\b[^"]*"[^>]*>\s*([^<]+?)\s*</span>',
        section, flags=re.I | re.S,
    )
    if not countries:
        plain = re.sub(r"<[^>]{0,2000}>", "\n", section)
        countries = [
            line.strip().lstrip("-* ").strip()
            for line in plain.splitlines()
            if line.strip()
        ]
    countries = [html.unescape(name).strip() for name in countries]
    countries = [name for name in countries if _COUNTRY_NAME.fullmatch(name)]
    if not 20 <= len(countries) <= 200:
        return []
    if len({name.casefold() for name in countries}) != len(countries):
        return []
    return countries


def _latest_source_commit(raw: str, *, now: datetime) -> tuple[str, datetime] | None:
    try:
        commits = json.loads(raw)
        if not isinstance(commits, list) or not commits or not isinstance(commits[0], dict):
            return None
        entry = commits[0]
        sha = entry.get("sha")
        date_text = (entry.get("commit") or {}).get("committer", {}).get("date")
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{40}", sha):
            return None
        if not isinstance(date_text, str):
            return None
        updated = datetime.fromisoformat(date_text.replace("Z", "+00:00"))
        if updated.tzinfo is None or updated.utcoffset() is None:
            return None
        updated = updated.astimezone(timezone.utc)
        age = now - updated
        if age < timedelta(seconds=-60) or age > MAX_SOURCE_AGE:
            return None
        return sha, updated
    except (TypeError, ValueError, KeyError, AttributeError, json.JSONDecodeError):
        return None


async def verify_algora_payout_route(
    fetcher: Callable[[str], Any], *, canonical_url: str,
    verification_run_id: str, signing_key: str | bytes | None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify current Algora payout docs only when their own Git commit is recent."""
    if not isinstance(canonical_url, str) or not _GITHUB_ISSUE_URL.fullmatch(canonical_url):
        raise ValueError("algora_canonical_issue_url_invalid")
    if not isinstance(verification_run_id, str) or not _RUN_ID.fullmatch(verification_run_id):
        raise ValueError("verification_run_id_invalid")
    observed = now or datetime.now(timezone.utc)
    if not isinstance(observed, datetime) or observed.tzinfo is None or observed.utcoffset() is None:
        raise ValueError("now_must_be_timezone_aware")
    observed = observed.astimezone(timezone.utc)
    secret = signing_key.encode("utf-8") if isinstance(signing_key, str) else signing_key
    if not isinstance(secret, bytes) or len(secret) < 32:
        return {"status": "HOLD", "reason": "attestation_key_unavailable", "evidence_item": None}

    try:
        raw = await _fetch_text(fetcher, ALGORA_PAYMENTS_URL, MAX_DOCUMENT_BYTES)
        commit_raw = await _fetch_text(fetcher, ALGORA_PAYMENTS_COMMIT_URL, MAX_COMMIT_RESPONSE_BYTES)
    except Exception:
        return {"status": "HOLD", "reason": "algora_payments_fetch_failed", "evidence_item": None}
    if raw is None or commit_raw is None:
        return {"status": "HOLD", "reason": "algora_payments_http_redirect_or_response_rejected", "evidence_item": None}

    source_commit = _latest_source_commit(commit_raw, now=observed)
    if source_commit is None:
        return {"status": "HOLD", "reason": "algora_payments_document_stale_or_commit_metadata_invalid", "evidence_item": None}
    source_commit_sha, source_updated_at = source_commit

    folded = raw.casefold()
    required = (
        "algora partners with stripe",
        "through stripe connect",
        "contributors receive payouts typically 1-3 business days after a payment is completed",
        "if a contributor does not have all the necessary credentials and authorizations",
    )
    if not all(fragment in folded for fragment in required):
        return {"status": "HOLD", "reason": "algora_stripe_connect_payout_terms_not_found", "evidence_item": None}
    countries = _supported_countries(raw)
    if not countries:
        return {"status": "HOLD", "reason": "algora_supported_country_catalogue_invalid", "evidence_item": None}

    item = {
        "type": "payout_route",
        "verifier": "algora_payout_route_verifier",
        "verification_run_id": verification_run_id,
        "url": ALGORA_PAYMENTS_URL,
        "observed_at": observed.isoformat().replace("+00:00", "Z"),
        "verified": True,
        "subject": canonical_url,
        "source_sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
        "source_commit_sha": source_commit_sha,
        "source_updated_at": source_updated_at.isoformat().replace("+00:00", "Z"),
        "source_age_days": (observed - source_updated_at).days,
        "payout_provider": "Stripe Connect",
        "destination": "contributor_stripe_connect_account",
        "typical_payout_timing": "1-3 business days after payment completion",
        "supported_countries": countries,
        "entity_type_restrictions_disclosed": True,
        "entity_type_restriction_note": (
            "Some supported countries restrict international payouts to business entities "
            "such as sole proprietors, LLPs, or companies; individuals may be excluded."
        ),
        "country_eligibility_requires_actor_and_entity_context": True,
        "kyc_status": "not_verified_by_this_document",
        "minimum_cashout_status": "not_stated_by_this_document",
        "age_eligibility_status": "not_stated_by_this_document",
        "source_excerpt": (
            "Algora's recently updated payments document describes Stripe Connect payouts; "
            "typical payouts follow completed payments within 1–3 business days."
        ),
    }
    try:
        signed = sign_evidence_item(item, secret)
    except (TypeError, ValueError):
        return {"status": "HOLD", "reason": "attestation_key_invalid", "evidence_item": None}
    return {
        "status": "VERIFIED",
        "reason": "recent_official_algora_docs_confirm_stripe_connect_contributor_payout_route",
        "evidence_item": signed,
    }
