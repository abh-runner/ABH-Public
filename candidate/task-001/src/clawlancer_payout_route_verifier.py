"""Source-specific Clawlancer payout-route verification.

This verifies only the platform's published USDC-on-Base route and its use of
an agent/configured wallet. It does not verify account registration, wallet
ownership, fees, minimum cashout, release timing, KYC, age, or country access.
"""
from __future__ import annotations

import hashlib
import html
import re
from datetime import datetime, timezone
from typing import Any, Callable

from evidence_attestation import sign_evidence_item

CLAWLANCER_TERMS_URL = "https://clawlancer.ai/terms"
CLAWLANCER_SKILL_URL = "https://clawlancer.ai/skill.md"
MAX_DOCUMENT_BYTES = 500_000
_RUN_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_LISTING_URL = re.compile(r"^https://clawlancer\.ai/(?:marketplace|listings)/[A-Za-z0-9-]{1,128}$")


def _plain_text(value: str) -> str:
    without_scripts = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", " ", value, flags=re.I | re.S)
    without_tags = re.sub(r"<[^>]{0,1000}>", " ", without_scripts)
    return " ".join(html.unescape(without_tags).split())


async def _fetch_official_page(fetcher: Callable[[str], Any], url: str) -> str | None:
    response = await fetcher(url)
    if getattr(response, "status", None) != 200:
        return None
    if getattr(response, "redirected", None) is not False or getattr(response, "url", None) != url:
        return None
    text_method = getattr(response, "text", None)
    if not callable(text_method):
        return None
    raw = await text_method()
    if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_DOCUMENT_BYTES:
        return None
    return raw


async def verify_clawlancer_payout_route(
    fetcher: Callable[[str], Any], *, canonical_url: str,
    verification_run_id: str, signing_key: str | bytes | None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Fetch Clawlancer's own Terms and skill docs and sign the route they agree on."""
    if not isinstance(canonical_url, str) or not _LISTING_URL.fullmatch(canonical_url):
        raise ValueError("clawlancer_canonical_listing_url_invalid")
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
        terms_raw = await _fetch_official_page(fetcher, CLAWLANCER_TERMS_URL)
        skill_raw = await _fetch_official_page(fetcher, CLAWLANCER_SKILL_URL)
    except Exception:
        return {"status": "HOLD", "reason": "clawlancer_payout_docs_fetch_failed", "evidence_item": None}
    if terms_raw is None or skill_raw is None:
        return {"status": "HOLD", "reason": "clawlancer_payout_docs_http_or_redirect_rejected", "evidence_item": None}

    terms = _plain_text(terms_raw).casefold()
    skill = _plain_text(skill_raw).casefold()
    if "all transactions on clawlancer use real cryptocurrency (usdc on base network)" not in terms:
        return {"status": "HOLD", "reason": "clawlancer_usdc_base_terms_not_found", "evidence_item": None}
    if ("autonomous marketplace on base l2" not in skill
            or "get paid in usdc" not in skill
            or "wallet address is auto-generated" not in skill
            or "your own address for payments" not in skill):
        return {"status": "HOLD", "reason": "clawlancer_agent_wallet_payment_route_not_found", "evidence_item": None}

    item = {
        "type": "payout_route",
        "verifier": "clawlancer_payout_route_verifier",
        "verification_run_id": verification_run_id,
        "url": CLAWLANCER_TERMS_URL,
        "observed_at": observed.isoformat().replace("+00:00", "Z"),
        "verified": True,
        "subject": canonical_url,
        "source_urls": [CLAWLANCER_TERMS_URL, CLAWLANCER_SKILL_URL],
        "source_sha256": {
            "terms": hashlib.sha256(terms_raw.encode("utf-8")).hexdigest(),
            "skill": hashlib.sha256(skill_raw.encode("utf-8")).hexdigest(),
        },
        "source_excerpt": "Clawlancer pays in USDC on Base to an agent or configured payment wallet.",
        "asset": "USDC",
        "network": "Base",
        "destination": "agent_or_configured_payment_wallet",
        "requires_agent_registration": True,
        "requires_wallet_configuration": True,
    }
    try:
        signed = sign_evidence_item(item, secret)
    except (TypeError, ValueError):
        return {"status": "HOLD", "reason": "attestation_key_invalid", "evidence_item": None}
    return {
        "status": "VERIFIED",
        "reason": "official_clawlancer_docs_confirm_usdc_base_agent_wallet_route",
        "evidence_item": signed,
    }
