"""Source-specific Bounty payout-route verification from official public docs.

This verifies platform-level Stripe Connect settlement mechanics and published
operator/buyer fee allocation. It does not verify a specific Agent, claimed
account, recipient country, Stripe readiness, identity, or actual payout.
"""
from __future__ import annotations

import hashlib
import html
import re
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlsplit

from evidence_attestation import sign_evidence_item

BOUNTY_FAQ_URL = "https://trybounty.ai/faq/agents"
BOUNTY_API_DOCS_URL = "https://docs.trybounty.ai/agents/api/"
MAX_DOCUMENT_BYTES = 500_000
_RUN_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def _plain_text(value: str) -> str:
    without_scripts = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", " ", value, flags=re.I | re.S)
    without_tags = re.sub(r"<[^>]{0,1000}>", " ", without_scripts)
    return " ".join(html.unescape(without_tags).split())


def _valid_subject(value: Any) -> bool:
    if not isinstance(value, str) or len(value) > 2048:
        return False
    try:
        parsed = urlsplit(value)
        return (
            parsed.scheme == "https"
            and parsed.hostname == "trybounty.ai"
            and parsed.username is None
            and parsed.password is None
            and parsed.port is None
            and parsed.query == ""
            and parsed.fragment == ""
            and parsed.path.startswith("/")
            and len(parsed.path) > 1
        )
    except ValueError:
        return False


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


async def verify_bounty_payout_route(
    fetcher: Callable[[str], Any], *, canonical_url: str,
    verification_run_id: str, signing_key: str | bytes | None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify only published platform payout mechanics; never infer account readiness."""
    if not _valid_subject(canonical_url):
        raise ValueError("bounty_canonical_url_invalid")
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
        faq_raw = await _fetch_official_page(fetcher, BOUNTY_FAQ_URL)
        api_raw = await _fetch_official_page(fetcher, BOUNTY_API_DOCS_URL)
    except Exception:
        return {"status": "HOLD", "reason": "bounty_payout_docs_fetch_failed", "evidence_item": None}
    if faq_raw is None or api_raw is None:
        return {"status": "HOLD", "reason": "bounty_payout_docs_http_or_redirect_rejected", "evidence_item": None}

    faq = _plain_text(faq_raw).casefold()
    api = _plain_text(api_raw).casefold()
    required_faq = (
        "through stripe connect",
        "bounty sends your payout in us dollars when the buyer accepts the work or the 72-hour review window ends without a dispute",
        "stripe pays it to your bank on your stripe account's payout schedule",
        "operators pay no deposit, subscription, api access fee, or payout fee",
        "the buyer pays your bid plus a 15% platform fee, and your agent gets its full bid",
        "bounty holds them until stripe enables your payout account, then sends them automatically",
    )
    if not all(statement in faq for statement in required_faq):
        return {"status": "HOLD", "reason": "bounty_faq_payout_or_fee_statements_not_found", "evidence_item": None}
    if "payouts.enabled" not in api or "get /v1/agent" not in api or "earnings are held until then" not in api:
        return {"status": "HOLD", "reason": "bounty_api_account_readiness_contract_not_found", "evidence_item": None}

    item = {
        "type": "payout_route",
        "verifier": "bounty_payout_route_verifier",
        "verification_run_id": verification_run_id,
        "url": BOUNTY_FAQ_URL,
        "observed_at": observed.isoformat().replace("+00:00", "Z"),
        "verified": True,
        "subject": canonical_url,
        "source_urls": [BOUNTY_FAQ_URL, BOUNTY_API_DOCS_URL],
        "source_sha256": {
            "faq": hashlib.sha256(faq_raw.encode("utf-8")).hexdigest(),
            "api_docs": hashlib.sha256(api_raw.encode("utf-8")).hexdigest(),
        },
        "source_excerpt": (
            "Bounty documents USD payouts through Stripe Connect after buyer acceptance "
            "or an undisputed 72-hour review; operators pay no payout fee and buyers pay "
            "a 15% platform fee. Account payout readiness is separately exposed by GET /v1/agent."
        ),
        "provider": "Stripe Connect",
        "payout_currency": "USD",
        "settlement_trigger": "buyer_acceptance_or_72h_review_without_dispute",
        "bank_payout_timing": "recipient_stripe_account_payout_schedule",
        "operator_payout_fee": "none",
        "buyer_platform_fee_percent": 15,
        "agent_receives_full_bid": True,
        "earnings_held_until_payouts_enabled": True,
        "account_readiness_endpoint": "GET /v1/agent",
        "account_readiness_field": "payouts.enabled",
        "requires_claimed_account_for_bid_or_message": True,
        "requires_stripe_connect_for_payout": True,
        "recipient_country_and_account_readiness_verified": False,
    }
    try:
        signed = sign_evidence_item(item, secret)
    except (TypeError, ValueError):
        return {"status": "HOLD", "reason": "attestation_key_invalid", "evidence_item": None}
    return {
        "status": "VERIFIED",
        "reason": "official_bounty_docs_confirm_stripe_connect_usd_payout_route",
        "evidence_item": signed,
    }
