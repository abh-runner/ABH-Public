"""Source-specific Algora contributor payout-route verifier.

This verifies the platform-level Stripe Connect route and publishes its
country support catalogue. It does not assert that a particular contributor
is eligible, onboarded, KYC-cleared, or entitled to a payout.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any, Callable

from evidence_attestation import sign_evidence_item

ALGORA_PAYMENTS_URL = (
    "https://raw.githubusercontent.com/algora-io/algora/main/priv/content/docs/payments.md"
)
MAX_DOCUMENT_BYTES = 500_000
_RUN_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_GITHUB_ISSUE_URL = re.compile(
    r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/issues/[1-9][0-9]*$"
)


def _supported_countries(text: str) -> list[str]:
    marker = "Payouts to the following countries/regions are supported:"
    if marker not in text or "## Compliance" not in text:
        return []
    section = text.split(marker, 1)[1].split("## Compliance", 1)[0]
    countries = [line.strip() for line in section.splitlines() if line.strip()]
    if not 20 <= len(countries) <= 200:
        return []
    if any(len(name) > 80 or not re.fullmatch(r"[A-Za-zÀ-ÿ0-9 .&'’()-]+", name) for name in countries):
        return []
    if len({name.casefold() for name in countries}) != len(countries):
        return []
    return countries


async def verify_algora_payout_route(
    fetcher: Callable[[str], Any], *, canonical_url: str,
    verification_run_id: str, signing_key: str | bytes | None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Fetch Algora-owned payments docs and sign its Stripe Connect payout route."""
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
        response = await fetcher(ALGORA_PAYMENTS_URL)
        if (getattr(response, "status", None) != 200
                or getattr(response, "redirected", None) is not False
                or getattr(response, "url", None) != ALGORA_PAYMENTS_URL):
            return {"status": "HOLD", "reason": "algora_payments_http_or_redirect_rejected", "evidence_item": None}
        text_method = getattr(response, "text", None)
        if not callable(text_method):
            return {"status": "HOLD", "reason": "algora_payments_text_unavailable", "evidence_item": None}
        raw = await text_method()
    except Exception:
        return {"status": "HOLD", "reason": "algora_payments_fetch_failed", "evidence_item": None}

    if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_DOCUMENT_BYTES:
        return {"status": "HOLD", "reason": "algora_payments_document_invalid_or_too_large", "evidence_item": None}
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
            "Algora routes contributor payouts through Stripe Connect; typical payouts follow "
            "completed payments within 1–3 business days."
        ),
    }
    try:
        signed = sign_evidence_item(item, secret)
    except (TypeError, ValueError):
        return {"status": "HOLD", "reason": "attestation_key_invalid", "evidence_item": None}
    return {
        "status": "VERIFIED",
        "reason": "official_algora_docs_confirm_stripe_connect_contributor_payout_route",
        "evidence_item": signed,
    }
