"""Source-specific Algora payout-route evidence from its official payments doc.

This records the published Stripe Connect payout rail, indicative timing, and
platform-listed country coverage only. It does not prove bounty availability,
recipient-country eligibility, Stripe onboarding, account readiness, fees,
minimum payout, payout currency, or actual receipt.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import urlsplit

from evidence_attestation import sign_evidence_item

ALGORA_PAYMENTS_URL = (
    "https://raw.githubusercontent.com/algora-io/algora/main/"
    "priv/content/docs/payments.md"
)
MAX_DOCUMENT_BYTES = 500_000
_RUN_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def _valid_subject(value: Any) -> bool:
    if not isinstance(value, str) or len(value) > 2048:
        return False
    try:
        parsed = urlsplit(value)
        return (
            parsed.scheme == "https"
            and parsed.hostname == "algora.io"
            and parsed.username is None
            and parsed.password is None
            and parsed.port is None
            and parsed.query == ""
            and parsed.fragment == ""
            and parsed.path.startswith("/")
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


async def verify_algora_payout_route(
    fetcher: Callable[[str], Any], *, canonical_url: str,
    verification_run_id: str, signing_key: str | bytes | None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify published Algora payout mechanics without inferring account readiness."""
    if not _valid_subject(canonical_url):
        raise ValueError("algora_canonical_url_invalid")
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
        raw = await _fetch_official_page(fetcher, ALGORA_PAYMENTS_URL)
    except Exception:
        return {"status": "HOLD", "reason": "algora_payments_doc_fetch_failed", "evidence_item": None}
    if raw is None:
        return {"status": "HOLD", "reason": "algora_payments_doc_http_or_redirect_rejected", "evidence_item": None}

    normalized = " ".join(raw.casefold().split())
    required = (
        "algora partners with stripe",
        "contributors receive payouts typically 1-3 business days after a payment is completed",
        "through stripe connect",
        "payouts to the following countries/regions are supported:",
        "if a contributor does not have all the necessary credentials and authorizations required to receive international payments in their country, stripe will not process payments to them",
    )
    if not all(statement in normalized for statement in required):
        return {"status": "HOLD", "reason": "algora_payments_or_compliance_statements_not_found", "evidence_item": None}

    country_section = raw.split("Payouts to the following countries/regions are supported:", 1)[1].split("## Compliance", 1)[0]
    supported_countries = sorted({
        line.strip().lstrip("*- ").strip()
        for line in country_section.splitlines()
        if line.strip() and not line.strip().startswith("#")
    })
    if "Tunisia" not in supported_countries:
        return {"status": "HOLD", "reason": "algora_supported_country_list_invalid", "evidence_item": None}

    item = {
        "type": "payout_route",
        "verifier": "algora_payout_route_verifier",
        "verification_run_id": verification_run_id,
        "url": ALGORA_PAYMENTS_URL,
        "observed_at": observed.isoformat().replace("+00:00", "Z"),
        "verified": True,
        "subject": canonical_url,
        "source_urls": [ALGORA_PAYMENTS_URL],
        "source_sha256": {"payments_doc": hashlib.sha256(raw.encode("utf-8")).hexdigest()},
        "source_excerpt": (
            "Algora documents Stripe Connect payouts, typically 1–3 business days "
            "after payment completion; Tunisia appears in its supported-country list, "
            "subject to Stripe credentials and authorizations."
        ),
        "provider": "Stripe Connect",
        "indicative_payout_timing": "typically_1_to_3_business_days_after_payment_completion",
        "platform_listed_country": "Tunisia",
        "platform_listed_country_count": len(supported_countries),
        "country_list_source": ALGORA_PAYMENTS_URL,
        "stripe_credentials_and_authorizations_required": True,
        "recipient_country_and_account_readiness_verified": False,
        "bounty_marketplace_current_availability_verified": False,
        "payout_currency_verified": False,
        "minimum_cashout_verified": False,
        "fees_verified": False,
    }
    try:
        signed = sign_evidence_item(item, secret)
    except (TypeError, ValueError):
        return {"status": "HOLD", "reason": "attestation_key_invalid", "evidence_item": None}
    return {
        "status": "VERIFIED",
        "reason": "official_algora_docs_confirm_stripe_connect_and_country_listing",
        "evidence_item": signed,
    }
