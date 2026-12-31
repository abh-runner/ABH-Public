"""Clawlancer listing adapter; verifies reward metadata only, not escrow."""
from __future__ import annotations

from typing import Any
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit
from intake_evidence_verifier import VERIFIER_BY_TYPE, _valid_time

API_ORIGIN = "https://clawlancer.ai"
LISTING_API = f"{API_ORIGIN}/api/listings"


def clawlancer_listing_to_bundle(
    payload: Any, *, http_status: int, api_url: str, run_id: str,
    observed_at: str, expected_listing_id: str, subject: str | None = None,
) -> dict[str, Any]:
    """Emit reward evidence only for a nonempty exact listing identity."""
    listing = (payload.get("listing") if isinstance(payload, dict) and "listing" in payload else payload)
    if not isinstance(listing, dict):
        return {"items": [], "reward": None, "status": "HOLD", "issues": ["listing_payload_not_object"]}

    listing_id = listing.get("id")
    raw_amount = listing.get("price_wei")
    amount = raw_amount
    if isinstance(raw_amount, str):
        # ASCII decimal base units only; cap length before int conversion.
        amount = int(raw_amount) if raw_amount.isascii() and raw_amount.isdecimal() and len(raw_amount) <= 13 else None
    elif raw_amount is None:
        amount = listing.get("price_usdc")
    try:
        parsed_api = urlsplit(api_url)
        detail_path = parsed_api.path.startswith("/api/listings/")
        detail_id = parsed_api.path.removeprefix("/api/listings/") if detail_path else None
        valid_url = (parsed_api.scheme == "https" and parsed_api.hostname == "clawlancer.ai"
                     and (parsed_api.path == "/api/listings" or detail_path)
                     and (detail_id is None or detail_id == expected_listing_id)
                     and not parsed_api.username and not parsed_api.password
                     and parsed_api.port is None and not parsed_api.fragment)
    except (TypeError, ValueError):
        valid_url = False
    valid_source = (
        http_status == 200 and valid_url
        and isinstance(run_id, str) and bool(run_id.strip())
        and _valid_time(observed_at)
    )
    valid_identity = (
        isinstance(expected_listing_id, str) and bool(expected_listing_id.strip())
        and isinstance(listing_id, str) and bool(listing_id.strip())
        and listing_id == expected_listing_id
    )
    expiry = listing.get("expires_at")
    expiry_valid = True
    if expiry:
        try:
            parsed_expiry = datetime.fromisoformat(str(expiry).replace("Z", "+00:00"))
            expiry_valid = parsed_expiry.tzinfo is not None and parsed_expiry.utcoffset() is not None
            expiry_valid = expiry_valid and parsed_expiry.astimezone(timezone.utc) > datetime.now(timezone.utc)
        except (TypeError, ValueError, OverflowError):
            expiry_valid = False
    # The detail endpoint omits "status"; only permit that omission when its
    # explicit is_active=True flag is present. If status is supplied, it must
    # still be exactly "active".
    status_valid = listing.get("status") == "active" or (
        detail_path and listing.get("status") is None and listing.get("is_active") is True
    )
    valid_listing = (
        valid_identity and status_valid
        and listing.get("is_active") is True
        and str(listing.get("listing_type", "")).upper() == "BOUNTY"
        and listing.get("is_negotiable") is False
        and expiry_valid
        and isinstance(amount, int) and not isinstance(amount, bool)
        and 0 < amount <= 10**12
    )
    if not (valid_source and valid_listing):
        return {"items": [], "reward": None, "status": "HOLD",
                "issues": ["listing_source_identity_reward_or_timestamp_invalid"]}

    raw_currency = listing.get("currency")
    if not isinstance(raw_currency, str):
        return {"items": [], "reward": None, "status": "HOLD",
                "issues": ["listing_asset_identity_missing_or_invalid"]}
    currency = raw_currency.strip().upper()
    if not re.fullmatch(r"[A-Z0-9][A-Z0-9._-]{0,31}", currency):
        return {"items": [], "reward": None, "status": "HOLD",
                "issues": ["listing_asset_identity_missing_or_invalid"]}
    # Preserve any source-reported asset ticker. Precision is accepted only when
    # the source supplies it; USDC's documented base-unit field is six decimals.
    scale = listing.get("minor_unit_scale")
    if scale is None and currency == "USDC":
        scale = 6
    if isinstance(scale, bool) or not isinstance(scale, int) or not 0 <= scale <= 18:
        scale = None
    return {
        "items": [{
            "type": "reward_terms",
            "verifier": VERIFIER_BY_TYPE["reward_terms"],
            "verification_run_id": run_id,
            "url": api_url,
            "observed_at": observed_at,
            "verified": True,
            "subject": subject or expected_listing_id,
            "amount_minor": amount,
            "currency": currency,
            "minor_unit_scale": scale,
        }],
        "reward": {"amount_minor": amount, "currency": currency,
                   "minor_unit_scale": scale, "source_listing_id": listing_id},
        "status": "PARTIAL",
        "issues": ["clawlancer_listing_does_not_prove_funding_or_escrow"],
        "source": "clawlancer_public_listing_api",
    }
