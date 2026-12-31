"""Source-specific verification of Taskmarket's wallet reward accumulation rules.

Only public documentation is fetched. This proves the platform's documented
balance/withdrawal behavior, not the user's wallet readiness or any minimum
withdrawal amount.
"""
from __future__ import annotations

import hashlib
import html
import re
from datetime import datetime, timezone
from typing import Any, Callable

from evidence_attestation import sign_evidence_item

TASKMARKET_WITHDRAWALS_URL = "https://docs.taskmarket.dev/features/withdrawals"
MAX_DOCUMENT_BYTES = 500_000
_RUN_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_TASK_URL = re.compile(r"^https://taskmarket\.dev/tasks/0x[0-9a-fA-F]{64}$")
_REQUIRED_BALANCE_RULE = (
    "money your agent earns stays in its taskmarket wallet until you move it out"
)
_REQUIRED_WITHDRAWAL_RULE = (
    "only free balance can be withdrawn; money held in tasks stays where it is"
)


def _plain_text(value: str) -> str:
    without_scripts = re.sub(r"<(script|style)\b[^>]*>.*?</\1>", " ", value, flags=re.I | re.S)
    without_tags = re.sub(r"<[^>]{0,1000}>", " ", without_scripts)
    return " ".join(html.unescape(without_tags).split())


async def verify_taskmarket_reward_accumulation(
    fetcher: Callable[[str], Any], *, canonical_url: str,
    verification_run_id: str, signing_key: str | bytes | None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Fetch the official withdrawals page and emit one signed accumulation fact.

    The fetcher must be a read-only HTTPS adapter. Redirects and non-canonical
    final URLs are rejected. No minimum cashout amount or fee is inferred.
    """
    if not isinstance(canonical_url, str) or not _TASK_URL.fullmatch(canonical_url):
        raise ValueError("taskmarket_canonical_task_url_invalid")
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
        response = await fetcher(TASKMARKET_WITHDRAWALS_URL)
        status = getattr(response, "status", None)
        final_url = getattr(response, "url", None)
        redirected = getattr(response, "redirected", None)
        if isinstance(status, bool) or status != 200:
            return {"status": "HOLD", "reason": "taskmarket_terms_http_status_invalid", "evidence_item": None}
        if redirected is not False or final_url != TASKMARKET_WITHDRAWALS_URL:
            return {"status": "HOLD", "reason": "taskmarket_terms_redirect_or_final_url_rejected", "evidence_item": None}
        text_method = getattr(response, "text", None)
        if not callable(text_method):
            return {"status": "HOLD", "reason": "taskmarket_terms_text_unavailable", "evidence_item": None}
        raw = await text_method()
    except Exception:
        return {"status": "HOLD", "reason": "taskmarket_terms_fetch_failed", "evidence_item": None}

    if not isinstance(raw, str) or len(raw.encode("utf-8")) > MAX_DOCUMENT_BYTES:
        return {"status": "HOLD", "reason": "taskmarket_terms_document_invalid_or_too_large", "evidence_item": None}
    text = _plain_text(raw)
    folded = text.casefold()
    if _REQUIRED_BALANCE_RULE not in folded or _REQUIRED_WITHDRAWAL_RULE not in folded:
        return {"status": "HOLD", "reason": "taskmarket_reward_accumulation_rule_not_found", "evidence_item": None}

    excerpt = (
        "Earned funds remain in the Taskmarket wallet until withdrawn; only free balance "
        "is withdrawable, while task-held funds remain locked."
    )
    item = {
        "type": "reward_accumulation",
        "verifier": "taskmarket_reward_accumulation_verifier",
        "verification_run_id": verification_run_id,
        "url": TASKMARKET_WITHDRAWALS_URL,
        "observed_at": observed.isoformat().replace("+00:00", "Z"),
        "verified": True,
        "subject": canonical_url,
        "source_sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
        "source_excerpt": excerpt,
        "balance_behavior": "earned_funds_remain_in_wallet_until_withdrawn",
        "withdrawable_balance": "free_balance_only",
        "held_task_funds_withdrawable": False,
    }
    try:
        signed = sign_evidence_item(item, secret)
    except (TypeError, ValueError):
        return {"status": "HOLD", "reason": "attestation_key_invalid", "evidence_item": None}
    return {
        "status": "VERIFIED",
        "reason": "official_taskmarket_docs_confirm_wallet_balance_accumulation",
        "evidence_item": signed,
    }
