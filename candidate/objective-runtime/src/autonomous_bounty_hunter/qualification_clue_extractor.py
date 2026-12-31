"""Extract candidate qualification clues from public source text.

This is deliberately a clue extractor, not a verifier: every finding is UNVERIFIED
and must be confirmed against primary-source terms before it can pass a gate.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

MAX_TEXT = 20_000
MAX_FINDINGS = 20

_PATTERNS: dict[str, tuple[str, ...]] = {
    "country_restriction": (
        r"(?i)(?:only available in|available only to|residents of|not available in|"
        r"restricted to|eligible countries|countries supported)[^.!?\n]{0,180}",
    ),
    "age_requirement": (
        r"(?i)(?:must be at least|minimum age|18 years old|age of 18|aged 18\+)[^.!?\n]{0,100}",
    ),
    "kyc_identity": (
        r"(?i)(?:identity verification|verify your identity|KYC|proof of identity|"
        r"government[- ]issued ID)[^.!?\n]{0,160}",
    ),
    "cashout_minimum": (
        r"(?i)(?:minimum withdrawal|minimum payout|withdrawal threshold|cash out at least|"
        r"minimum cashout)[^.!?\n]{0,140}",
    ),
    "payout_method": (
        r"(?i)(?:PayPal|Payoneer|bank transfer|crypto(?:currency)?|USDC|USDT|"
        r"Bitcoin|wallet|gift card)[^.!?\n]{0,100}",
    ),
    "fees": (
        r"(?i)(?:withdrawal fee|transaction fee|processing fee|conversion fee|"
        r"network fee|fee of)[^.!?\n]{0,140}",
    ),
    "task_type": (
        r"(?i)(?:surveys|microtasks|data annotation|AI training|testing|transcription|"
        r"translation|research tasks|labeling)[^.!?\n]{0,140}",
    ),
    "availability_or_open": (
        r"(?i)(?:open tasks|available projects|currently hiring|accepting workers|"
        r"tasks available|project availability)[^.!?\n]{0,140}",
    ),
}


def extract_qualification_clues(*, source_url: str, text: str,
                               observed_at: datetime | None = None) -> dict[str, Any]:
    """Return bounded snippets with provenance; never upgrades them to verified facts."""
    if not isinstance(source_url, str) or not source_url.startswith("https://"):
        raise ValueError("source_url_must_be_https")
    if not isinstance(text, str):
        raise TypeError("source_text_must_be_string")
    if observed_at is None:
        observed_at = datetime.now(timezone.utc)
    if observed_at.tzinfo is None or observed_at.utcoffset() is None:
        raise ValueError("observed_at_must_be_timezone_aware")

    bounded = text[:MAX_TEXT]
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for category, patterns in _PATTERNS.items():
        for pattern in patterns:
            for match in re.finditer(pattern, bounded):
                excerpt = " ".join(match.group(0).split())[:240]
                key = (category, excerpt.casefold())
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "category": category,
                    "excerpt": excerpt,
                    "source_url": source_url,
                    "observed_at": observed_at.astimezone(timezone.utc).isoformat(),
                    "status": "UNVERIFIED",
                    "confidence": "LOW",
                    "requires_primary_source_review": True,
                })
                if len(findings) >= MAX_FINDINGS:
                    break
            if len(findings) >= MAX_FINDINGS:
                break
        if len(findings) >= MAX_FINDINGS:
            break

    categories = {finding["category"] for finding in findings}
    return {
        "source_url": source_url,
        "observed_at": observed_at.astimezone(timezone.utc).isoformat(),
        "text_truncated": len(text) > MAX_TEXT,
        "findings": findings,
        "coverage": {
            category: ("CLUES_FOUND_UNVERIFIED" if category in categories else "UNKNOWN")
            for category in _PATTERNS
        },
        "qualification_ready": False,
        "note": "Text matches are clues only; no eligibility, payout, or economics gate is passed.",
    }
