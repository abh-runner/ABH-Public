"""Safe blocker taxonomy and bounded recovery suggestions.

Recovery suggestions never bypass login, identity, CAPTCHA, MFA, permission,
consent, or policy restrictions.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class BlockerDecision:
    code: str
    category: str
    recoverable: bool
    stop_required: bool
    alternatives: tuple[str, ...]


def classify_blocker(text_or_code: str) -> BlockerDecision:
    """Classify a sanitized failure without authorizing restricted workarounds."""
    if not isinstance(text_or_code, str):
        raise TypeError("blocker_input_must_be_string")
    value = text_or_code.casefold()
    hard_stops = {
        "captcha": ("captcha", "human verification", "robot check", "access_challenge", "verify you are human", "cloudflare challenge"),
        "login": ("login", "sign in", "authentication required"),
        "mfa": ("mfa", "two-factor", "verification code"),
        "permission": ("permission denied", "forbidden", "not authorized"),
        "consent": ("consent required", "terms acceptance"),
        "identity": ("kyc", "identity verification", "passport", "government id"),
        "policy": ("policy violation", "terms prohibit", "not permitted"),
        "eligibility": ("not eligible", "country restricted", "region unavailable"),
    }
    for category, markers in hard_stops.items():
        if any(marker in value for marker in markers):
            return BlockerDecision(category, category, False, True, (
                "Record the blocker and stop; ask the owner for legitimate resolution.",
            ))
    recoverable = {
        "network": ("network", "connection reset", "dns", "timeout", "timed out"),
        "rate_limit": ("rate limit", "429", "too many requests"),
        "quota": ("quota", "usage limit", "limit reached"),
        "not_found": ("404", "not found", "page missing"),
        "stale": ("stale", "expired page", "outdated"),
        "empty_results": ("no results", "empty search", "zero matches"),
        "parse": ("parse error", "unexpected format", "selector missing"),
    }
    for category, markers in recoverable.items():
        if any(marker in value for marker in markers):
            alternatives = {
                "network": ("Retry once with backoff; if repeated, switch to a separate source.",),
                "rate_limit": ("Respect retry-after/cooldown; switch to a source with independent terms.",),
                "quota": ("Stop using that provider until its free allowance resets; try another permitted free source.",),
                "not_found": ("Search the site's official index or a newer canonical URL.",),
                "stale": ("Refresh the primary source and re-check its timestamp.",),
                "empty_results": ("Broaden search terms or query another market/source.",),
                "parse": ("Use a simpler public-page extraction strategy; do not inspect hidden APIs.",),
            }[category]
            return BlockerDecision(category, category, True, False, alternatives)
    return BlockerDecision("unknown", "unknown", False, True, (
        "Record the exact sanitized failure and stop for review; do not guess or repeat indefinitely.",
    ))
