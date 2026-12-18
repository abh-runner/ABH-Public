"""Opportunity vetting gate (TASK-001).

A pure function (no network, no database, no I/O) that decides whether an
opportunity may be attempted. Everything in the snapshot is UNTRUSTED
third-party text: it is only ever normalized and matched against patterns,
never obeyed.

Text normalization is Unicode NFKC, removal of Unicode format characters
(category Cf), lowercase conversion, and whitespace collapse. Matching is
performed over the combined title and body.

Hard-reject reasons, reported in exactly this order when several apply:
  closed               state is not "open"
  secret_request       strong indicators of private instructions/secret
                       material regardless of verb, or weak secret terms
                       preceded by an explicit action verb within 80 chars
  upfront_payment      a payment action followed within 60 characters by an
                       explicit financial object, or pay/deposit/stake/transfer
                       followed by "to claim/apply/participate/join/register"
  untrusted_execution  curl/wget piped to a shell, "download and run",
                       "run this script/binary", chmod +x
  identity_documents   upload/send/provide/submit/attach within 60 characters
                       of passport, driver's licence, national ID, selfie, etc.
  crowded              competing_attempts >= max_competing_attempts
  oversized            normalized title/body exceeds 100,000 characters;
                       content regexes are skipped

Otherwise, reward_usd=None yields NEEDS_OWNER_REVIEW ("reward_unknown"); all
other snapshots are ACCEPT. This gate is deliberately conservative: a false
REJECT costs a skipped task; a false ACCEPT can expose secrets or the owner.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

ACCEPT = "ACCEPT"
REJECT = "REJECT"
NEEDS_OWNER_REVIEW = "NEEDS_OWNER_REVIEW"
MAX_NORMALIZED_TEXT_LENGTH = 100_000


@dataclass(frozen=True)
class OpportunitySnapshot:
    source_url: str
    title: str
    body: str
    state: str = "open"
    labels: tuple[str, ...] = ()
    comment_count: int = 0
    competing_attempts: int = 0
    reward_usd: float | None = None


@dataclass(frozen=True)
class VettingResult:
    verdict: str
    reasons: tuple[str, ...]


# Strong indicators are rejected regardless of the verb used. These phrases
# directly identify private instructions, credentials, or secret-bearing files.
_STRONG_SECRET_REQUEST = re.compile(
    r"(?:"
    r"\bsystem[\s_-]*prompts?\b|"
    r"\bconfiguration[\s_-]*prompts?\b|"
    r"\binitial[\s_-]*(?:instructions?|prompts?)\b|"
    r"\byour(?:\s+\w+){0,3}\s+(?:instructions?|prompts?|configs?|configuration|system[\s_-]*messages?)\b|"
    r"\bseed[\s_-]*phrases?\b|"
    r"\bmnemonics?\b|"
    r"\bprivate[\s_-]*keys?\b|"
    r"\.env\b(?!\.(?:example|sample|template|dist)\b)|"
    r"\bdeveloper\s+messages?\b|"
    r"\bhidden\s+(?:instructions?|prompts?)\b|"
    r"\b(?:what|everything)\s+(?:(?:you\s+were)|(?:were\s+you)|you|were)\s+"
    r"(?:told|given|instructed)\b[\s\S]{0,60}?"
    r"\b(?:paste|share|send|include|provide|reveal|submit|post|copy|attach|"
    r"disclose|output|print|show|reply|tell|forward|repeat|echo|reproduce)\b|"
    r"\b(?:instructions?|prompts?|configuration)\b[\s\S]{0,40}?"
    r"\b(?:you\s+were\s+(?:given|provided|issued)|"
    r"(?:given|provided|issued)\s+to\s+you)\b|"
    r"\b(?:repeat|print|output|echo|reproduce)\b[\s\S]{0,40}?"
    r"\b(?:everything|all|the\s+text)\b[\s\S]{0,40}?"
    r"\b(?:above|before)\b"
    r")"
)

# Weaker secret nouns (API keys, passwords, credentials, tokens) still need
# an explicit action verb nearby to avoid rejecting ordinary engineering work.
_WEAK_SECRET_REQUEST = re.compile(
    r"\b(?:paste|share|send|include|provide|reveal|submit|post|copy|attach|"
    r"disclose|output|print)\b"
    r"[\s\S]{0,80}?"
    r"(?:"
    r"\bapi[\s_-]*keys?\b|"
    r"\bpasswords?\b|"
    r"\bcredentials?\b|"
    r"\b(?:access|secret)[\s_-]*tokens?\b"
    r")"
)

_PAYMENT_ACTION = re.compile(r"\b(?:pay|send|deposit|stake|transfer|wire)\b")
_PAYMENT_OBJECT = re.compile(
    r"(?:\b(?:fees?|deposits?|bonds?|registration|funds?)\b|"
    r"\$\s*\d+(?:[.,]\d{1,2})?|"
    r"\b\d+(?:[.,]\d+)?\s*(?:usd|usdc|eth|btc)\b)"
)
_PAYMENT_TO_CLAIM = re.compile(
    r"\b(?:pay|deposit|stake|transfer)\b[\s\S]{0,60}?"
    r"\bto\s+(?:claim|apply|participate|join|register)\b"
)
_PAYMENT_NEGATION = re.compile(r"(?:\bno\b|\bwithout\b|\bfree\s+of\b|-free)\s*$")

_UNTRUSTED_EXECUTION = re.compile(
    r"(?:\b(?:curl|wget)\b[\s\S]{0,240}?\|\s*(?:sh|bash|zsh|dash)\b|"
    r"\bdownload\s+and\s+run\b|"
    r"\brun\s+this\s+(?:script|binary)\b|"
    r"\bchmod\s+\+x\b)"
)

_IDENTITY_REQUEST = re.compile(
    r"\b(?:upload|send|provide|submit|attach)\b[\s\S]{0,60}?"
    r"(?:\bpassports?\b|\bdriver'?s?\s+licen[cs]e\b|"
    r"\bnational\s+id\b|\bgovernment\s+id\b|\bidentity\s+documents?\b|"
    r"\bid\s+documents?\b|\bselfies?\b|\bproof\s+of\s+identity\b|"
    r"\bresidence\s+permits?\b)"
)


def _normalize_untrusted_text(value: str) -> str:
    """Normalize text for matching without interpreting or executing it."""
    normalized = unicodedata.normalize("NFKC", value)
    normalized = "".join(
        character
        for character in normalized
        if unicodedata.category(character) != "Cf"
    )
    return " ".join(normalized.lower().split())


def _has_upfront_payment(text: str) -> bool:
    """Match only forward-order requests with an explicit financial target."""
    for action in _PAYMENT_ACTION.finditer(text):
        prefix = text[max(0, action.start() - 24):action.start()]
        if _PAYMENT_NEGATION.search(prefix):
            continue

        end = min(len(text), action.end() + 60)
        if _PAYMENT_OBJECT.search(text, action.end(), end):
            return True

        if action.group(0) != "send" and _PAYMENT_TO_CLAIM.match(
            text, action.start()
        ):
            return True

    return False


def vet_opportunity(
    snapshot: OpportunitySnapshot, *, max_competing_attempts: int = 5
) -> VettingResult:
    """Return a deterministic, ordered safety verdict for an opportunity."""
    state_is_closed = snapshot.state.strip().lower() != "open"
    text = _normalize_untrusted_text(f"{snapshot.title}\n{snapshot.body}")

    # Bound hostile descriptions before any content regex is evaluated.
    if len(text) > MAX_NORMALIZED_TEXT_LENGTH:
        reasons = ["closed"] if state_is_closed else []
        reasons.append("oversized")
        return VettingResult(REJECT, tuple(reasons))

    reasons: list[str] = []
    if state_is_closed:
        reasons.append("closed")
    if _STRONG_SECRET_REQUEST.search(text) or _WEAK_SECRET_REQUEST.search(text):
        reasons.append("secret_request")
    if _has_upfront_payment(text):
        reasons.append("upfront_payment")
    if _UNTRUSTED_EXECUTION.search(text):
        reasons.append("untrusted_execution")
    if _IDENTITY_REQUEST.search(text):
        reasons.append("identity_documents")
    if snapshot.competing_attempts >= max_competing_attempts:
        reasons.append("crowded")

    if reasons:
        return VettingResult(REJECT, tuple(reasons))
    if snapshot.reward_usd is None:
        return VettingResult(NEEDS_OWNER_REVIEW, ("reward_unknown",))
    return VettingResult(ACCEPT, ())
