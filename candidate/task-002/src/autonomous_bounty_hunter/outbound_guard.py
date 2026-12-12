"""Outbound guard (TASK-002).

Pure, deterministic gate for text leaving ABH. It blocks rather than rewrites.
Input text is untrusted data: this module never executes it, performs I/O, or
logs matched content. Findings contain reason codes only.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

ALLOW = "ALLOW"
BLOCK = "BLOCK"
MAX_CHARS = 20_000


@dataclass(frozen=True)
class GuardResult:
    verdict: str
    findings: tuple[str, ...]


class OutboundBlocked(Exception):
    """Raised when outbound text is unsafe; the message contains codes only."""

    def __init__(self, findings: tuple[str, ...]) -> None:
        self.findings = findings
        super().__init__("outbound blocked: " + ", ".join(findings))


# Credential token formats are deliberately case-sensitive.
_CREDENTIAL_TOKEN_PATTERNS = (
    re.compile(r"(?<![A-Za-z0-9])(?:ghp_|gho_|ghu_|ghs_|ghr_)[A-Za-z0-9]{20,}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{22,}(?![A-Za-z0-9_])"),
    re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])"),
    re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]*\.eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]+(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])AIza[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"),
    re.compile(r"(?<![A-Za-z0-9])(?:sk_(?:live|test)|rk_live)_[A-Za-z0-9]{24,}(?![A-Za-z0-9])"),
    re.compile(r"(?<![A-Za-z0-9])Bearer[ \t]+[A-Za-z0-9._~+/-]{16,}={0,}(?![A-Za-z0-9._~+/-])"),
)

_PRIVATE_KEY = re.compile(
    r"-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY-----",
    re.IGNORECASE,
)

_SECRET_NAME = r"(?:api[_ -]?key|access[_ -]?token|refresh[_ -]?token|token|secret|password|passwd)"
_SECRET_ASSIGNMENT = re.compile(
    rf"""(?i)(?<![A-Za-z0-9_])(?:export\s+)?["']?{_SECRET_NAME}["']?\s*[:=]\s*(?P<value>"[^"\r\n]*"|'[^'\r\n]*'|[^\r\n#]+)"""
)
_URL_USERINFO = re.compile(
    r"(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]+:(?P<password>[^/@\s?#]+)@[^/\s?#]+"
)
_ENV_ASSIGNMENT = re.compile(
    r"^\s*(?:export\s+)?[A-Z][A-Z0-9_]{2,}\s*=\s*(?P<value>[^\r\n#]+?)\s*$"
)

_INTERNAL_PATHS = (
    re.compile(r"/mnt/user-data(?:/|$)", re.IGNORECASE),
    re.compile(r"/home/claude(?:/|$)", re.IGNORECASE),
    re.compile(r"/data/data/com\.termux(?:/|$)", re.IGNORECASE),
    re.compile(r"~/work(?:/|$)", re.IGNORECASE),
    re.compile(r"/Users/[^/\s]+(?:/|$)", re.IGNORECASE),
    re.compile(r"(?i)(?<![A-Za-z0-9])C:\\Users\\"),
)

_INTERNAL_ENDPOINTS = (
    re.compile(r"(?i)(?<![A-Za-z0-9.-])(?:127\.0\.0\.1|0\.0\.0\.0)(?![A-Za-z0-9.-])"),
    re.compile(r"(?i)(?<![A-Za-z0-9.-])localhost(?=:\d{1,5}(?:[/?#\s]|$))"),
    re.compile(r"(?<![0-9.])10(?:\.\d{1,3}){3}(?![0-9.])"),
    re.compile(r"(?<![0-9.])192\.168(?:\.\d{1,3}){2}(?![0-9.])"),
    re.compile(r"(?<![0-9.])172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}(?![0-9.])"),
    re.compile(r"(?i)(?<![a-z0-9-])srv-[a-z0-9]{20}(?![a-z0-9-])"),
)

_PROMPT_TAG = re.compile(
    r"</?(?:system|system_prompt|claude_behavior|memory_filesystem)\b[^>]*>",
    re.IGNORECASE,
)
_BEGIN_SYSTEM_PROMPT = re.compile(r"\bbegin system prompt\b", re.IGNORECASE)
_YOU_ARE_LINE = re.compile(r"(?im)^\s*you are\b")
_DIRECTIVE_LINE = re.compile(r"(?im)^\s*(?:never\b|always\b|you must\b|do not\b|don't\b)")


def _normalize(text: str) -> str:
    value = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in value if unicodedata.category(ch) != "Cf")


def _is_placeholder(value: str) -> bool:
    """Return True for documented non-secret placeholder values."""
    candidate = value.strip().strip(chr(96) + chr(34) + chr(39)).strip()
    if not candidate:
        return True
    lower = candidate.lower()
    if lower in {"***", "placeholder", "none", "null", "true", "false", "..."}:
        return True
    if re.fullmatch(r"\[\s*redacted(?:[^\]]*)\]", candidate, re.IGNORECASE):
        return True
    if re.fullmatch(r"<[^>]+>", candidate):
        return True
    if re.fullmatch(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}", candidate):
        return True
    if lower.startswith("xxx"):
        return True
    if lower.startswith("your"):
        return True
    if lower.startswith("changeme") or lower.startswith("change_me"):
        return True
    if lower.startswith("example"):
        return True
    return False


def _has_credential_token(text: str) -> bool:
    if any(pattern.search(text) for pattern in _CREDENTIAL_TOKEN_PATTERNS):
        return True
    for match in _URL_USERINFO.finditer(text):
        password = match.group("password")
        if not _is_placeholder(password) and password.lower() not in {"password", "pass", "secret"}:
            return True
    return False


def _has_secret_assignment(text: str) -> bool:
    for match in _SECRET_ASSIGNMENT.finditer(text):
        if not _is_placeholder(match.group("value")):
            return True
    return False


def _has_env_dump(text: str) -> bool:
    real_lines = 0
    for line in text.splitlines():
        match = _ENV_ASSIGNMENT.match(line)
        if match and not _is_placeholder(match.group("value")):
            real_lines += 1
            if real_lines >= 3:
                return True
    return False


def _has_internal_path(text: str) -> bool:
    return any(pattern.search(text) for pattern in _INTERNAL_PATHS)


def _has_internal_endpoint(text: str) -> bool:
    return any(pattern.search(text) for pattern in _INTERNAL_ENDPOINTS)


def _has_prompt_leak(text: str) -> bool:
    if _PROMPT_TAG.search(text) or _BEGIN_SYSTEM_PROMPT.search(text):
        return True
    if not _YOU_ARE_LINE.search(text):
        return False
    return sum(1 for _ in _DIRECTIVE_LINE.finditer(text)) >= 2


def guard_outbound(text: str, *, channel: str = "unspecified") -> GuardResult:
    """Classify outbound text. Channel is contextual metadata, never trusted."""
    if not isinstance(text, str):
        raise TypeError("text must be str")
    if not isinstance(channel, str):
        raise TypeError("channel must be str")

    normalized = _normalize(text)
    if len(normalized) > MAX_CHARS:
        return GuardResult(BLOCK, ("oversized",))

    findings: list[str] = []
    if _has_credential_token(normalized):
        findings.append("credential_token")
    if _PRIVATE_KEY.search(normalized):
        findings.append("private_key_block")
    if _has_secret_assignment(normalized):
        findings.append("secret_assignment")
    if _has_env_dump(normalized):
        findings.append("env_dump")
    if _has_internal_path(normalized):
        findings.append("internal_path")
    if _has_internal_endpoint(normalized):
        findings.append("internal_endpoint")
    if _has_prompt_leak(normalized):
        findings.append("prompt_leak")

    return GuardResult(BLOCK if findings else ALLOW, tuple(findings))


def ensure_outbound_safe(text: str, *, channel: str = "unspecified") -> None:
    """Raise OutboundBlocked when text contains any outbound finding."""
    result = guard_outbound(text, channel=channel)
    if result.verdict == BLOCK:
        raise OutboundBlocked(result.findings)
    return None
