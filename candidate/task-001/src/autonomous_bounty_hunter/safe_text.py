"""Safe rendering and conservative secret redaction for untrusted evidence strings."""
from __future__ import annotations

import re

_SECRET_ASSIGNMENT = re.compile(r"(?i)\b(api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret|password)\s*[:=]\s*([^\s,;]+)")
_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
_GH_TOKEN = re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")
_SK_TOKEN = re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_PRIVATE_KEY = re.compile(r"(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
_GH_PAT = re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")
_GOOGLE_KEY = re.compile(r"\bAIza[A-Za-z0-9_-]{20,}\b")
_SLACK_TOKEN = re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")
_AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_EMAIL = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
_PHONE = re.compile(r"(?<![\w])(?:\+?\d[\s().-]?){9,14}\d(?![\w])")


def sanitize_evidence(value: str, *, limit: int = 1000) -> str:
    """Redact obvious credentials and strip unsafe controls before handling text."""
    if not isinstance(value, str):
        raise TypeError("evidence must be text")
    value = _CONTROL.sub("", value)
    value = _PRIVATE_KEY.sub("[REDACTED_PRIVATE_KEY]", value)
    value = _SECRET_ASSIGNMENT.sub(r"\1=[REDACTED]", value)
    value = _BEARER.sub("Bearer [REDACTED]", value)
    value = _GH_TOKEN.sub("[REDACTED_GITHUB_TOKEN]", value)
    value = _GH_PAT.sub("[REDACTED_GITHUB_TOKEN]", value)
    value = _SK_TOKEN.sub("[REDACTED_API_TOKEN]", value)
    value = _GOOGLE_KEY.sub("[REDACTED_API_TOKEN]", value)
    value = _SLACK_TOKEN.sub("[REDACTED_API_TOKEN]", value)
    value = _AWS_KEY.sub("[REDACTED_AWS_KEY]", value)
    value = _EMAIL.sub("[REDACTED_EMAIL]", value)
    value = _IPV4.sub("[REDACTED_IP]", value)
    value = _PHONE.sub("[REDACTED_PHONE]", value)
    return value[:limit].strip()

def markdown_escape(value: str) -> str:
    """Escape Markdown punctuation so untrusted fields remain inert text."""
    return re.sub(r"([\\`*_{}\[\]()#+\-.!|>])", r"\\\1", value)
