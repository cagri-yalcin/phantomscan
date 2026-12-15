# Module: Evidence redaction (R3 - "do not store sensitive data")
# Author: cagri-yalcin
#
# Every evidence string passes through redact() before it is stored in a
# Finding, so reports and the evidence/ folder never contain secrets.

from __future__ import annotations

import re

MAX_EVIDENCE_CHARS = 300
MASK = "[REDACTED]"

# Headers whose values are always secret, regardless of content.
SECRET_HEADERS = frozenset({"authorization", "cookie", "set-cookie", "proxy-authorization", "x-api-key"})

_PATTERNS = [
    # JSON Web Tokens (Juice Shop uses them for sessions)
    (re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"), "[REDACTED-JWT]"),
    # Bearer / Basic credentials
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+"), r"\1 " + MASK),
    # e-mail addresses
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[REDACTED-EMAIL]"),
    # key=value pairs that look like secrets (password=, token=, sid=, ...)
    (
        re.compile(r"(?i)\b(pass(word)?|pwd|token|secret|api[_-]?key|session|sid|auth)=([^;&\s]+)"),
        r"\1=" + MASK,
    ),
]


def redact(text: str, limit: int = MAX_EVIDENCE_CHARS) -> str:
    """Mask known secret patterns and truncate to `limit` characters."""
    if not text:
        return ""
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    text = " ".join(text.split())  # collapse newlines/whitespace
    if len(text) > limit:
        text = text[: limit - 3] + "..."
    return text


def redact_cookie(set_cookie: str) -> str:
    """Keep cookie name and attributes (needed as evidence), drop the value.

    'token=abc123; Path=/; HttpOnly'  ->  'token=[REDACTED]; Path=/; HttpOnly'
    """
    name, sep, rest = set_cookie.partition("=")
    if not sep:
        return redact(set_cookie)
    _value, semi, attrs = rest.partition(";")
    return redact(f"{name.strip()}={MASK}{semi}{attrs}")


def header_evidence(name: str, value: str) -> str:
    """Format one header as evidence, hiding values of secret headers."""
    if name.lower() == "set-cookie":
        return f"{name}: {redact_cookie(value)}"
    if name.lower() in SECRET_HEADERS:
        return f"{name}: {MASK}"
    return f"{name}: {redact(value)}"
