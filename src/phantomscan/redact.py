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
    # credentials embedded in a URL: scheme://user:pass@host -> scheme://[REDACTED]@host
    (re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/@\s]+@"), r"\1" + MASK + "@"),
    # key=value pairs that look like secrets (password=, token=, access_token=, sid=, ...)
    # also used for URL query strings, so ?access_token=... is masked too.
    (
        re.compile(r"(?i)\b([\w-]*(?:pass(?:word)?|pwd|token|secret|api[_-]?key|session|sid|auth))=([^;&\s\"'<>]+)"),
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


def mask(text: str) -> str:
    """Mask secret patterns but keep length and layout (for URLs, errors, prose)."""
    if not text:
        return text or ""
    for pattern, replacement in _PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def redact_url(url: str) -> str:
    """Remove user-info and secret query/fragment values from a URL.

    'http://admin:pw@127.0.0.1:3000/x?token=abc&q=1' ->
    'http://[REDACTED]@127.0.0.1:3000/x?token=[REDACTED]&q=1'
    """
    return mask(url)


def scrub(value):
    """Recursively mask every string inside a report-like structure.

    This is the last line of defence (feedback item 05): even if a field was
    built without going through redact(), nothing secret-looking leaves the
    tool in JSON, HTML, SARIF, diff or console output.
    """
    if isinstance(value, str):
        return mask(value)
    if isinstance(value, dict):
        return {k: scrub(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(v) for v in value]
    return value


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
