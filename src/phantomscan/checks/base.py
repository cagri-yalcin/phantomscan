# Module: Check helpers (R2)
# Author: cagri-yalcin

from __future__ import annotations

import re
from dataclasses import dataclass, field

from phantomscan.findings import Confidence, Finding, Severity, Status
from phantomscan.http_client import FetchResult


@dataclass(frozen=True)
class CheckInfo:
    id: str
    title: str
    references: list[str] = field(default_factory=list)
    # Default reason used when the check explicitly decides it does not apply.
    not_applicable: str = "No applicable response was observed."

    def finding(
        self,
        status: Status,
        url: str,
        evidence: str,
        rationale: str,
        remediation: str = "",
        severity: Severity = Severity.INFO,
        confidence: Confidence = Confidence.HIGH,
        title: str | None = None,
    ) -> Finding:
        return Finding(
            check_id=self.id,
            title=title or self.title,
            status=status,
            url=url,
            evidence=evidence,
            rationale=rationale,
            remediation=remediation,
            severity=severity,
            confidence=confidence,
            references=list(self.references),
        )

    def not_applicable_finding(self, url: str, reason: str | None = None) -> Finding:
        return self.finding(
            Status.NOT_APPLICABLE,
            url,
            evidence=reason or self.not_applicable,
            rationale="The check ran, but it does not apply to this response, so nothing is judged.",
        )

    def inconclusive(self, url: str, reason: str) -> Finding:
        return self.finding(
            Status.INCONCLUSIVE,
            url,
            evidence=reason,
            rationale="The check could not be evaluated, so no conclusion is drawn.",
            confidence=Confidence.LOW,
        )


def is_html(result: FetchResult) -> bool:
    return "text/html" in result.headers.get("Content-Type", "").lower()


def is_https(result: FetchResult) -> bool:
    return result.final_url.lower().startswith("https://")


def parse_csp(value: str) -> dict[str, list[str]]:
    """'default-src 'self'; script-src a b' -> {'default-src': ["'self'"], ...}"""
    directives: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.strip().split()
        if tokens:
            directives.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return directives


# requests joins repeated Set-Cookie headers with ", " - but Expires dates also
# contain commas, so split only where a new "name=" follows.
_COOKIE_SPLIT = re.compile(r",\s*(?=[^;,=\s]+=)")


def split_set_cookie(value: str) -> list[str]:
    return [c.strip() for c in _COOKIE_SPLIT.split(value) if c.strip()]
