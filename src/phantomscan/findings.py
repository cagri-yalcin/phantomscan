# Module: Finding data model (R3)
# Author: cagri-yalcin
#
# One Finding = the result of one check against one URL.
# Status is four-valued on purpose (R5):
#   PASS            - the check ran and the control is in place
#   FAIL            - the check ran and the control is missing / weak
#   INCONCLUSIVE    - the check could not be evaluated (timeout, error, no data)
#   NOT_APPLICABLE  - the check ran and decided it does not apply to this
#                     response (e.g. an HTML-only header on a JSON response).
# NOT_APPLICABLE is only ever produced explicitly by a check. A check that did
# not run, crashed or returned nothing is INCONCLUSIVE, never "not applicable".
# Severity says how much a FAIL matters; confidence says how sure we are.

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum

from phantomscan.redact import mask, redact, redact_url


class Status(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    INCONCLUSIVE = "inconclusive"
    NOT_APPLICABLE = "not_applicable"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Confidence(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Finding:
    check_id: str  # stable ID, e.g. "PS-HDR-001"
    title: str
    status: Status
    url: str
    evidence: str  # short, redacted summary of what was observed
    rationale: str  # why this matters (or why it does not)
    remediation: str  # how to fix; empty for PASS
    severity: Severity = Severity.INFO
    confidence: Confidence = Confidence.HIGH
    timestamp: str = field(default_factory=utc_now)
    references: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.check_id or not self.title:
            raise ValueError("check_id and title are required")
        self.status = Status(self.status)
        self.severity = Severity(self.severity)
        self.confidence = Confidence(self.confidence)
        self.evidence = redact(self.evidence)  # sensitive data never stored
        self.url = redact_url(self.url)  # no credentials / tokens in URLs either
        self.rationale = mask(self.rationale)
        self.remediation = mask(self.remediation)
        if self.status is not Status.FAIL:
            self.severity = Severity.INFO  # only failures carry risk

    @property
    def fingerprint(self) -> str:
        """Identity used for de-duplication: same check + same URL + same evidence."""
        raw = f"{self.check_id}|{self.url}|{self.evidence}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_dict(self) -> dict:
        data = asdict(self)
        data["status"] = self.status.value
        data["severity"] = self.severity.value
        data["confidence"] = self.confidence.value
        data["fingerprint"] = self.fingerprint
        return data


class FindingSet:
    """Ordered collection that silently drops duplicate findings."""

    def __init__(self) -> None:
        self._items: dict[str, Finding] = {}
        self.duplicates_dropped = 0
        # Facts observed during the scan that are not findings (e.g. target version).
        self.observed: dict[str, str] = {}

    def add(self, finding: Finding) -> bool:
        key = finding.fingerprint
        if key in self._items:
            self.duplicates_dropped += 1
            return False
        self._items[key] = finding
        return True

    def extend(self, findings) -> None:
        for f in findings:
            self.add(f)

    def __iter__(self):
        return iter(self._items.values())

    def __len__(self) -> int:
        return len(self._items)

    def by_status(self, status: Status) -> list[Finding]:
        return [f for f in self if f.status is status]

    def summary(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Status}
        for f in self:
            counts[f.status.value] += 1
        counts["duplicates_dropped"] = self.duplicates_dropped
        return counts
