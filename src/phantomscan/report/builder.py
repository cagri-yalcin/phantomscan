# Module: Report data builder (R5)
# Author: cagri-yalcin
#
# Turns a FindingSet into one plain dict. Both the JSON and the HTML output
# are rendered from this same dict, so the two formats can never disagree.

from __future__ import annotations

from phantomscan import __version__
from phantomscan.findings import FindingSet, Severity, Status

SEVERITY_ORDER = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2, Severity.INFO: 3}


def build_report(findings: FindingSet, all_checks, scan_meta: dict) -> dict:
    fails = sorted(findings.by_status(Status.FAIL), key=lambda f: (SEVERITY_ORDER[f.severity], f.check_id))
    inconclusive = sorted(findings.by_status(Status.INCONCLUSIVE), key=lambda f: f.check_id)
    passes = sorted(findings.by_status(Status.PASS), key=lambda f: f.check_id)

    seen_ids = {f.check_id for f in findings}
    not_applicable = [
        {"check_id": c.id, "title": c.title, "reason": c.not_applicable}
        for c in all_checks
        if c.id not in seen_ids
    ]

    return {
        "tool": {"name": "phantomscan", "version": __version__},
        "scan": scan_meta,
        "summary": {
            **findings.summary(),
            "not_applicable": len(not_applicable),
            "checks_total": len(all_checks),
            "fail_by_severity": {
                s.value: sum(1 for f in fails if f.severity is s) for s in SEVERITY_ORDER
            },
        },
        "results": {
            "fail": [f.to_dict() for f in fails],
            "inconclusive": [f.to_dict() for f in inconclusive],
            "pass": [f.to_dict() for f in passes],
            "not_applicable": not_applicable,
        },
        "disclaimer": (
            "Educational lab assessment of a local, intentionally vulnerable application. "
            "Configuration observations are not proof of exploitability."
        ),
    }


def group_by_check(items: list[dict]) -> list[dict]:
    """Merge findings that share check_id and evidence but differ only in URL."""
    groups: dict[tuple, dict] = {}
    for item in items:
        key = (item["check_id"], item["evidence"], item["status"])
        if key not in groups:
            groups[key] = {**item, "urls": []}
        groups[key]["urls"].append(item["url"])
    return list(groups.values())
