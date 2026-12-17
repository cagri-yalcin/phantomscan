# Module: Report data builder (R5)
# Author: cagri-yalcin
#
# Turns a FindingSet into one plain dict. Both the JSON and the HTML output
# are rendered from this same dict, so the two formats can never disagree.

from __future__ import annotations

from phantomscan import __version__
from phantomscan.redact import scrub
from phantomscan.findings import FindingSet, Severity, Status

# Bump when the JSON layout changes. 1.0 = v0.1.0 (implicit),
# 1.1 = explicit not_applicable results, check_set, fail_records/issues,
#       target_version and interruptions in "scan".
SCHEMA_VERSION = "1.1"

SEVERITY_ORDER = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2, Severity.INFO: 3}


def build_report(findings: FindingSet, all_checks, scan_meta: dict) -> dict:
    # Coverage: a known check that produced no result at all did not run (or
    # failed silently). That is reported as INCONCLUSIVE - "we do not know" -
    # and never quietly counted as "not applicable".
    seen_ids = {f.check_id for f in findings}
    not_run = [c.id for c in all_checks if c.id not in seen_ids]
    for check in all_checks:
        if check.id in not_run:
            findings.add(check.inconclusive(scan_meta.get("target", ""), "check did not run or produced no result"))

    fails = sorted(findings.by_status(Status.FAIL), key=lambda f: (SEVERITY_ORDER[f.severity], f.check_id))
    inconclusive = sorted(findings.by_status(Status.INCONCLUSIVE), key=lambda f: f.check_id)
    passes = sorted(findings.by_status(Status.PASS), key=lambda f: f.check_id)
    not_applicable = sorted(findings.by_status(Status.NOT_APPLICABLE), key=lambda f: (f.check_id, f.url))

    counts = findings.summary()
    return scrub({
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "phantomscan", "version": __version__},
        "scan": scan_meta,
        "check_set": [{"check_id": c.id, "title": c.title} for c in all_checks],
        "summary": {
            **counts,
            # A "record" is one (check, URL) result; an "issue" is one distinct
            # failing check. Juice Shop 20.5.0: 6 records, 5 issues (the CORS
            # wildcard is seen on two URLs).
            "fail_records": counts["fail"],
            "fail_issues": len({f.check_id for f in fails}),
            "not_run": len(not_run),
            "checks_total": len(all_checks),
            "fail_by_severity": {
                s.value: sum(1 for f in fails if f.severity is s) for s in SEVERITY_ORDER
            },
        },
        "results": {
            "fail": [f.to_dict() for f in fails],
            "inconclusive": [f.to_dict() for f in inconclusive],
            "pass": [f.to_dict() for f in passes],
            "not_applicable": [{**f.to_dict(), "reason": f.evidence} for f in not_applicable],
        },
        "disclaimer": (
            "Educational lab assessment of a local, intentionally vulnerable application. "
            "Configuration observations are not proof of exploitability."
        ),
    })


def group_by_check(items: list[dict]) -> list[dict]:
    """Merge findings that share check_id and evidence but differ only in URL."""
    groups: dict[tuple, dict] = {}
    for item in items:
        key = (item["check_id"], item["evidence"], item["status"])
        if key not in groups:
            groups[key] = {**item, "urls": []}
        groups[key]["urls"].append(item["url"])
    return list(groups.values())
