# Module: SARIF 2.1.0 export
# Author: cagri-yalcin
#
# SARIF is the standard format that GitHub code scanning, Azure DevOps and
# many SIEM / ticketing tools import. Only FAIL results become SARIF results;
# PASS and INCONCLUSIVE stay in the JSON/HTML reports, where their meaning is
# explained. The export is built from the same report dict as JSON and HTML,
# so the three formats can never disagree.

from __future__ import annotations

import json
from pathlib import Path

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/cagri-yalcin/phantomscan"

# SARIF levels: error / warning / note / none
LEVELS = {"high": "error", "medium": "warning", "low": "note", "info": "note"}
# GitHub uses this property (0.0-10.0) to rank security alerts.
SECURITY_SEVERITY = {"high": "7.5", "medium": "5.0", "low": "3.0", "info": "1.0"}


def to_sarif(report: dict) -> dict:
    fails = report["results"]["fail"]

    rules: dict[str, dict] = {}
    for f in fails:
        rules.setdefault(f["check_id"], {
            "id": f["check_id"],
            "name": f["check_id"].replace("-", ""),
            "shortDescription": {"text": f["title"]},
            "fullDescription": {"text": f["rationale"]},
            "help": {"text": f["remediation"] or f["title"]},
            "helpUri": (f.get("references") or [INFO_URI])[0],
            "properties": {
                "tags": ["security", "configuration"],
                "security-severity": SECURITY_SEVERITY[f["severity"]],
            },
        })
    rule_ids = list(rules)

    results = []
    for f in fails:
        results.append({
            "ruleId": f["check_id"],
            "ruleIndex": rule_ids.index(f["check_id"]),
            "level": LEVELS[f["severity"]],
            "message": {"text": f"{f['title']}: {f['evidence']}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["url"]}}}],
            "partialFingerprints": {"phantomscan/v1": f["fingerprint"]},
            "properties": {"confidence": f["confidence"], "timestamp": f["timestamp"]},
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "PhantomScan",
                "version": report["tool"]["version"],
                "informationUri": INFO_URI,
                "rules": list(rules.values()),
            }},
            "invocations": [{
                "executionSuccessful": True,
                "startTimeUtc": report["scan"].get("started"),
                "endTimeUtc": report["scan"].get("finished"),
            }],
            "properties": {"target": report["scan"].get("target"),
                           "summary": report["summary"]},
            "results": results,
        }],
    }


def write_sarif(report: dict, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(to_sarif(report), indent=2, ensure_ascii=False), encoding="utf-8")
    return path
