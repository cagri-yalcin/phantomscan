"""SARIF 2.1.0 export."""

import json
from pathlib import Path

from phantomscan.report.sarif import LEVELS, to_sarif

ROOT = Path(__file__).resolve().parent.parent
REAL = json.loads((ROOT / "evidence" / "scan_report.json").read_text(encoding="utf-8"))


def test_structure_follows_sarif_2_1_0():
    s = to_sarif(REAL)
    assert s["version"] == "2.1.0" and s["$schema"].endswith("sarif-2.1.0.json")
    run = s["runs"][0]
    assert run["tool"]["driver"]["name"] == "PhantomScan"
    assert run["properties"]["target"] == "http://127.0.0.1:3000"


def test_only_failures_become_results():
    run = to_sarif(REAL)["runs"][0]
    assert len(run["results"]) == len(REAL["results"]["fail"]) == 6
    ids = {r["ruleId"] for r in run["results"]}
    assert ids == {"PS-HDR-001", "PS-HDR-005", "PS-HDR-006", "PS-CORS-001", "PS-ERR-001"}


def test_rules_are_unique_and_indexed():
    run = to_sarif(REAL)["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert len({r["id"] for r in rules}) == len(rules) == 5
    for res in run["results"]:
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]


def test_levels_and_security_severity():
    run = to_sarif(REAL)["runs"][0]
    by_id = {r["ruleId"]: r for r in run["results"]}
    assert by_id["PS-ERR-001"]["level"] == LEVELS["medium"] == "warning"
    assert by_id["PS-HDR-005"]["level"] == "note"
    rule = next(r for r in run["tool"]["driver"]["rules"] if r["id"] == "PS-ERR-001")
    assert float(rule["properties"]["security-severity"]) == 5.0


def test_locations_and_fingerprints():
    for res in to_sarif(REAL)["runs"][0]["results"]:
        uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert uri.startswith("http://127.0.0.1:3000/")
        assert len(res["partialFingerprints"]["phantomscan/v1"]) == 16


def test_empty_report_is_valid():
    empty = {**REAL, "results": {"fail": [], "pass": [], "inconclusive": [], "not_applicable": []}}
    run = to_sarif(empty)["runs"][0]
    assert run["results"] == [] and run["tool"]["driver"]["rules"] == []


def test_json_serialisable_and_redacted_evidence_kept():
    text = json.dumps(to_sarif(REAL))
    assert "node_modules" in text            # evidence is carried over (already redacted)
    assert "eyJ" not in text                  # no JWTs


def test_cli_writes_sarif_and_seals_it(tmp_path, capsys):
    from test_diff import JUICE, STACK, scan
    report = scan(tmp_path, "s", 3000, JUICE, STACK)
    out = report.parent
    sarif = json.loads((out / "report.sarif").read_text(encoding="utf-8"))
    assert sarif["runs"][0]["results"]
    assert "report.sarif" in (out / "SHA256SUMS").read_text(encoding="utf-8")
