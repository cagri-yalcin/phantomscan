import json

from phantomscan.checks.base import CheckInfo
from phantomscan.findings import FindingSet, Severity, Status
from phantomscan.report.builder import build_report, group_by_check
from phantomscan.report.writers import render_html, write_html, write_json

META = {"target": "http://127.0.0.1:3000", "started": "s", "finished": "f",
        "requests_used": 3, "budget": 50, "timeout_s": 5.0}

A = CheckInfo("PS-A", "Check A")
B = CheckInfo("PS-B", "Check B")
C = CheckInfo("PS-C", "Check C", not_applicable="no cookies seen")


def fset(*items):
    fs = FindingSet()
    fs.extend(items)
    return fs


def f(check, status, url="http://127.0.0.1:3000/", sev=Severity.LOW, ev="e"):
    return check.finding(status, url, evidence=ev, rationale="r", remediation="x", severity=sev)


def test_statuses_kept_separate_and_na_listed():
    report = build_report(fset(f(A, Status.FAIL), f(B, Status.PASS)), [A, B, C], META)
    res = report["results"]
    assert [x["check_id"] for x in res["fail"]] == ["PS-A"]
    assert [x["check_id"] for x in res["pass"]] == ["PS-B"]
    assert res["inconclusive"] == []
    assert res["not_applicable"] == [{"check_id": "PS-C", "title": "Check C", "reason": "no cookies seen"}]
    assert report["summary"]["checks_total"] == 3


def test_fails_sorted_by_severity():
    report = build_report(fset(
        f(A, Status.FAIL, sev=Severity.LOW),
        f(B, Status.FAIL, sev=Severity.HIGH),
    ), [A, B], META)
    assert [x["severity"] for x in report["results"]["fail"]] == ["high", "low"]
    assert report["summary"]["fail_by_severity"]["high"] == 1


def test_json_round_trip(tmp_path):
    report = build_report(fset(f(A, Status.FAIL)), [A], META)
    path = write_json(report, tmp_path / "out" / "report.json")
    assert json.loads(path.read_text(encoding="utf-8"))["summary"]["fail"] == 1


def test_html_written_and_sections_present(tmp_path):
    report = build_report(fset(f(A, Status.FAIL), f(B, Status.INCONCLUSIVE)), [A, B, C], META)
    html = write_html(report, tmp_path / "report.html").read_text(encoding="utf-8")
    for section in ("Failed checks", "Inconclusive checks", "Passed checks", "Not applicable"):
        assert section in html


def test_html_escapes_server_controlled_values():
    # A hostile server could put markup in a header; it must not run in our report.
    evil = f(A, Status.FAIL, ev='Server: <script>alert(1)</script>')
    html = render_html(build_report(fset(evil), [A], META))
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;" in html


def test_same_issue_on_two_urls_grouped():
    items = build_report(fset(
        f(A, Status.FAIL, url="http://127.0.0.1:3000/"),
        f(A, Status.FAIL, url="http://127.0.0.1:3000/api"),
    ), [A], META)["results"]["fail"]
    groups = group_by_check(items)
    assert len(groups) == 1 and len(groups[0]["urls"]) == 2


def test_empty_scan_renders():
    html = render_html(build_report(FindingSet(), [A], META))
    assert "None." in html
