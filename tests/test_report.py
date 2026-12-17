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
    na = C.not_applicable_finding("http://127.0.0.1:3000/")
    report = build_report(fset(f(A, Status.FAIL), f(B, Status.PASS), na), [A, B, C], META)
    res = report["results"]
    assert [x["check_id"] for x in res["fail"]] == ["PS-A"]
    assert [x["check_id"] for x in res["pass"]] == ["PS-B"]
    assert res["inconclusive"] == []
    [entry] = res["not_applicable"]
    assert (entry["check_id"], entry["status"], entry["reason"]) == ("PS-C", "not_applicable", "no cookies seen")
    assert report["summary"]["checks_total"] == 3
    assert report["summary"]["not_applicable"] == 1 and report["summary"]["not_run"] == 0


def test_check_without_result_is_inconclusive_not_na():
    # Feedback 03: "no result" must never be silently reported as "not applicable".
    report = build_report(fset(f(A, Status.FAIL)), [A, B], META)
    res = report["results"]
    assert res["not_applicable"] == []
    [gap] = res["inconclusive"]
    assert gap["check_id"] == "PS-B" and "did not run" in gap["evidence"]
    assert report["summary"]["not_run"] == 1


def test_four_states_are_counted_separately():
    na = C.not_applicable_finding("http://127.0.0.1:3000/x")
    report = build_report(fset(f(A, Status.FAIL), f(B, Status.INCONCLUSIVE), na,
                               f(A, Status.PASS, url="http://127.0.0.1:3000/y")), [A, B, C], META)
    s = report["summary"]
    assert (s["fail"], s["pass"], s["inconclusive"], s["not_applicable"]) == (1, 1, 1, 1)


def test_records_and_distinct_issues_are_separated():
    report = build_report(fset(f(A, Status.FAIL, url="http://127.0.0.1:3000/1"),
                               f(A, Status.FAIL, url="http://127.0.0.1:3000/2"),
                               f(B, Status.FAIL)), [A, B], META)
    assert report["summary"]["fail_records"] == 3
    assert report["summary"]["fail_issues"] == 2


def test_schema_version_and_check_set_recorded():
    report = build_report(fset(f(A, Status.PASS)), [A, B], META)
    assert report["schema_version"] == "1.1"
    assert [c["check_id"] for c in report["check_set"]] == ["PS-A", "PS-B"]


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
