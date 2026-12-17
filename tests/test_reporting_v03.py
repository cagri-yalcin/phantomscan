"""Mentor feedback 03 / 04 / 05 / 06: four states, interruptions, secret
redaction across every output, and consistent report metadata."""

from __future__ import annotations

import json
from urllib.parse import urlsplit

import requests

from phantomscan.checks.base import CheckInfo
from phantomscan.cli import EXIT_OK, main
from phantomscan.diff import diff_reports
from phantomscan.findings import FindingSet, Status
from phantomscan.http_client import MAX_BODY_BYTES, SafeClient
from phantomscan.redact import redact_url, scrub
from phantomscan.report.builder import build_report
from phantomscan.scanner import parse_target_version, run_scan
from phantomscan.scope import Scope

from fakes import FakeResponse

# Synthetic secrets - never real values. Each must vanish from every output.
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJwaGFudG9tIn0.c2lnbmF0dXJlLXRlc3Q"
SECRETS = (
    JWT,
    "hunter2-SYNTHETIC",
    "admin@juice-sh.op",
    "tok-SYNTHETIC-123",
    "s3cr3t-userinfo",
)


class SecretSession:
    """A hostile fake server that leaks synthetic secrets everywhere it can."""

    def __init__(self):
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url))
        path = urlsplit(url).path
        if path == "/rest/phantomscan-nonexistent-probe":
            body = (f"Error: login failed for admin@juice-sh.op password=hunter2-SYNTHETIC\n"
                    f"    at Layer.handle (/juice-shop/node_modules/express/lib/router/layer.js:95:5)\n"
                    f"Authorization: Bearer {JWT}").encode()
            return FakeResponse(500, {"Content-Type": "text/html"}, body)
        if path.startswith("/rest/"):
            return FakeResponse(200, {"Content-Type": "application/json",
                                      "Access-Control-Allow-Origin": "*"}, b'{"version":"20.5.0"}')
        return FakeResponse(200, {
            "Content-Type": "text/html",
            "Set-Cookie": f"token={JWT}; Path=/",
            "X-Powered-By": "Express access_token=tok-SYNTHETIC-123",
        }, b"<html></html>")


def _client(session, port=3000, **kw):
    return SafeClient(Scope.from_target(f"http://127.0.0.1:{port}", lab=port != 3000),
                      session=session, delay=0, **kw)


# --- 05: redaction -----------------------------------------------------------

def test_redact_url_strips_userinfo_and_secret_query_values():
    url = "http://admin:s3cr3t-userinfo@127.0.0.1:3000/x?access_token=tok-SYNTHETIC-123&q=juice#sid=abc"
    out = redact_url(url)
    assert "s3cr3t-userinfo" not in out and "tok-SYNTHETIC-123" not in out and "sid=abc" not in out
    assert out.startswith("http://[REDACTED]@127.0.0.1:3000/x?") and "q=juice" in out


def test_scrub_is_recursive_and_keeps_structure():
    data = {"a": [f"Bearer {JWT}", {"b": "password=hunter2-SYNTHETIC"}], "n": 3, "none": None}
    out = scrub(data)
    assert out["n"] == 3 and out["none"] is None
    assert JWT not in json.dumps(out) and "hunter2" not in json.dumps(out)


def test_finding_url_is_redacted_at_creation():
    info = CheckInfo("PS-X", "x")
    f = info.finding(Status.PASS, "http://u:s3cr3t-userinfo@127.0.0.1:3000/?token=tok-SYNTHETIC-123",
                     evidence="e", rationale="r")
    assert "s3cr3t" not in f.url and "tok-SYNTHETIC" not in f.url


def test_synthetic_secrets_never_reach_any_output(tmp_path, capsys):
    out = tmp_path / "run"
    rc = main(["--target", "http://127.0.0.1:3000", "--out", str(out), "--sarif"],
              client=_client(SecretSession()))
    assert rc == EXIT_OK
    console = capsys.readouterr()
    blobs = {
        "console": console.out + console.err,
        "json": (out / "report.json").read_text(encoding="utf-8"),
        "html": (out / "report.html").read_text(encoding="utf-8"),
        "sarif": (out / "report.sarif").read_text(encoding="utf-8"),
    }
    for where, text in blobs.items():
        for secret in SECRETS:
            assert secret not in text, f"{secret!r} leaked into {where}"
    # ...while the evidence still proves the problem.
    assert "[REDACTED" in blobs["json"] and "node_modules" in blobs["json"]


def test_interruption_urls_are_redacted():
    c = _client(_Raise(requests.Timeout()))
    c.fetch("/?token=tok-SYNTHETIC-123")
    assert c.interruptions == [{"url": "http://127.0.0.1:3000/?token=[REDACTED]", "reason": "timeout"}]


# --- 04: interruptions are explicit -------------------------------------------

class _Raise:
    def __init__(self, exc):
        self.exc = exc

    def request(self, *a, **k):
        raise self.exc


class _Big:
    def request(self, method, url, **kwargs):
        path = urlsplit(url).path
        if path == "/":
            return FakeResponse(200, {"Content-Type": "text/html"}, b"a" * (MAX_BODY_BYTES + 10))
        return FakeResponse(404, {"Content-Type": "text/plain"}, b"no")


def test_truncation_and_budget_stop_are_reported(tmp_path, capsys):
    out = tmp_path / "r"
    assert main(["--target", "http://127.0.0.1:3000", "--out", str(out), "--budget", "3"],
                client=_client(_Big(), budget=3)) == EXIT_OK
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    reasons = [i["reason"] for i in report["scan"]["interruptions"]]
    assert "body_truncated" in reasons and "budget_exhausted" in reasons
    console = capsys.readouterr().out
    assert "[interrupted] body_truncated" in console and "[interrupted] budget_exhausted" in console


# --- 03: four states -----------------------------------------------------------

def test_real_scan_produces_explicit_not_applicable():
    findings = run_scan(_client(SecretSession()))
    na = {f.check_id for f in findings.by_status(Status.NOT_APPLICABLE)}
    # JSON endpoint -> HTML-only headers do not apply; no off-scope redirect happened.
    assert {"PS-HDR-001", "PS-HDR-002", "PS-SCOPE-001"} <= na
    for f in findings.by_status(Status.NOT_APPLICABLE):
        assert f.severity.value == "info" and f.evidence


def test_unreachable_target_never_yields_not_applicable():
    findings = run_scan(_client(_Raise(requests.ConnectionError())))
    assert not findings.by_status(Status.NOT_APPLICABLE)


def test_diff_treats_fail_to_not_applicable_as_resolved():
    info = CheckInfo("PS-X", "x")
    fs1, fs2 = FindingSet(), FindingSet()
    fs1.add(info.finding(Status.FAIL, "http://127.0.0.1:3000/", evidence="e", rationale="r"))
    fs2.add(info.not_applicable_finding("http://127.0.0.1:8080/"))
    meta = {"target": "t"}
    d = diff_reports(build_report(fs1, [info], meta), build_report(fs2, [info], meta))
    assert d["rows"][0]["category"] == "resolved"


def test_diff_still_loads_schema_1_0_not_applicable_entries():
    info = CheckInfo("PS-X", "x")
    fs = FindingSet()
    fs.add(info.finding(Status.PASS, "http://127.0.0.1:3000/", evidence="e", rationale="r"))
    old = build_report(fs, [info], {"target": "t"})
    old["results"]["not_applicable"] = [{"check_id": "PS-Y", "title": "y", "reason": "old style"}]
    assert diff_reports(old, old)["regression"] is False


# --- 06: report metadata --------------------------------------------------------

def test_target_version_parsing_is_strict():
    assert parse_target_version('{"version":"20.5.0"}') == "20.5.0"
    for bad in ("", "nope", '{"version": 5}', '{"version":"<script>"}', "[]"):
        assert parse_target_version(bad) is None


def test_report_records_schema_checks_version_and_issue_counts(tmp_path, capsys):
    out = tmp_path / "m"
    main(["--target", "http://127.0.0.1:3000", "--out", str(out)], client=_client(SecretSession()))
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert report["schema_version"] == "1.1"
    assert report["scan"]["target_version"] == "20.5.0"
    assert len(report["check_set"]) == report["summary"]["checks_total"]
    s = report["summary"]
    assert s["fail_records"] == s["fail"] and s["fail_issues"] <= s["fail_records"]
    assert f"{s['fail_records']} fail records ({s['fail_issues']} distinct issues)" in capsys.readouterr().out
