"""Before/after comparison: find -> fix -> verify, entirely on synthetic traffic."""

import json
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from phantomscan.cli import EXIT_INTEGRITY, EXIT_OK, EXIT_REGRESSION, main
from phantomscan.diff import diff_reports, format_diff, load_report
from phantomscan.http_client import SafeClient
from phantomscan.scope import Scope

from fakes import FakeResponse

ROOT = Path(__file__).resolve().parent.parent

# Headers modelled on OWASP Juice Shop 20.5.0 (see evidence/manual_headers_root.txt)
JUICE = {
    "Content-Type": "text/html; charset=UTF-8",
    "X-Frame-Options": "SAMEORIGIN",
    "X-Content-Type-Options": "nosniff",
    "Access-Control-Allow-Origin": "*",
    "Feature-Policy": "payment 'self'",
    "Permissions-Policy": "payment=(self)",
}
STACK = (b"<html><body>Error: Unexpected path\n    at Layer.handle [as handle_request] "
         b"(/juice-shop/node_modules/express/lib/router/layer.js:95:5)</body></html>")

# What lab/hardened/Caddyfile adds or removes in front of the same app
HARDENED = {
    "Content-Type": "text/html; charset=UTF-8",
    "X-Frame-Options": "SAMEORIGIN",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": ("default-src 'self'; script-src 'self' https://cdnjs.cloudflare.com; "
                                "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; "
                                "img-src 'self' data:; frame-ancestors 'self'; object-src 'none'; base-uri 'self'"),
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(self)",
}


class RouteSession:
    """Answers by path, like a tiny fake web server."""

    def __init__(self, page_headers, error_body):
        self.page_headers, self.error_body, self.calls = page_headers, error_body, []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url))
        path = urlsplit(url).path
        if path == "/rest/phantomscan-nonexistent-probe":
            return FakeResponse(500, {"Content-Type": "text/html"}, self.error_body)
        if path.startswith("/rest/"):
            h = {k: v for k, v in self.page_headers.items() if k != "Content-Type"}
            h["Content-Type"] = "application/json"
            return FakeResponse(200, h, b'{"version":"20.5.0"}')
        return FakeResponse(200, self.page_headers, b"<html></html>")


def scan(tmp_path, name, port, headers, error_body):
    client = SafeClient(Scope.from_target(f"http://127.0.0.1:{port}", lab=True),
                        session=RouteSession(headers, error_body), delay=0)
    out = tmp_path / name
    assert main(["--target", f"http://127.0.0.1:{port}", "--lab", "--out", str(out), "--sarif"], client=client) == EXIT_OK
    return out / "report.json"


@pytest.fixture
def before_after(tmp_path, capsys):
    before = scan(tmp_path, "before", 3000, JUICE, STACK)
    after = scan(tmp_path, "after", 8080, HARDENED, b"Something went wrong. Please try again later.")
    capsys.readouterr()
    return before, after


def test_hardening_fixes_every_failure(before_after):
    result = diff_reports(load_report(before_after[0]), load_report(before_after[1]))
    fixed = {(r["check_id"], r["path"]) for r in result["rows"] if r["category"] == "fixed"}
    assert ("PS-HDR-001", "/") in fixed          # CSP added
    assert ("PS-HDR-005", "/") in fixed          # Referrer-Policy added
    assert ("PS-HDR-006", "/") in fixed          # sensitive features restricted
    assert ("PS-ERR-001", "/rest/phantomscan-nonexistent-probe") in fixed
    gone = {r["check_id"] for r in result["rows"] if r["category"] == "resolved"}
    assert "PS-CORS-001" in gone                 # wildcard header removed entirely
    assert result["counts"]["still_failing"] == 0
    assert result["regression"] is False
    assert result["after"]["fail"] == 0


def test_cli_diff_prints_and_writes_json(before_after, tmp_path, capsys):
    out = tmp_path / "d"
    assert main(["--diff", str(before_after[0]), str(before_after[1]), "--out", str(out)]) == EXIT_OK
    text = capsys.readouterr().out
    assert "[FIXED     ] PS-HDR-001" in text
    assert "regressions 0" in text
    data = json.loads((out / "diff.json").read_text(encoding="utf-8"))
    assert data["counts"]["fixed"] >= 4


def test_regression_is_reported_with_exit_code(before_after, tmp_path, capsys):
    # Reverse the order: the hardened scan is "before", the original app "after".
    code = main(["--diff", str(before_after[1]), str(before_after[0]), "--no-report"])
    assert code == EXIT_REGRESSION
    assert "[REGRESSION] PS-HDR-001" in capsys.readouterr().out


def test_diff_matches_on_path_not_port(before_after, tmp_path, capsys):
    # Same app, different port: nothing may look "new" or "gone" just because the origin changed.
    same_app_other_port = scan(tmp_path, "other", 8080, JUICE, STACK)
    capsys.readouterr()
    result = diff_reports(load_report(before_after[0]), load_report(same_app_other_port))
    assert {r["category"] for r in result["rows"]} <= {"still_failing", "unchanged"}
    assert result["counts"]["still_failing"] == 6


def test_diff_rejects_non_report_files(tmp_path, capsys):
    bad = tmp_path / "x.json"
    bad.write_text('{"hello": 1}', encoding="utf-8")
    assert main(["--diff", str(bad), str(bad)]) == EXIT_INTEGRITY
    assert "not a PhantomScan report" in capsys.readouterr().err
    assert main(["--diff", str(tmp_path / "missing.json"), str(bad)]) == EXIT_INTEGRITY


def test_diff_sends_no_traffic(before_after, capsys):
    # --diff never builds a client; passing one that would fail proves it is unused.
    class Boom:
        def fetch(self, *a, **k):
            raise AssertionError("network used")
    assert main(["--diff", str(before_after[0]), str(before_after[1]), "--no-report"], client=Boom()) == EXIT_OK


def test_real_evidence_report_loads_and_formats():
    real = load_report(ROOT / "evidence" / "scan_report.json")
    text = format_diff(diff_reports(real, real))
    assert "before: http://127.0.0.1:3000  (6 fail)" in text
