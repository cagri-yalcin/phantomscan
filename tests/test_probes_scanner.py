import requests

from phantomscan.checks.probes import PROBE_ORIGIN, probe_cors_reflection, probe_error_disclosure
from phantomscan.findings import Severity, Status
from phantomscan.http_client import SafeClient
from phantomscan.scanner import run_scan
from phantomscan.scope import Scope

from fakes import FakeResponse, FakeSession


def client_with(*responses, default=None, budget=50):
    session = FakeSession(*responses, default=default)
    return SafeClient(Scope.from_target("http://127.0.0.1:3000"), session=session,
                      delay=0, budget=budget), session


# --- CORS reflection ---------------------------------------------------------

def test_cors_reflection_with_credentials_is_high():
    c, session = client_with(FakeResponse(200, {
        "Access-Control-Allow-Origin": PROBE_ORIGIN,
        "Access-Control-Allow-Credentials": "true",
    }))
    f = probe_cors_reflection(c)[0]
    assert f.status is Status.FAIL and f.severity is Severity.HIGH
    assert session.calls[0][2]["headers"]["Origin"] == PROBE_ORIGIN


def test_cors_reflection_without_credentials_is_medium():
    c, _ = client_with(FakeResponse(200, {"Access-Control-Allow-Origin": PROBE_ORIGIN}))
    assert probe_cors_reflection(c)[0].severity is Severity.MEDIUM


def test_cors_wildcard_is_not_reflection():
    c, _ = client_with(FakeResponse(200, {"Access-Control-Allow-Origin": "*"}))
    assert probe_cors_reflection(c)[0].status is Status.PASS


def test_cors_probe_timeout_inconclusive():
    c, _ = client_with(requests.Timeout())
    assert probe_cors_reflection(c)[0].status is Status.INCONCLUSIVE


# --- error disclosure ---------------------------------------------------------

NODE_STACK = (
    "<h1>Error: Unexpected path: /rest/x</h1>"
    "<pre>at /juice-shop/build/routes/angular.js:15:18\n"
    "    at Layer.handle [as handle_request] (/juice-shop/node_modules/express/lib/router/layer.js:95:5)</pre>"
)


def test_stack_trace_detected():
    c, _ = client_with(FakeResponse(500, {"Content-Type": "text/html"}, NODE_STACK.encode()))
    f = probe_error_disclosure(c)[0]
    assert f.status is Status.FAIL
    assert "stack trace fragment" in f.evidence


def test_clean_404_passes():
    c, _ = client_with(FakeResponse(404, {}, b"Not Found"))
    assert probe_error_disclosure(c)[0].status is Status.PASS


def test_word_at_in_normal_text_is_not_stack():  # false-positive control
    c, _ = client_with(FakeResponse(404, {}, b"Look at our products (new!) today"))
    assert probe_error_disclosure(c)[0].status is Status.PASS


# --- scanner -------------------------------------------------------------------

def test_scan_produces_all_three_statuses():
    page = FakeResponse(200, {"Content-Type": "text/html", "X-Content-Type-Options": "nosniff"})
    c, _ = client_with(default=page)
    summary = run_scan(c).summary()
    assert summary["fail"] > 0 and summary["pass"] > 0 and summary["inconclusive"] > 0


def test_scan_survives_unreachable_target():
    errors = [requests.ConnectionError() for _ in range(10)]
    c, _ = client_with(*errors)
    findings = run_scan(c)
    assert len(findings) > 0
    assert findings.summary()["fail"] == 0  # nothing claimed without evidence
    assert all(f.status is Status.INCONCLUSIVE for f in findings)


def test_scan_respects_budget():
    c, session = client_with(default=FakeResponse(200, {"Content-Type": "text/html"}), budget=2)
    findings = run_scan(c)
    assert len(session.calls) == 2
    assert findings.summary()["inconclusive"] > 0


def test_same_response_on_two_paths_not_deduplicated_but_repeat_is():
    c, _ = client_with(default=FakeResponse(200, {"Content-Type": "text/html"}))
    once = len(run_scan(c, paths=("/",)))
    c2, _ = client_with(default=FakeResponse(200, {"Content-Type": "text/html"}))
    twice = run_scan(c2, paths=("/", "/"))
    assert len(twice) == once
    assert twice.summary()["duplicates_dropped"] > 0
