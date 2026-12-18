"""Local control panel: it is a web app too, so it is tested like one."""

from __future__ import annotations

import http.client
import threading
from urllib.parse import urlencode, urlsplit

import pytest

from phantomscan.checks import headers as h
from phantomscan.dashboard import ACTIONS, Panel, create_server
from phantomscan.findings import Status
from phantomscan.http_client import FetchResult, SafeClient
from phantomscan.scope import Scope

from test_diff import HARDENED, JUICE, STACK, RouteSession


def factory(mode):
    port = 3000 if mode == "challenge" else 8080
    hdrs, body = (JUICE, STACK) if mode == "challenge" else (HARDENED, b"Something went wrong.")
    return SafeClient(Scope.from_target(f"http://127.0.0.1:{port}", lab=port != 3000),
                      session=RouteSession(hdrs, body), delay=0)


@pytest.fixture
def panel_server(tmp_path):
    server, token, url = create_server(tmp_path / "runs", port=0, client_factory=factory)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    yield port, token, tmp_path / "runs"
    server.shutdown()
    server.server_close()


def call(port, method="GET", path="/", headers=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    hdrs = {"Host": f"127.0.0.1:{port}", **(headers or {})}
    conn.request(method, path, body=body, headers=hdrs)
    resp = conn.getresponse()
    data = resp.read().decode("utf-8", "replace")
    conn.close()
    return resp, data


def login(port, token):
    resp, _ = call(port, path=f"/?t={token}")
    assert resp.status == 303
    cookie = resp.getheader("Set-Cookie")
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    return {"Cookie": cookie.split(";")[0]}


def post(port, auth, path, form, origin=None):
    return call(port, "POST", path, {
        **auth, "Origin": origin or f"http://127.0.0.1:{port}",
        "Content-Type": "application/x-www-form-urlencoded",
    }, urlencode(form))


# --- access control ------------------------------------------------------------

def test_refuses_non_loopback_bind(tmp_path):
    with pytest.raises(ValueError):
        create_server(tmp_path, port=0, host="0.0.0.0")


def test_requires_token(panel_server):
    port, token, _ = panel_server
    assert call(port)[0].status == 401
    assert call(port, path="/?t=wrong")[0].status == 403
    assert call(port, headers=login(port, token))[0].status == 200


def test_rejects_foreign_host_header(panel_server):  # DNS rebinding
    port, token, _ = panel_server
    resp, _ = call(port, headers={**login(port, token), "Host": f"evil.example:{port}"})
    assert resp.status == 421


def test_rejects_cross_origin_post(panel_server):  # CSRF
    port, token, runs = panel_server
    auth = login(port, token)
    assert post(port, auth, "/scan", {"mode": "challenge"}, origin="http://evil.example")[0].status == 403
    assert post(port, auth, "/scan", {"mode": "challenge"}, origin="null")[0].status == 403
    resp, _ = call(port, "POST", "/scan", {**auth, "Origin": f"http://127.0.0.1:{port}",
                                           "Sec-Fetch-Site": "cross-site"}, "mode=challenge")
    assert resp.status == 403
    assert not any(runs.iterdir())


def test_only_fixed_actions(panel_server):
    port, token, runs = panel_server
    auth = login(port, token)
    for bad in ("http://10.0.0.1", "challenge --lab", "../x", ""):
        assert post(port, auth, "/scan", {"mode": bad})[0].status == 400
    assert set(ACTIONS) == {"challenge", "lab"}
    assert ACTIONS["challenge"] == ["--target", "http://127.0.0.1:3000"]


def test_path_traversal_refused(panel_server, tmp_path):
    port, token, runs = panel_server
    auth = login(port, token)
    (tmp_path / "secret.txt").write_text("x")
    for path in ("/runs/../secret.txt/report", "/runs/..%2f..%2fsecret/report", "/runs/20250101T000000Z-x/report"):
        assert call(port, path=path, headers=auth)[0].status == 404
    assert post(port, auth, "/verify", {"run": "../../etc"})[0].status == 400
    assert post(port, auth, "/diff", {"before": "..", "after": "/etc"})[0].status == 400


def test_refused_post_body_is_drained(panel_server):
    # Regression (Windows WinError 10053): a refused POST must still be answered
    # cleanly, even when it carries a body the server never uses.
    port, token, _ = panel_server
    auth = login(port, token)
    for _ in range(5):
        resp, body = post(port, auth, "/scan", {"mode": "challenge", "pad": "x" * 1500},
                          origin="http://evil.example")
        assert resp.status == 403 and "cross-origin" in body
        assert resp.getheader("Connection") == "close"


def test_oversized_form_refused(panel_server):
    port, token, _ = panel_server
    resp, _ = post(port, login(port, token), "/scan", {"mode": "x" * 5000})
    assert resp.status == 413


# --- the panel passes PhantomScan's own header checks ---------------------------

def test_panel_passes_its_own_security_header_checks(panel_server):
    port, token, _ = panel_server
    resp, body = call(port, headers=login(port, token))
    r = FetchResult(url=f"http://127.0.0.1:{port}/", final_url=f"http://127.0.0.1:{port}/",
                    status=resp.status, headers={k: v for k, v in resp.getheaders()}, body=body)
    from requests.structures import CaseInsensitiveDict
    r.headers = CaseInsensitiveDict(r.headers)
    for check in (h.check_csp, h.check_framing, h.check_nosniff, h.check_referrer,
                  h.check_permissions, h.check_version_disclosure):
        assert all(f.status is Status.PASS for f in check(r)), check.__name__
    assert "<script" not in body.lower()


# --- end to end ---------------------------------------------------------------------

def test_scan_verify_diff_flow(panel_server):
    port, token, runs = panel_server
    auth = login(port, token)

    resp, page = post(port, auth, "/scan", {"mode": "challenge"})
    assert resp.status == 200 and "exit 0" in page and "6 fail records (5 distinct issues)" in page
    resp, page = post(port, auth, "/scan", {"mode": "lab"})
    assert resp.status == 200 and "exit 0" in page

    names = sorted(p.name for p in runs.iterdir())
    assert len(names) == 2 and names[0].endswith("-challenge") and names[1].endswith("-lab")

    _, page = call(port, headers=auth)
    assert "Latest run" in page and "20.5.0" in page and page.count("intact") >= 2

    resp, page = post(port, auth, "/verify", {"run": names[0]})
    assert resp.status == 200 and "INTACT" in page

    resp, page = post(port, auth, "/diff", {"before": names[0], "after": names[1]})
    assert resp.status == 200 and "exit 0" in page

    resp, page = call(port, path=f"/runs/{names[0]}/report", headers=auth)
    assert resp.status == 200 and "Failed checks" in page


def test_tampered_run_is_shown_as_not_intact(tmp_path):
    panel = Panel(tmp_path / "runs", client_factory=factory)
    panel.scan("challenge")
    [run] = list((tmp_path / "runs").iterdir())
    (run / "report.html").write_text("tampered", encoding="utf-8")
    assert panel.runs()[0]["intact"] is False
    assert panel.verify(run.name)["code"] == 1


def test_output_is_html_escaped(tmp_path):
    panel = Panel(tmp_path)
    html = panel.render({"title": "<b>x</b>", "code": 0, "meaning": "OK", "text": "<script>alert(1)</script>"})
    assert "<script>alert(1)" not in html and "&lt;script&gt;" in html


def test_cli_port_is_validated(capsys):
    from phantomscan.cli import main
    with pytest.raises(SystemExit) as exc:
        main(["--dashboard", "--port", "80"])
    assert exc.value.code == 2
