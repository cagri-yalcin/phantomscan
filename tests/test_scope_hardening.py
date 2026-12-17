"""Mentor feedback 01 + 04: challenge mode, real-connection checks and limits.

Unlike the other tests, a few of these use a REAL HTTP server - bound to
127.0.0.1 on a random port inside the test process - because the point is to
prove what happens on an actual socket. Nothing leaves the machine.
"""

import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import phantomscan.http_client as hc
from phantomscan.cli import EXIT_SCOPE, main
from phantomscan.http_client import MAX_BODY_BYTES, SafeClient, lab_session
from phantomscan.scope import OutOfScopeError, Scope


# --- challenge mode ---------------------------------------------------------

@pytest.mark.parametrize("target", ["http://127.0.0.1:3000", "http://localhost:3000", "http://127.0.0.1:3000/"])
def test_challenge_target_accepted(target):
    assert Scope.from_target(target).port == 3000


@pytest.mark.parametrize("target", ["http://127.0.0.1:8080", "http://127.0.0.1", "https://127.0.0.1:3000",
                                    "http://localhost:3001"])
def test_other_local_targets_need_lab_flag(target):
    with pytest.raises(OutOfScopeError, match="--lab"):
        Scope.from_target(target)
    assert Scope.from_target(target, lab=True).host in ("127.0.0.1", "localhost")


@pytest.mark.parametrize("target", ["http://example.com:3000", "http://192.168.1.10:8080", "http://127.1:8080",
                                    "http://127.0.0.1@evil.example:8080"])
def test_lab_flag_never_widens_beyond_loopback(target):
    with pytest.raises(OutOfScopeError):
        Scope.from_target(target, lab=True)


def test_cli_refuses_lab_port_without_flag(capsys):
    assert main(["--target", "http://127.0.0.1:8080", "--no-report"]) == EXIT_SCOPE
    assert "use --lab" in capsys.readouterr().err


# --- name resolution --------------------------------------------------------

def fake_resolver(*addresses):
    def resolve(host, port, type=None):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port)) for a in addresses]
    return resolve


def test_localhost_must_resolve_to_loopback_only():
    scope = Scope.from_target("http://localhost:3000")
    assert scope.check_resolution(fake_resolver("127.0.0.1", "::1")) == ["127.0.0.1", "::1"]
    with pytest.raises(OutOfScopeError, match="non-loopback"):
        scope.check_resolution(fake_resolver("10.0.0.5"))          # tampered hosts file
    with pytest.raises(OutOfScopeError, match="non-loopback"):
        scope.check_resolution(fake_resolver("127.0.0.1", "203.0.113.7"))  # mixed answer


def test_resolution_failure_is_refused():
    def broken(*a, **k):
        raise socket.gaierror("no such host")
    with pytest.raises(OutOfScopeError, match="could not be resolved"):
        Scope.from_target("http://localhost:3000").check_resolution(broken)


def test_literal_loopback_needs_no_lookup():
    def must_not_run(*a, **k):
        raise AssertionError("lookup performed")
    assert Scope.from_target("http://127.0.0.1:3000").check_resolution(must_not_run) == ["127.0.0.1"]


# --- proxies ----------------------------------------------------------------

def test_session_ignores_proxy_environment(monkeypatch):
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.setenv(var, "http://proxy.evil.example:8080")
    monkeypatch.delenv("NO_PROXY", raising=False)
    session = lab_session()
    assert session.trust_env is False
    merged = session.merge_environment_settings("http://127.0.0.1:3000/", {}, None, None, None)
    assert merged["proxies"] == {}


# --- a real loopback server -------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"x" * (200 * 1024) if self.path == "/big" else b"<html>ok</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def real_client(url, **kw):
    kw.setdefault("delay", 0)
    return SafeClient(Scope.from_target(url, lab=True), **kw)


def test_real_connection_peer_is_recorded(server):
    result = real_client(server).fetch("/")
    assert result.ok and result.status == 200
    assert result.peer == "127.0.0.1"


def test_proxy_variables_cannot_redirect_real_traffic(server, monkeypatch):
    # If the proxy settings were honoured, this unreachable proxy would make the request fail.
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    result = real_client(server).fetch("/")
    assert result.ok and result.peer == "127.0.0.1"


def test_non_loopback_peer_is_refused(server, monkeypatch):
    monkeypatch.setattr(hc, "_peer_ip", lambda raw: "203.0.113.5")
    client = real_client(server)
    result = client.fetch("/")
    assert not result.ok and result.error == "peer_not_loopback"
    assert result.body == "" and result.status is None   # nothing from that peer is used
    assert client.interruptions == [{"url": server + "/", "reason": "peer_not_loopback"}]


def test_unknown_peer_fails_closed(server, monkeypatch):
    monkeypatch.setattr(hc, "_peer_ip", lambda raw: None)
    assert real_client(server).fetch("/").error == "peer_not_loopback"


def test_cli_stops_with_scope_exit_code_on_foreign_peer(server, monkeypatch, capsys):
    monkeypatch.setattr(hc, "_peer_ip", lambda raw: "198.51.100.1")
    assert main(["--target", server, "--lab", "--no-report"]) == EXIT_SCOPE
    assert "not answered from a loopback address" in capsys.readouterr().err


# --- limits (feedback 04) ---------------------------------------------------

def test_body_is_cut_while_downloading(server):
    result = real_client(server).fetch("/big")
    assert result.ok and result.body_truncated is True
    assert len(result.body) == MAX_BODY_BYTES


def test_small_body_not_marked_truncated(server):
    assert real_client(server).fetch("/").body_truncated is False


@pytest.mark.parametrize("kwargs", [{"budget": 0}, {"budget": 1000}, {"timeout": 0}, {"timeout": 120},
                                    {"delay": -1}, {"delay": 60}])
def test_client_rejects_unsafe_limits(kwargs):
    with pytest.raises(ValueError):
        SafeClient(Scope.from_target("http://127.0.0.1:3000"), session=object(), **kwargs)


@pytest.mark.parametrize("args", [["--budget", "0"], ["--budget", "201"], ["--budget", "ten"],
                                  ["--timeout", "0.1"], ["--timeout", "31"]])
def test_cli_rejects_unsafe_limits(args, capsys):
    with pytest.raises(SystemExit) as exc:
        main(args + ["--no-report"])
    assert exc.value.code == 2
    assert "--" in capsys.readouterr().err
