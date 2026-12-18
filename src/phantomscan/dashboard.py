# Module: Local control panel (mentor suggestion: "ufak bir kontrol paneli")
# Author: cagri-yalcin
#
# A deliberately small web UI on top of the CLI. It adds NO new capability:
# every button calls the same cli.main() with a FIXED argument list, so the
# scope rules, limits and redaction of the CLI apply unchanged.
#
# Security model (the panel is itself a web app, so it gets the same care):
#   - binds to 127.0.0.1 only; refuses to start on any other address
#   - random per-start access token; the browser trades it once for an
#     HttpOnly + SameSite=Strict cookie, every request is checked
#   - Host header must be 127.0.0.1:<port> or localhost:<port> (DNS rebinding)
#   - POST requires a same-origin Origin header (CSRF)
#   - no user-supplied target, path or flag ever reaches the scanner: actions
#     are an allow-list ("challenge" = :3000, "lab" = :8080 with --lab)
#   - run names are matched against a strict pattern and must be a direct
#     child of the runs folder (no path traversal, no symlinks)
#   - strict CSP with no script at all, nosniff, same-origin referrer, no-store,
#     frame-ancestors 'none'; all output is HTML-escaped (Jinja2 autoescape)

from __future__ import annotations

import contextlib
import hmac
import io
import json
import re
import secrets
import threading
import time
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from jinja2 import Environment

from phantomscan import __version__
from phantomscan.integrity import ManifestError, is_intact, verify_manifest
from phantomscan.redact import mask

BIND_HOST = "127.0.0.1"
COOKIE = "phantomscan_panel"
RUN_NAME = re.compile(r"^[0-9]{8}T[0-9]{6}Z-(challenge|lab)$")
MAX_FORM_BYTES = 2048
DRAIN_LIMIT = 64 * 1024  # most we read from a request we refuse

# action -> exact CLI arguments (no user input is ever appended)
ACTIONS = {
    "challenge": ["--target", "http://127.0.0.1:3000"],
    "lab": ["--target", "http://127.0.0.1:8080", "--lab"],
}

SECURITY_HEADERS = {
    "Content-Security-Policy": ("default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
                                "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    # "same-origin", not "no-referrer": with no-referrer Chrome sends
    # "Origin: null" on form POSTs, which the CSRF check below would refuse.
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}

EXIT_TEXT = {0: "OK", 1: "integrity problem", 2: "refused by scope", 3: "target unreachable", 4: "regression"}

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>PhantomScan control panel</title>
<style>
  :root { --bg:#0f1216; --panel:#171b21; --line:#262c35; --ink:#e6e9ed; --mute:#8b95a1;
          --fail:#ff6b5e; --pass:#3ecf8e; --inc:#f2b84b; --na:#8b95a1; --acc:#7aa2ff; }
  * { box-sizing:border-box } body { margin:0; background:var(--bg); color:var(--ink);
  font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif }
  header { padding:18px 28px; border-bottom:1px solid var(--line); display:flex; gap:16px; align-items:baseline }
  header b { font-size:18px; letter-spacing:.3px } header span { color:var(--mute) }
  main { padding:24px 28px; max-width:1180px; margin:auto; display:grid; gap:20px }
  section { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:18px 20px }
  h2 { margin:0 0 12px; font-size:13px; text-transform:uppercase; letter-spacing:1px; color:var(--mute) }
  .cards { display:grid; grid-template-columns:repeat(5,1fr); gap:12px }
  .card { border:1px solid var(--line); border-radius:8px; padding:12px }
  .card b { display:block; font-size:26px } .card small { color:var(--mute) }
  .fail b{color:var(--fail)} .pass b{color:var(--pass)} .inc b{color:var(--inc)} .na b{color:var(--na)}
  .row { display:flex; gap:10px; flex-wrap:wrap; align-items:center }
  button, select { background:#1f2530; color:var(--ink); border:1px solid var(--line); border-radius:7px;
                   padding:8px 14px; font:inherit; cursor:pointer }
  button.primary { background:var(--acc); color:#0b0e13; border-color:var(--acc); font-weight:600 }
  table { width:100%; border-collapse:collapse } td, th { text-align:left; padding:7px 8px; border-top:1px solid var(--line) }
  th { color:var(--mute); font-weight:500 } a { color:var(--acc) }
  .ok { color:var(--pass) } .bad { color:var(--fail) } .muted { color:var(--mute) }
  pre { background:#0b0e13; border:1px solid var(--line); border-radius:8px; padding:14px; overflow:auto;
        max-height:460px; font:12px/1.45 ui-monospace,Consolas,monospace; white-space:pre-wrap }
  .note { color:var(--mute); font-size:12px }
</style></head><body>
<header><b>PhantomScan</b><span>v{{ version }} · local control panel · scope locked to 127.0.0.1</span></header>
<main>
{% if latest %}
<section><h2>Latest run · {{ latest.name }}{% if latest.target_version %} · Juice Shop {{ latest.target_version }}{% endif %}</h2>
  <div class="cards">
    <div class="card fail"><b>{{ latest.s.fail_records }}</b><small>fail records · {{ latest.s.fail_issues }} distinct issues</small></div>
    <div class="card pass"><b>{{ latest.s.pass }}</b><small>pass</small></div>
    <div class="card inc"><b>{{ latest.s.inconclusive }}</b><small>inconclusive</small></div>
    <div class="card na"><b>{{ latest.s.not_applicable }}</b><small>not applicable</small></div>
    <div class="card"><b class="{{ 'ok' if latest.intact else 'bad' }}">{{ 'INTACT' if latest.intact else 'CHECK' }}</b><small>evidence integrity</small></div>
  </div>
</section>
{% endif %}
<section><h2>Actions</h2>
  <div class="row">
    <form method="post" action="/scan"><input type="hidden" name="mode" value="challenge">
      <button class="primary">Scan challenge target · :3000</button></form>
    <form method="post" action="/scan"><input type="hidden" name="mode" value="lab">
      <button>Scan hardened lab · :8080</button></form>
  </div>
  {% if runs|length >= 2 %}
  <form method="post" action="/diff" class="row" style="margin-top:12px">
    <span class="muted">Compare</span>
    <select name="before">{% for r in runs %}<option{% if loop.index == 2 %} selected{% endif %}>{{ r.name }}</option>{% endfor %}</select>
    <span class="muted">→</span>
    <select name="after">{% for r in runs %}<option>{{ r.name }}</option>{% endfor %}</select>
    <button>Diff</button>
  </form>
  {% endif %}
  <p class="note">Buttons run the same CLI with fixed arguments. No other target can be entered here.</p>
</section>
{% if output %}
<section><h2>{{ output.title }} · exit {{ output.code }} ({{ output.meaning }})</h2><pre>{{ output.text }}</pre></section>
{% endif %}
<section><h2>Runs ({{ runs|length }})</h2>
{% if runs %}
<table><tr><th>Run</th><th>Target</th><th>Fail</th><th>Pass</th><th>Inc.</th><th>N/A</th><th>Integrity</th><th></th></tr>
{% for r in runs %}<tr>
  <td>{{ r.name }}</td><td>{{ r.target }}{% if r.target_version %} <span class="muted">({{ r.target_version }})</span>{% endif %}</td>
  <td>{{ r.s.fail_records }} <span class="muted">/ {{ r.s.fail_issues }}</span></td><td>{{ r.s.pass }}</td>
  <td>{{ r.s.inconclusive }}</td><td>{{ r.s.not_applicable }}</td>
  <td class="{{ 'ok' if r.intact else 'bad' }}">{{ 'intact' if r.intact else 'NOT intact' }}</td>
  <td class="row"><a href="/runs/{{ r.name }}/report">report</a>
    <form method="post" action="/verify"><input type="hidden" name="run" value="{{ r.name }}"><button>verify</button></form></td>
</tr>{% endfor %}</table>
{% else %}<p class="muted">No runs yet. Start Juice Shop on 127.0.0.1:3000 and press the first button.</p>{% endif %}
</section>
</main></body></html>"""

_env = Environment(autoescape=True)
_page = _env.from_string(PAGE)


class Panel:
    """State and actions, independent of HTTP so they can be unit-tested."""

    def __init__(self, runs_dir: Path, client_factory=None):
        self.runs_dir = Path(runs_dir)
        self.runs_dir.mkdir(parents=True, exist_ok=True)
        self.client_factory = client_factory  # tests inject a fake HTTP layer
        self._lock = threading.Lock()

    # -- runs --------------------------------------------------------------
    def run_path(self, name: str) -> Path | None:
        if not isinstance(name, str) or not RUN_NAME.match(name):
            return None
        path = self.runs_dir / name
        if path.is_symlink() or not path.is_dir() or path.resolve().parent != self.runs_dir.resolve():
            return None
        return path

    def runs(self) -> list[dict]:
        out = []
        for path in sorted(self.runs_dir.iterdir(), reverse=True):
            if not RUN_NAME.match(path.name) or self.run_path(path.name) is None:
                continue
            try:
                report = json.loads((path / "report.json").read_text(encoding="utf-8"))
                s = report["summary"]
            except (OSError, ValueError, KeyError):
                continue
            s.setdefault("fail_records", s.get("fail", 0))
            s.setdefault("fail_issues", len({f["check_id"] for f in report["results"].get("fail", [])}))
            try:
                intact = is_intact(verify_manifest(path))
            except (OSError, ManifestError):
                intact = False
            out.append({"name": path.name, "s": s, "intact": intact,
                        "target": report.get("scan", {}).get("target", "?"),
                        "target_version": report.get("scan", {}).get("target_version")})
        return out

    # -- actions -----------------------------------------------------------
    def _cli(self, argv: list[str], client=None) -> tuple[int, str]:
        from phantomscan.cli import main  # local import: cli imports this module

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            code = main(argv, client=client)
        return code, mask(buf.getvalue())

    def scan(self, mode: str) -> dict:
        if mode not in ACTIONS:
            raise ValueError("unknown action")
        if not self._lock.acquire(blocking=False):
            return {"title": "Scan", "code": 2, "meaning": "another scan is running", "text": ""}
        try:
            while True:  # one folder per run, never overwrite earlier evidence
                stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
                name = f"{stamp}-{mode}"
                out = self.runs_dir / name
                if not out.exists():
                    break
                time.sleep(0.25)
            client = self.client_factory(mode) if self.client_factory else None
            code, text = self._cli([*ACTIONS[mode], "--out", str(out), "--sarif"], client=client)
            return {"title": f"Scan · {name}", "code": code, "meaning": EXIT_TEXT.get(code, "?"), "text": text}
        finally:
            self._lock.release()

    def verify(self, name: str) -> dict:
        path = self.run_path(name)
        if path is None:
            raise ValueError("unknown run")
        code, text = self._cli(["--verify", str(path)])
        return {"title": f"Verify · {name}", "code": code, "meaning": EXIT_TEXT.get(code, "?"), "text": text}

    def diff(self, before: str, after: str) -> dict:
        b, a = self.run_path(before), self.run_path(after)
        if b is None or a is None:
            raise ValueError("unknown run")
        code, text = self._cli(["--diff", str(b / "report.json"), str(a / "report.json"), "--no-report"])
        return {"title": f"Diff · {before} → {after}", "code": code, "meaning": EXIT_TEXT.get(code, "?"),
                "text": text}

    def render(self, output: dict | None = None) -> str:
        runs = self.runs()
        return _page.render(version=__version__, runs=runs, latest=runs[0] if runs else None, output=output)


def make_handler(panel: Panel, token: str, port: int):
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    allowed_origins = {f"http://{h}" for h in allowed_hosts}

    class Handler(BaseHTTPRequestHandler):
        server_version = "phantomscan-panel"
        sys_version = ""

        def send_response(self, code, message=None):
            # Same as the stdlib, minus the "Server:" header - the panel passes
            # PhantomScan's own PS-INFO-001 (technology disclosure) check.
            self.log_request(code)
            self.send_response_only(code, message)
            self.send_header("Date", self.date_time_string())

        def log_message(self, fmt, *args):  # keep the console clean, never log the token
            pass

        # -- helpers -------------------------------------------------------
        def _send(self, status: int, body: bytes = b"", ctype="text/html; charset=utf-8", extra=None):
            self.send_response(status)
            for k, v in {**SECURITY_HEADERS, **(extra or {})}.items():
                self.send_header(k, v)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _drain(self) -> None:
            # Read (and discard) a request body we are refusing. If the server
            # answers and closes while the client is still sending, Windows
            # resets the connection (WinError 10053) and the client never sees
            # the 403. Bounded, so a refused request can't make us read forever.
            if self.command != "POST" or getattr(self, "_body_read", False):
                return
            self._body_read = True
            try:
                remaining = min(int(self.headers.get("Content-Length", "0")), DRAIN_LIMIT)
            except ValueError:
                remaining = 0
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 8192))
                if not chunk:
                    break
                remaining -= len(chunk)

        def _deny(self, status=HTTPStatus.FORBIDDEN, text="forbidden"):
            self._drain()
            self.close_connection = True
            self._send(status, text.encode(), "text/plain; charset=utf-8", extra={"Connection": "close"})

        def _cookie_ok(self) -> bool:
            for part in self.headers.get("Cookie", "").split(";"):
                name, _, value = part.strip().partition("=")
                if name == COOKIE and hmac.compare_digest(value, token):
                    return True
            return False

        def _guard(self) -> bool:
            if self.headers.get("Host", "") not in allowed_hosts:
                self._deny(HTTPStatus.MISDIRECTED_REQUEST, "bad host")
                return False
            return True

        # -- GET -----------------------------------------------------------
        def do_GET(self):
            if not self._guard():
                return
            url = urlsplit(self.path)
            given = parse_qs(url.query).get("t", [""])[0]
            if url.path == "/" and given:
                if not hmac.compare_digest(given, token):
                    return self._deny()
                cookie = f"{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/"
                return self._send(HTTPStatus.SEE_OTHER, extra={"Location": "/", "Set-Cookie": cookie})
            if not self._cookie_ok():
                return self._deny(HTTPStatus.UNAUTHORIZED, "open the link printed in the terminal")
            if url.path == "/":
                return self._send(HTTPStatus.OK, panel.render().encode())
            m = re.fullmatch(r"/runs/([^/]+)/report", url.path)
            if m and (path := panel.run_path(m.group(1))) and (path / "report.html").is_file():
                return self._send(HTTPStatus.OK, (path / "report.html").read_bytes())
            return self._deny(HTTPStatus.NOT_FOUND, "not found")

        do_HEAD = do_GET

        # -- POST ----------------------------------------------------------
        def do_POST(self):
            if not self._guard():
                return
            if not self._cookie_ok():
                return self._deny(HTTPStatus.UNAUTHORIZED, "unauthorized")
            if (self.headers.get("Origin") not in allowed_origins
                    or self.headers.get("Sec-Fetch-Site", "same-origin") != "same-origin"):
                return self._deny(text="cross-origin request refused")
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 <= length <= MAX_FORM_BYTES:
                return self._deny(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "form too large")
            self._body_read = True
            form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("utf-8", "replace")).items()}
            try:
                if self.path == "/scan":
                    output = panel.scan(form.get("mode", ""))
                elif self.path == "/verify":
                    output = panel.verify(form.get("run", ""))
                elif self.path == "/diff":
                    output = panel.diff(form.get("before", ""), form.get("after", ""))
                else:
                    return self._deny(HTTPStatus.NOT_FOUND, "not found")
            except ValueError as exc:
                return self._deny(HTTPStatus.BAD_REQUEST, str(exc))
            return self._send(HTTPStatus.OK, panel.render(output).encode())

    return Handler


def create_server(runs_dir: Path, port: int = 8765, host: str = BIND_HOST, client_factory=None):
    """Return (server, token, url). Refuses any bind address other than loopback."""
    if host != BIND_HOST:
        raise ValueError("the control panel only listens on 127.0.0.1")
    token = secrets.token_urlsafe(24)
    panel = Panel(runs_dir, client_factory=client_factory)
    server = ThreadingHTTPServer((host, port), make_handler(panel, token, port or 0))
    real_port = server.server_address[1]
    if not port:  # ephemeral port (tests): rebuild the handler with the real port
        server.RequestHandlerClass = make_handler(panel, token, real_port)
    return server, token, f"http://127.0.0.1:{real_port}/?t={token}"


def serve(runs_dir: Path, port: int) -> int:
    server, _token, url = create_server(runs_dir, port)
    print(f"phantomscan {__version__} control panel")
    print(f"  open: {url}")
    print(f"  runs: {Path(runs_dir).resolve()}")
    print("  (listening on 127.0.0.1 only - Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[panel] stopped")
    finally:
        server.server_close()
    return 0
