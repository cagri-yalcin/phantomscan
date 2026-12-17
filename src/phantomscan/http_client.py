# Module: Safe HTTP client (R1)
# Author: cagri-yalcin
#
# Wraps requests with lab-safe defaults:
#   * every URL (including each redirect hop) is checked against the Scope
#   * redirects are followed manually, never automatically
#   * only GET and HEAD - the tool never changes server state
#   * a hard request budget and a per-request timeout
#   * a small delay between requests (no flooding)
#   * system proxy settings (HTTP_PROXY, HTTPS_PROXY, .netrc ...) are ignored,
#     so traffic can never be routed through a machine outside the lab
#   * the socket that actually answered is checked: its peer address must be
#     loopback, otherwise the response is discarded
#   * response bodies are read in chunks and cut off at MAX_BODY_BYTES while
#     downloading, so a huge response cannot exhaust memory
# Network errors are returned as data, not raised, so one failed request
# becomes an "inconclusive" check instead of crashing the scan.

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

import requests
from requests.adapters import HTTPAdapter
from requests.structures import CaseInsensitiveDict

from phantomscan import __version__
from phantomscan.redact import redact, redact_url
from phantomscan.scope import OutOfScopeError, Scope, is_loopback_ip

SAFE_METHODS = frozenset({"GET", "HEAD"})
MAX_BODY_BYTES = 64 * 1024  # kept in memory only, never written to disk
CHUNK_BYTES = 8 * 1024
USER_AGENT = f"phantomscan/{__version__} (local lab assessment)"

# Safe ranges for the user-tunable limits (validated here AND in the CLI).
BUDGET_RANGE = (1, 200)
TIMEOUT_RANGE = (0.5, 30.0)
DELAY_RANGE = (0.0, 5.0)


class PeerNotLoopbackError(requests.ConnectionError):
    """The TCP peer that answered is not a loopback address."""


def _peer_ip(raw_response) -> str | None:
    """IP address of the socket that delivered this urllib3 response, if known.

    urllib3 hands the socket over to the underlying http.client response once
    the headers are read, so both places are checked.
    """
    candidates = []
    conn = getattr(raw_response, "connection", None) or getattr(raw_response, "_connection", None)
    candidates.append(getattr(conn, "sock", None))
    fp = getattr(raw_response, "_fp", None)  # http.client.HTTPResponse
    reader = getattr(fp, "fp", None)         # buffered socket reader
    candidates.append(getattr(getattr(reader, "raw", None), "_sock", None))
    for sock in candidates:
        if sock is None:
            continue
        try:
            return sock.getpeername()[0]
        except (OSError, AttributeError):
            continue
    return None


class LoopbackOnlyAdapter(HTTPAdapter):
    """Transport adapter that refuses any response not coming from loopback.

    Scope control checks the URL; this checks the connection that really
    happened, so a hosts-file trick, DNS change or transparent proxy cannot
    move the scan off the machine unnoticed. Fails closed: if the peer cannot
    be determined, the response is refused too.
    """

    def build_response(self, req, resp):
        peer = _peer_ip(resp)
        if peer is None or not is_loopback_ip(peer):
            resp.release_conn()
            raise PeerNotLoopbackError(f"connection peer {peer or 'unknown'} is not loopback")
        response = super().build_response(req, resp)
        response.peer_ip = peer
        return response


def lab_session() -> requests.Session:
    """A requests session that ignores the environment and only talks to loopback."""
    session = requests.Session()
    session.trust_env = False  # no proxies, no .netrc, no REQUESTS_CA_BUNDLE from env
    session.proxies = {}
    adapter = LoopbackOnlyAdapter(max_retries=0)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def check_limits(budget: int, timeout: float, delay: float) -> None:
    for name, value, (low, high) in (("budget", budget, BUDGET_RANGE),
                                     ("timeout", timeout, TIMEOUT_RANGE),
                                     ("delay", delay, DELAY_RANGE)):
        if not (low <= value <= high):
            raise ValueError(f"{name} must be between {low} and {high} (got {value})")


class BudgetExceededError(RuntimeError):
    """Raised when the scan tries to send more requests than allowed."""


@dataclass
class FetchResult:
    url: str  # URL originally requested
    final_url: str  # URL of the last response actually received
    status: int | None = None
    headers: CaseInsensitiveDict = field(default_factory=CaseInsensitiveDict)
    body: str = ""
    redirects: list[str] = field(default_factory=list)  # in-scope hops followed
    blocked_redirect: str | None = None  # out-of-scope Location that was refused
    error: str | None = None  # "timeout", "connection_error", ...
    elapsed_ms: int | None = None
    body_truncated: bool = False  # body was longer than MAX_BODY_BYTES
    peer: str | None = None  # IP address that actually answered (real sessions only)

    @property
    def ok(self) -> bool:
        return self.error is None and self.status is not None


class SafeClient:
    def __init__(
        self,
        scope: Scope,
        budget: int = 50,
        timeout: float = 5.0,
        max_redirects: int = 3,
        delay: float = 0.1,
        session: Any = None,
    ) -> None:
        check_limits(budget, timeout, delay)
        self.scope = scope
        self.budget = budget
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.delay = delay
        if session is None:
            scope.check_resolution()  # "localhost" must resolve to loopback only
            session = lab_session()
        self.session = session
        self.sent = 0
        # Everything that cut a request short, for the report (R5: say what
        # could not be evaluated and why).
        self.interruptions: list[dict] = []

    @property
    def remaining(self) -> int:
        return self.budget - self.sent

    def fetch(
        self, path_or_url: str, method: str = "GET", extra_headers: dict | None = None
    ) -> FetchResult:
        method = method.upper()
        if method not in SAFE_METHODS:
            raise ValueError(f"method {method} not allowed (read-only tool)")

        url = self.scope.resolve(self.scope.origin + "/", path_or_url)
        result = FetchResult(url=url, final_url=url)
        current = url

        for hop in range(self.max_redirects + 1):
            response = self._send(method, current, result, extra_headers)
            if response is None:
                return result  # error already recorded

            result.final_url = current
            result.status = response.status_code
            result.headers = CaseInsensitiveDict(response.headers)
            result.peer = getattr(response, "peer_ip", None)
            raw, result.body_truncated = _read_limited(response)
            if result.body_truncated:
                self._interrupted(current, "body_truncated")
            result.body = raw.decode(response.encoding or "utf-8", errors="replace")

            location = response.headers.get("Location")
            if not (300 <= response.status_code < 400 and location):
                return result
            if hop == self.max_redirects:
                result.error = "too_many_redirects"
                return result
            try:
                current = self.scope.resolve(current, location)
            except OutOfScopeError:
                result.blocked_redirect = location
                return result
            result.redirects.append(current)

        return result

    def _send(self, method: str, url: str, result: FetchResult, extra_headers=None):
        if self.sent >= self.budget:
            self._interrupted(url, "budget_exhausted")
            raise BudgetExceededError(f"request budget of {self.budget} exhausted")
        if self.sent and self.delay:
            time.sleep(self.delay)
        self.sent += 1

        start = time.monotonic()
        try:
            response = self.session.request(
                method,
                url,
                timeout=self.timeout,
                allow_redirects=False,
                stream=True,  # body is read in chunks by _read_limited
                headers={"User-Agent": USER_AGENT, **(extra_headers or {})},
            )
        except requests.Timeout:
            result.error = "timeout"
        except PeerNotLoopbackError:
            result.error = "peer_not_loopback"
        except requests.ConnectionError:
            result.error = "connection_error"
        except requests.RequestException as exc:
            result.error = f"request_error: {type(exc).__name__}"
        else:
            return response
        finally:
            result.elapsed_ms = int((time.monotonic() - start) * 1000)
        self._interrupted(url, result.error)
        return None

    def _interrupted(self, url: str, reason: str) -> None:
        self.interruptions.append({"url": redact_url(url), "reason": reason})


def _read_limited(response) -> tuple[bytes, bool]:
    """Read at most MAX_BODY_BYTES while downloading; report if more was available."""
    try:
        if hasattr(response, "iter_content"):
            chunks, size, truncated = [], 0, False
            for chunk in response.iter_content(CHUNK_BYTES):
                if size + len(chunk) > MAX_BODY_BYTES:
                    chunks.append(chunk[: MAX_BODY_BYTES - size])
                    truncated = True
                    break
                chunks.append(chunk)
                size += len(chunk)
            return b"".join(chunks), truncated
        content = response.content or b""  # synthetic test responses
        return content[:MAX_BODY_BYTES], len(content) > MAX_BODY_BYTES
    finally:
        close = getattr(response, "close", None)
        if close:
            close()
