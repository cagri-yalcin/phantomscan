# Module: Safe HTTP client (R1)
# Author: cagri-yalcin
#
# Wraps requests with lab-safe defaults:
#   * every URL (including each redirect hop) is checked against the Scope
#   * redirects are followed manually, never automatically
#   * only GET and HEAD - the tool never changes server state
#   * a hard request budget and a per-request timeout
#   * a small delay between requests (no flooding)
# Network errors are returned as data, not raised, so one failed request
# becomes an "inconclusive" check instead of crashing the scan.

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

import requests
from requests.structures import CaseInsensitiveDict

from phantomscan.scope import OutOfScopeError, Scope

SAFE_METHODS = frozenset({"GET", "HEAD"})
MAX_BODY_BYTES = 64 * 1024  # kept in memory only, never written to disk
USER_AGENT = "phantomscan/0.1 (local lab assessment)"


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
        if budget < 1:
            raise ValueError("budget must be at least 1")
        self.scope = scope
        self.budget = budget
        self.timeout = timeout
        self.max_redirects = max_redirects
        self.delay = delay
        self.session = session or requests.Session()
        self.sent = 0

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
            result.body = response.content[:MAX_BODY_BYTES].decode(
                response.encoding or "utf-8", errors="replace"
            )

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
                headers={"User-Agent": USER_AGENT, **(extra_headers or {})},
            )
        except requests.Timeout:
            result.error = "timeout"
            return None
        except requests.ConnectionError:
            result.error = "connection_error"
            return None
        except requests.RequestException as exc:
            result.error = f"request_error: {type(exc).__name__}"
            return None
        finally:
            result.elapsed_ms = int((time.monotonic() - start) * 1000)
        return response
