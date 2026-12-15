"""Synthetic HTTP layer for tests - no real network traffic is ever sent."""

from __future__ import annotations

from requests.structures import CaseInsensitiveDict


class FakeResponse:
    def __init__(self, status_code=200, headers=None, body=b"", encoding="utf-8"):
        self.status_code = status_code
        self.headers = CaseInsensitiveDict(headers or {})
        self.content = body
        self.encoding = encoding


class FakeSession:
    """Returns queued responses (or raises queued exceptions) in order and
    records every request so tests can assert exactly what was sent."""

    def __init__(self, *responses, default=None):
        self.queue = list(responses)
        self.default = default  # returned when the queue is empty
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        if not self.queue and self.default is not None:
            return self.default
        if not self.queue:
            raise AssertionError(f"unexpected request: {method} {url}")
        item = self.queue.pop(0)
        if isinstance(item, Exception):
            raise item
        return item
