# Module: Scope control (R1)
# Author: cagri-yalcin
#
# Every URL the tool touches - the initial target AND every redirect target -
# must pass through Scope.check(). Anything that is not exactly the local lab
# target is rejected with a reason.

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

# Only these literal host strings are accepted. Alternative loopback spellings
# such as "127.1", "2130706433", "0x7f.0.0.1" or "[::1]" are rejected on
# purpose: different parsers resolve them differently, and a strict allow-list
# is easier to reason about than trying to normalise every encoding.
ALLOWED_HOSTS = frozenset({"127.0.0.1", "localhost"})
ALLOWED_SCHEMES = frozenset({"http", "https"})
DEFAULT_PORTS = {"http": 80, "https": 443}


class OutOfScopeError(ValueError):
    """Raised when a URL is outside the permitted lab scope."""


@dataclass(frozen=True)
class Scope:
    """The single local origin (scheme, host, port) the tool may talk to."""

    scheme: str
    host: str
    port: int

    @classmethod
    def from_target(cls, target: str) -> "Scope":
        """Build a scope from the user-supplied target, validating it strictly."""
        scheme, host, port = _parse_origin(target)
        return cls(scheme=scheme, host=host, port=port)

    @property
    def origin(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"

    def check(self, url: str) -> str:
        """Return the URL if it is in scope, otherwise raise OutOfScopeError."""
        scheme, host, port = _parse_origin(url)
        if (scheme, host, port) != (self.scheme, self.host, self.port):
            raise OutOfScopeError(
                f"{url!r} is outside scope {self.origin} "
                f"(got {scheme}://{host}:{port})"
            )
        return url

    def is_in_scope(self, url: str) -> bool:
        try:
            self.check(url)
        except OutOfScopeError:
            return False
        return True

    def resolve(self, base_url: str, location: str) -> str:
        """Resolve a (possibly relative) redirect Location and check it."""
        return self.check(urljoin(base_url, location))


def _parse_origin(url: str) -> tuple[str, str, int]:
    if not isinstance(url, str) or not url.strip():
        raise OutOfScopeError("empty URL")
    if any(ch in url for ch in ("\\", "\r", "\n", "\t", " ")):
        # Backslashes and whitespace are parsed inconsistently by browsers and
        # libraries - a classic way to smuggle a different host past a check.
        raise OutOfScopeError(f"{url!r} contains forbidden characters")

    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise OutOfScopeError(f"{url!r}: scheme {scheme or '(none)'!r} not allowed")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        # e.g. http://127.0.0.1@evil.example/ - the real host is evil.example
        raise OutOfScopeError(f"{url!r}: credentials/userinfo in URL not allowed")

    host = (parts.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise OutOfScopeError(f"{url!r}: host {host or '(none)'!r} not in allow-list")

    try:
        port = parts.port or DEFAULT_PORTS[scheme]
    except ValueError as exc:  # invalid port such as :99999 or :abc
        raise OutOfScopeError(f"{url!r}: invalid port") from exc

    return scheme, host, port
