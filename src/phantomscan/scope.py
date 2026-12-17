# Module: Scope control (R1)
# Author: cagri-yalcin
#
# Every URL the tool touches - the initial target AND every redirect target -
# must pass through Scope.check(). Anything that is not exactly the local lab
# target is rejected with a reason.

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urljoin, urlsplit

# Only these literal host strings are accepted. Alternative loopback spellings
# such as "127.1", "2130706433", "0x7f.0.0.1" or "[::1]" are rejected on
# purpose: different parsers resolve them differently, and a strict allow-list
# is easier to reason about than trying to normalise every encoding.
ALLOWED_HOSTS = frozenset({"127.0.0.1", "localhost"})

# Challenge mode (the default) accepts exactly the common target announced in
# the challenge guide: http://127.0.0.1:3000 (or its localhost spelling).
# Any other local port needs an explicit opt-in (--lab), e.g. the hardened
# copy on 127.0.0.1:8080 used for the before/after comparison.
CHALLENGE_SCHEME = "http"
CHALLENGE_PORT = 3000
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
    def from_target(cls, target: str, *, lab: bool = False) -> "Scope":
        """Build a scope from the user-supplied target, validating it strictly.

        Without ``lab`` only the challenge target (http on port 3000) is
        accepted; with ``lab`` any port on the same two loopback host names.
        """
        scheme, host, port = _parse_origin(target)
        if not lab and (scheme, port) != (CHALLENGE_SCHEME, CHALLENGE_PORT):
            raise OutOfScopeError(
                f"{target!r}: challenge mode only allows "
                f"{CHALLENGE_SCHEME}://127.0.0.1:{CHALLENGE_PORT} (or localhost); "
                "use --lab to scan another local port"
            )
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

    def check_resolution(self, resolver=None) -> list[str]:
        """Make sure the host name resolves ONLY to loopback addresses.

        "127.0.0.1" needs no lookup; "localhost" is normally loopback but a
        tampered hosts file or resolver could point it elsewhere. Returns the
        resolved addresses, raises OutOfScopeError otherwise.
        """
        if self.host == "127.0.0.1":
            return ["127.0.0.1"]
        resolver = resolver or socket.getaddrinfo
        try:
            infos = resolver(self.host, self.port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise OutOfScopeError(f"{self.host!r} could not be resolved: {exc}") from exc
        addresses = sorted({info[4][0] for info in infos})
        if not addresses or not all(is_loopback_ip(a) for a in addresses):
            raise OutOfScopeError(f"{self.host!r} resolves to non-loopback address(es): {addresses}")
        return addresses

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


def is_loopback_ip(address: str) -> bool:
    """True for 127.0.0.0/8 and ::1 (with an optional IPv6 zone id stripped)."""
    try:
        return ipaddress.ip_address(address.split("%", 1)[0]).is_loopback
    except ValueError:
        return False
