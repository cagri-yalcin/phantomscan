# Module: CLI entry point
# Author: cagri-yalcin

import argparse
import sys

from phantomscan import __version__
from phantomscan.http_client import SafeClient
from phantomscan.scope import OutOfScopeError, Scope

DEFAULT_TARGET = "http://127.0.0.1:3000"

EXIT_OK = 0
EXIT_SCOPE = 2
EXIT_UNREACHABLE = 3


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phantomscan",
        description="Scope-locked HTTP security configuration assessor (local lab only).",
    )
    parser.add_argument("--target", default=DEFAULT_TARGET, help="Target base URL (local only)")
    parser.add_argument("--budget", type=int, default=50, help="Max HTTP requests (default 50)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Per-request timeout in seconds")
    parser.add_argument("--version", action="version", version=f"phantomscan {__version__}")
    return parser


def main(argv: list[str] | None = None, client: SafeClient | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        scope = Scope.from_target(args.target)
    except OutOfScopeError as exc:
        print(f"[scope] REFUSED: {exc}", file=sys.stderr)
        return EXIT_SCOPE

    client = client or SafeClient(scope, budget=args.budget, timeout=args.timeout)
    print(f"phantomscan {__version__} - scope: {scope.origin} - budget: {client.budget}")

    result = client.fetch("/")
    if not result.ok:
        print(f"[fetch] {result.url} -> {result.error}", file=sys.stderr)
        return EXIT_UNREACHABLE

    print(f"[fetch] {result.final_url} -> HTTP {result.status}, {len(result.headers)} headers")
    if result.blocked_redirect:
        print(f"[scope] blocked out-of-scope redirect to {result.blocked_redirect!r}")
    print(f"[budget] {client.sent}/{client.budget} requests used")
    print("Analysis modules not implemented yet.")
    return EXIT_OK
