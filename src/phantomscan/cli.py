# Module: CLI entry point
# Author: cagri-yalcin

import argparse
import sys

from phantomscan import __version__
from phantomscan.findings import Status
from phantomscan.http_client import SafeClient
from phantomscan.scanner import run_scan
from phantomscan.scope import OutOfScopeError, Scope

DEFAULT_TARGET = "http://127.0.0.1:3000"

EXIT_OK = 0
EXIT_SCOPE = 2
EXIT_UNREACHABLE = 3

ICONS = {Status.FAIL: "[FAIL]", Status.PASS: "[PASS]", Status.INCONCLUSIVE: "[ ?? ]"}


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
    print(f"phantomscan {__version__} - scope: {scope.origin} - budget: {client.budget}\n")

    # Reachability pre-check: if the target is down, say so instead of
    # producing a report full of INCONCLUSIVE results.
    first = client.fetch("/")
    if not first.ok:
        print(f"[fetch] {first.url} -> {first.error}", file=sys.stderr)
        return EXIT_UNREACHABLE

    findings = run_scan(client)

    for status in (Status.FAIL, Status.INCONCLUSIVE, Status.PASS):
        for f in findings.by_status(status):
            sev = f"{f.severity.value:<6}" if status is Status.FAIL else "      "
            print(f"{ICONS[status]} {sev} {f.check_id:<12} {f.title}  <{f.url}>")
            print(f"                {f.evidence}")

    s = findings.summary()
    print(f"\nSummary: {s['fail']} fail, {s['pass']} pass, {s['inconclusive']} inconclusive, "
          f"{s['duplicates_dropped']} duplicates dropped")
    print(f"[budget] {client.sent}/{client.budget} requests used")
    return EXIT_OK
