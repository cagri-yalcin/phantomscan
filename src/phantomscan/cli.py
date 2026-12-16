# Module: CLI entry point
# Author: cagri-yalcin

import argparse
import sys
from pathlib import Path

from phantomscan import __version__
from phantomscan.findings import Status, utc_now
from phantomscan.http_client import SafeClient
from phantomscan.integrity import is_intact, verify_manifest, write_manifest
from phantomscan.diff import diff_reports, format_diff, load_report, write_diff_json
from phantomscan.report.builder import build_report
from phantomscan.report.sarif import write_sarif
from phantomscan.report.writers import write_html, write_json
from phantomscan.scanner import ALL_CHECKS, run_scan
from phantomscan.scope import OutOfScopeError, Scope

DEFAULT_TARGET = "http://127.0.0.1:3000"

EXIT_OK = 0
EXIT_INTEGRITY = 1
EXIT_SCOPE = 2
EXIT_UNREACHABLE = 3
EXIT_REGRESSION = 4  # --diff: the "after" scan has a failure the "before" scan did not

ICONS = {Status.FAIL: "[FAIL]", Status.PASS: "[PASS]", Status.INCONCLUSIVE: "[ ?? ]"}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phantomscan",
        description="Scope-locked HTTP security configuration assessor (local lab only).",
    )
    parser.add_argument("--target", default=DEFAULT_TARGET, help="Target base URL (local only)")
    parser.add_argument("--budget", type=int, default=50, help="Max HTTP requests (default 50)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Per-request timeout in seconds")
    parser.add_argument("--out", default="out", help="Output directory for report.json / report.html")
    parser.add_argument("--no-report", action="store_true", help="Console output only")
    parser.add_argument("--seal", metavar="DIR", help="Write a SHA256SUMS manifest for DIR and exit")
    parser.add_argument("--verify", metavar="DIR", help="Verify DIR against its SHA256SUMS and exit")
    parser.add_argument("--sarif", action="store_true", help="Also write report.sarif (SARIF 2.1.0)")
    parser.add_argument("--diff", nargs=2, metavar=("BEFORE", "AFTER"),
                        help="Compare two report.json files (sends no traffic) and exit")
    parser.add_argument("--version", action="version", version=f"phantomscan {__version__}")
    return parser


def main(argv: list[str] | None = None, client: SafeClient | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.seal:
        print(f"[integrity] wrote {write_manifest(Path(args.seal))}")
        return EXIT_OK
    if args.verify:
        return _verify(Path(args.verify))
    if args.diff:
        return _diff(Path(args.diff[0]), Path(args.diff[1]), None if args.no_report else Path(args.out))

    try:
        scope = Scope.from_target(args.target)
    except OutOfScopeError as exc:
        print(f"[scope] REFUSED: {exc}", file=sys.stderr)
        return EXIT_SCOPE

    client = client or SafeClient(scope, budget=args.budget, timeout=args.timeout)
    print(f"phantomscan {__version__} - scope: {scope.origin} - budget: {client.budget}\n")
    started = utc_now()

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

    meta = {
        "target": scope.origin,
        "started": started,
        "finished": utc_now(),
        "requests_used": client.sent,
        "budget": client.budget,
        "timeout_s": client.timeout,
    }
    report = build_report(findings, ALL_CHECKS, meta)
    s = report["summary"]
    print(f"\nSummary: {s['fail']} fail, {s['pass']} pass, {s['inconclusive']} inconclusive, "
          f"{s['not_applicable']} not applicable, {s['duplicates_dropped']} duplicates dropped")
    print(f"[budget] {client.sent}/{client.budget} requests used")

    if not args.no_report:
        out = Path(args.out)
        print(f"[report] {write_json(report, out / 'report.json')}")
        print(f"[report] {write_html(report, out / 'report.html')}")
        if args.sarif:
            print(f"[report] {write_sarif(report, out / 'report.sarif')}")
        print(f"[integrity] {write_manifest(out)}")
    return EXIT_OK


def _verify(folder: Path) -> int:
    try:
        result = verify_manifest(folder)
    except FileNotFoundError as exc:
        print(f"[integrity] {exc}", file=sys.stderr)
        return EXIT_INTEGRITY
    for label, key in (("OK", "ok"), ("MODIFIED", "modified"), ("MISSING", "missing"), ("UNLISTED", "unlisted")):
        for name in result[key]:
            print(f"[{label:<8}] {name}")
    intact = is_intact(result)
    print(f"[integrity] {'INTACT' if intact else 'NOT INTACT'}: {len(result['ok'])} file(s) verified")
    return EXIT_OK if intact else EXIT_INTEGRITY


def _diff(before_path: Path, after_path: Path, out: Path | None) -> int:
    try:
        result = diff_reports(load_report(before_path), load_report(after_path))
    except (OSError, ValueError) as exc:
        print(f"[diff] {exc}", file=sys.stderr)
        return EXIT_INTEGRITY
    print(format_diff(result))
    if out is not None:
        print(f"[report] {write_diff_json(result, out / 'diff.json')}")
    return EXIT_REGRESSION if result["regression"] else EXIT_OK
