# Module: CLI entry point
# Author: <your GitHub username>
# Note: placeholder - scan logic is added module by module (R1 -> R5).

import argparse

from phantomscan import __version__

DEFAULT_TARGET = "http://127.0.0.1:3000"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="phantomscan",
        description="Scope-locked HTTP security configuration assessor (local lab only).",
    )
    parser.add_argument("--target", default=DEFAULT_TARGET, help="Target base URL (local only)")
    parser.add_argument("--version", action="version", version=f"phantomscan {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    print(f"phantomscan {__version__} - target: {args.target}")
    print("Scan modules not implemented yet.")
    return 0
