# Module: Evidence integrity
# Author: cagri-yalcin
#
# Writes a SHA256SUMS manifest for an evidence/output folder and verifies it.
# The format is the standard "sha256sum" format, so a reviewer can check it
# WITHOUT trusting this tool:
#   Linux/macOS:  sha256sum -c SHA256SUMS
#   Windows:      certutil -hashfile <file> SHA256   (compare by hand)

from __future__ import annotations

import hashlib
from pathlib import Path

MANIFEST_NAME = "SHA256SUMS"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _files(folder: Path) -> list[Path]:
    return sorted(
        p for p in folder.rglob("*")
        if p.is_file() and p.name not in (MANIFEST_NAME, ".gitkeep")
    )


def write_manifest(folder: Path) -> Path:
    folder = Path(folder)
    if not folder.is_dir():
        raise FileNotFoundError(f"{folder} is not a directory")
    lines = [f"{sha256_file(p)}  {p.relative_to(folder).as_posix()}" for p in _files(folder)]
    manifest = folder / MANIFEST_NAME
    manifest.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return manifest


def verify_manifest(folder: Path) -> dict[str, list[str]]:
    """Return {'ok': [...], 'modified': [...], 'missing': [...], 'unlisted': [...]}."""
    folder = Path(folder)
    manifest = folder / MANIFEST_NAME
    if not manifest.exists():
        raise FileNotFoundError(f"no {MANIFEST_NAME} in {folder}")

    expected: dict[str, str] = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, _, name = line.partition("  ")
            expected[name.strip()] = digest.strip()

    result: dict[str, list[str]] = {"ok": [], "modified": [], "missing": [], "unlisted": []}
    for name, digest in expected.items():
        path = folder / name
        if not path.is_file():
            result["missing"].append(name)
        elif sha256_file(path) != digest:
            result["modified"].append(name)
        else:
            result["ok"].append(name)
    present = {p.relative_to(folder).as_posix() for p in _files(folder)}
    result["unlisted"] = sorted(present - set(expected))
    return result


def is_intact(result: dict[str, list[str]]) -> bool:
    return not (result["modified"] or result["missing"] or result["unlisted"])
