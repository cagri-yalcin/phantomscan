# Module: Evidence integrity
# Author: cagri-yalcin
#
# Writes a SHA256SUMS manifest for an evidence/output folder and verifies it.
# The format is the standard "sha256sum" format, so a reviewer can check it
# WITHOUT trusting this tool:
#   Linux/macOS:  sha256sum -c SHA256SUMS
#   Windows:      certutil -hashfile <file> SHA256   (compare by hand)
#
# The manifest itself is untrusted input when verifying (it may have been
# edited), so every line is validated before any file is opened:
#   * the line must be "<64 hex>  <relative/path>" (sha256sum text or "*" binary mode)
#   * the path must be relative, use "/" only, contain no "." / ".." parts and
#     stay inside the folder after resolution
#   * symbolic links are never followed - not in the manifest, not on disk
#   * the same path listed twice is reported, not silently overwritten

from __future__ import annotations

import hashlib
import re
from pathlib import Path, PurePosixPath

MANIFEST_NAME = "SHA256SUMS"
IGNORED = (MANIFEST_NAME, ".gitkeep")

_LINE = re.compile(r"^(?P<digest>[0-9a-fA-F]{64}) (?P<mode>[ *])(?P<name>.+)$")
_DRIVE = re.compile(r"^[A-Za-z]:")

RESULT_KEYS = ("ok", "modified", "missing", "unlisted", "malformed", "rejected", "duplicate")


class ManifestError(ValueError):
    """The folder cannot be sealed safely (e.g. it contains symbolic links)."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _has_link(folder: Path, path: Path) -> bool:
    """True if `path` or any directory between `folder` and `path` is a symlink."""
    current = path
    while True:
        if current.is_symlink():
            return True
        if current == folder or current.parent == current:
            return False
        current = current.parent


def _scan(folder: Path) -> tuple[list[Path], list[str]]:
    """Regular files under `folder` (sorted) and the relative names of any symlinks."""
    files, links = [], []
    for p in folder.rglob("*"):
        rel = p.relative_to(folder).as_posix()
        if _has_link(folder, p):
            links.append(rel)
        elif p.is_file() and p.name not in IGNORED:
            files.append(p)
    return sorted(files), sorted(links)


def write_manifest(folder: Path) -> Path:
    folder = Path(folder)
    if not folder.is_dir() or folder.is_symlink():
        raise FileNotFoundError(f"{folder} is not a directory")
    files, links = _scan(folder)
    if links:
        raise ManifestError(f"refusing to seal {folder}: symbolic links are not allowed in evidence: {links}")
    lines = [f"{sha256_file(p)}  {p.relative_to(folder).as_posix()}" for p in files]
    manifest = folder / MANIFEST_NAME
    manifest.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    return manifest


def _check_name(folder: Path, name: str) -> str | None:
    """Return a rejection reason for a manifest path, or None if it is acceptable."""
    if "\\" in name or any(ord(c) < 32 for c in name):
        return "backslash or control character"
    if name.startswith("/") or _DRIVE.match(name):
        return "absolute path"
    if any(part in ("", ".", "..") for part in name.split("/")):
        return "empty, '.' or '..' path component"
    parts = PurePosixPath(name).parts
    if parts[-1] in IGNORED:
        return "manifest cannot list itself"
    target = folder / Path(*parts)
    try:
        target.resolve().relative_to(folder.resolve())
    except ValueError:
        return "resolves outside the evidence folder"
    if _has_link(folder, target):
        return "symbolic link"
    return None


def verify_manifest(folder: Path) -> dict[str, list[str]]:
    """Check a folder against its manifest.

    Returns lists of names under: ok, modified, missing, unlisted, malformed
    (lines that are not "<sha256>  <path>"), rejected ("name: reason") and
    duplicate (paths listed more than once).
    """
    folder = Path(folder)
    manifest = folder / MANIFEST_NAME
    if manifest.is_symlink():
        raise ManifestError(f"{manifest} is a symbolic link")
    if not manifest.exists():
        raise FileNotFoundError(f"no {MANIFEST_NAME} in {folder}")

    result: dict[str, list[str]] = {key: [] for key in RESULT_KEYS}
    expected: dict[str, str] = {}
    for number, line in enumerate(manifest.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        match = _LINE.match(line)
        if not match:
            result["malformed"].append(f"line {number}")
            continue
        name, digest = match["name"], match["digest"].lower()
        reason = _check_name(folder, name)
        if reason:
            result["rejected"].append(f"{name}: {reason}")
            continue
        if name in expected:
            result["duplicate"].append(name)
            continue
        expected[name] = digest

    for name, digest in expected.items():
        path = folder / name
        if not path.is_file():
            result["missing"].append(name)
        elif sha256_file(path) != digest:
            result["modified"].append(name)
        else:
            result["ok"].append(name)

    files, links = _scan(folder)
    present = {p.relative_to(folder).as_posix() for p in files}
    result["unlisted"] = sorted(present - set(expected))
    result["rejected"] += [f"{name}: symbolic link on disk" for name in links]
    return result


def is_intact(result: dict[str, list[str]]) -> bool:
    return not any(result.get(key) for key in RESULT_KEYS if key != "ok")
