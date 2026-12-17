import hashlib

import pytest

from phantomscan.cli import main
from phantomscan.integrity import MANIFEST_NAME, is_intact, verify_manifest, write_manifest


@pytest.fixture
def folder(tmp_path):
    (tmp_path / "a.txt").write_text("alpha")
    (tmp_path / "sub").mkdir()
    (tmp_path / "sub" / "b.png").write_bytes(b"\x89PNG data")
    (tmp_path / ".gitkeep").write_text("")
    return tmp_path


def test_manifest_uses_standard_sha256sum_format(folder):
    lines = write_manifest(folder).read_text().splitlines()
    expected = hashlib.sha256(b"alpha").hexdigest()
    assert f"{expected}  a.txt" in lines
    assert any(line.endswith("  sub/b.png") for line in lines)
    assert not any(".gitkeep" in line for line in lines)


def test_untouched_folder_verifies(folder):
    write_manifest(folder)
    assert is_intact(verify_manifest(folder))


def test_modified_file_detected(folder):
    write_manifest(folder)
    (folder / "a.txt").write_text("tampered")
    result = verify_manifest(folder)
    assert result["modified"] == ["a.txt"] and not is_intact(result)


def test_deleted_file_detected(folder):
    write_manifest(folder)
    (folder / "a.txt").unlink()
    assert verify_manifest(folder)["missing"] == ["a.txt"]


def test_added_file_detected(folder):
    write_manifest(folder)
    (folder / "new.txt").write_text("x")
    assert verify_manifest(folder)["unlisted"] == ["new.txt"]


def test_missing_manifest_raises(folder):
    with pytest.raises(FileNotFoundError):
        verify_manifest(folder)


def test_cli_seal_and_verify(folder, capsys):
    assert main(["--seal", str(folder)]) == 0
    assert (folder / MANIFEST_NAME).exists()
    assert main(["--verify", str(folder)]) == 0
    (folder / "a.txt").write_text("tampered")
    assert main(["--verify", str(folder)]) == 1
    assert "MODIFIED" in capsys.readouterr().out


# --- feedback 02: the manifest is untrusted input ---------------------------

import os

from phantomscan.integrity import ManifestError

DIGEST = hashlib.sha256(b"alpha").hexdigest()


def write_raw_manifest(folder, *lines):
    (folder / MANIFEST_NAME).write_text("\n".join(lines) + "\n", encoding="utf-8")


def symlinks_supported(tmp_path):
    try:
        os.symlink(tmp_path / "x", tmp_path / "probe-link")
    except (OSError, NotImplementedError):
        return False
    (tmp_path / "probe-link").unlink()
    return True


@pytest.mark.parametrize("name, reason", [
    ("../outside.txt", "'..'"),
    ("sub/../../outside.txt", "'..'"),
    ("/etc/passwd", "absolute"),
    ("C:/Windows/win.ini", "absolute"),
    ("sub\\b.png", "backslash"),
    ("./a.txt", "'.'"),
    ("sub//b.png", "empty"),
    ("SHA256SUMS", "itself"),
])
def test_unsafe_manifest_paths_rejected_without_opening_them(folder, name, reason):
    (folder.parent / "outside.txt").write_text("secret outside the evidence folder")
    write_raw_manifest(folder, f"{DIGEST}  a.txt", f"{DIGEST}  {name}")
    result = verify_manifest(folder)
    assert any(r.startswith(name) and reason in r for r in result["rejected"])
    assert result["ok"] == ["a.txt"]
    assert not is_intact(result)


@pytest.mark.parametrize("line", ["not a hash  a.txt", f"{DIGEST[:63]}  a.txt", f"{DIGEST}a.txt",
                                  f"{DIGEST}\ta.txt", "garbage"])
def test_malformed_lines_reported(folder, line):
    write_raw_manifest(folder, line)
    result = verify_manifest(folder)
    assert result["malformed"] == ["line 1"] and not is_intact(result)


def test_duplicate_entries_reported(folder):
    write_manifest(folder)
    manifest = folder / MANIFEST_NAME
    manifest.write_text(manifest.read_text() + f"{'0' * 64}  a.txt\n", encoding="utf-8")
    result = verify_manifest(folder)
    assert result["duplicate"] == ["a.txt"]
    assert "a.txt" in result["ok"]          # the first entry is the one checked
    assert not is_intact(result)


def test_binary_mode_marker_accepted(folder):
    write_manifest(folder)
    manifest = folder / MANIFEST_NAME
    manifest.write_text(manifest.read_text().replace("  a.txt", " *a.txt"), encoding="utf-8")
    assert is_intact(verify_manifest(folder))


def test_uppercase_digest_accepted(folder):
    write_manifest(folder)
    manifest = folder / MANIFEST_NAME
    manifest.write_text(manifest.read_text().upper().replace("A.TXT", "a.txt").replace("SUB/B.PNG", "sub/b.png"),
                        encoding="utf-8")
    assert is_intact(verify_manifest(folder))


def test_seal_refuses_symlinks(folder, tmp_path):
    if not symlinks_supported(tmp_path):
        pytest.skip("symlinks not available on this system")
    outside = tmp_path.parent / "outside-target.txt"
    outside.write_text("x")
    os.symlink(outside, folder / "link.txt")
    with pytest.raises(ManifestError, match="symbolic links"):
        write_manifest(folder)
    assert main(["--seal", str(folder)]) == 1


def test_verify_reports_symlink_listed_or_on_disk(folder, tmp_path):
    if not symlinks_supported(tmp_path):
        pytest.skip("symlinks not available on this system")
    write_manifest(folder)
    outside = tmp_path.parent / "outside-target2.txt"
    outside.write_text("alpha")
    os.symlink(outside, folder / "link.txt")
    manifest = folder / MANIFEST_NAME
    manifest.write_text(manifest.read_text() + f"{DIGEST}  link.txt\n", encoding="utf-8")
    result = verify_manifest(folder)
    assert any(r.startswith("link.txt") and "symbolic link" in r for r in result["rejected"])
    assert "link.txt" not in result["ok"] and not is_intact(result)


def test_symlinked_manifest_refused(folder, tmp_path):
    if not symlinks_supported(tmp_path):
        pytest.skip("symlinks not available on this system")
    real = tmp_path.parent / "real-manifest"
    real.write_text(f"{DIGEST}  a.txt\n")
    os.symlink(real, folder / MANIFEST_NAME)
    with pytest.raises(ManifestError):
        verify_manifest(folder)
    assert main(["--verify", str(folder)]) == 1


def test_cli_prints_new_categories(folder, capsys):
    write_raw_manifest(folder, f"{DIGEST}  a.txt", f"{DIGEST}  ../x", "junk", f"{DIGEST}  a.txt")
    assert main(["--verify", str(folder)]) == 1
    out = capsys.readouterr().out
    for label in ("[REJECTED ]", "[MALFORMED]", "[DUPLICATE]", "NOT INTACT"):
        assert label in out


def test_real_evidence_folder_still_verifies():
    from pathlib import Path
    evidence = Path(__file__).resolve().parent.parent / "evidence"
    assert is_intact(verify_manifest(evidence))
