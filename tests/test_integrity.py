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
