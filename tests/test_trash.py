from __future__ import annotations

import os
import sys
import threading
from pathlib import Path

import pytest

from seal import crypto, platform, trash

PASSWORD = "correct horse battery"


@pytest.fixture
def trashed(monkeypatch: pytest.MonkeyPatch) -> list[Path]:
    """Record instead of really moving to the Trash."""
    moved: list[Path] = []
    monkeypatch.setattr(trash, "move_to_trash", moved.append)
    return moved


def _encrypt(original: Path) -> tuple[Path, trash.Snapshot]:
    before = trash.snapshot(original)
    enc = original.with_name(original.name + ".seal")
    crypto.encrypt_file(original, enc, PASSWORD)
    return enc, before


@pytest.fixture
def doc(tmp_path: Path) -> Path:
    f = tmp_path / "report.pdf"
    f.write_bytes(b"secret report" * 10_000)
    return f


def test_moves_original_after_check(doc: Path, trashed: list[Path]) -> None:
    enc, before = _encrypt(doc)
    trash.trash_original(doc, enc, PASSWORD, before)
    assert trashed == [doc]


def test_folder(tmp_path: Path, trashed: list[Path]) -> None:
    folder = tmp_path / "Photos"
    (folder / "2026").mkdir(parents=True)
    (folder / "2026" / "a.jpg").write_bytes(b"jpeg")
    enc, before = _encrypt(folder)
    trash.trash_original(folder, enc, PASSWORD, before)
    assert trashed == [folder]


def test_damaged_encrypted_file_keeps_original(doc: Path, trashed: list[Path]) -> None:
    enc, before = _encrypt(doc)
    enc.write_bytes(enc.read_bytes()[:-1])
    with pytest.raises(trash.NotMoved, match="didn't pass the check"):
        trash.trash_original(doc, enc, PASSWORD, before)
    assert trashed == []


def test_changed_original_is_kept(doc: Path, trashed: list[Path]) -> None:
    enc, before = _encrypt(doc)
    doc.write_bytes(b"edited while encrypting")
    with pytest.raises(trash.NotMoved, match="changed while"):
        trash.trash_original(doc, enc, PASSWORD, before)
    assert trashed == []


def test_changed_file_inside_folder_is_noticed(tmp_path: Path, trashed: list[Path]) -> None:
    folder = tmp_path / "Photos"
    (folder / "sub").mkdir(parents=True)
    inner = folder / "sub" / "a.txt"
    inner.write_bytes(b"one")
    enc, before = _encrypt(folder)
    inner.write_bytes(b"two!")
    with pytest.raises(trash.NotMoved, match="changed while"):
        trash.trash_original(folder, enc, PASSWORD, before)
    (folder / "sub" / "new.txt").write_bytes(b"")
    assert trash.snapshot(folder) != before
    assert trashed == []


def test_mismatched_encrypted_file_keeps_original(
    doc: Path, tmp_path: Path, trashed: list[Path]
) -> None:
    other = tmp_path / "other.txt"
    other.write_bytes(b"other")
    enc, _ = _encrypt(other)
    with pytest.raises(trash.NotMoved, match="doesn't match"):
        trash.trash_original(doc, enc, PASSWORD, trash.snapshot(doc))
    assert trashed == []


def test_trash_failure_keeps_original(doc: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(path: Path) -> None:
        raise platform.TrashError("it couldn't be moved to the Trash (no Trash on this drive)")

    monkeypatch.setattr(trash, "move_to_trash", fail)
    enc, before = _encrypt(doc)
    with pytest.raises(trash.NotMoved, match="no Trash on this drive"):
        trash.trash_original(doc, enc, PASSWORD, before)
    assert doc.exists()


def test_cancel_keeps_original(doc: Path, trashed: list[Path]) -> None:
    enc, before = _encrypt(doc)
    cancel = threading.Event()
    cancel.set()
    with pytest.raises(trash.NotMoved, match="cancelled"):
        trash.trash_original(doc, enc, PASSWORD, before, cancel=cancel)
    assert trashed == []


def test_keyfile_used_for_the_check(doc: Path, tmp_path: Path, trashed: list[Path]) -> None:
    key = tmp_path / "key"
    key.write_bytes(b"key")
    before = trash.snapshot(doc)
    enc = tmp_path / "x.seal"
    crypto.encrypt_file(doc, enc, PASSWORD, keyfile=key)
    trash.trash_original(doc, enc, PASSWORD, before, keyfile=key)
    assert trashed == [doc]


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS Trash API")
def test_mac_trash_reports_errors(tmp_path: Path) -> None:
    # Only the error path: a passing test must not fill the real Trash.
    with pytest.raises(platform.TrashError, match="couldn't be moved to the Trash"):
        platform.move_to_trash(tmp_path / "does-not-exist.txt")


def test_snapshot_ignores_access_but_sees_mtime(doc: Path) -> None:
    before = trash.snapshot(doc)
    doc.read_bytes()
    assert trash.snapshot(doc) == before
    st = doc.stat()
    os.utime(doc, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))
    assert trash.snapshot(doc) != before


# ------------------------------------------------------ after decrypting --


def _decrypt(enc: Path, out: Path) -> tuple[Path, trash.Snapshot]:
    before = trash.snapshot(enc)
    return crypto.decrypt_file(enc, out, PASSWORD).path, before


def test_trash_encrypted_after_decrypt(doc: Path, tmp_path: Path, trashed: list[Path]) -> None:
    enc, _ = _encrypt(doc)
    restored, before = _decrypt(enc, tmp_path / "restored.pdf")
    trash.trash_encrypted(enc, before, restored)
    assert trashed == [enc]


def test_trash_encrypted_keeps_changed_file(doc: Path, tmp_path: Path, trashed: list[Path]) -> None:
    enc, _ = _encrypt(doc)
    restored, before = _decrypt(enc, tmp_path / "restored.pdf")
    st = enc.stat()
    os.utime(enc, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))
    with pytest.raises(trash.NotMoved, match="changed while"):
        trash.trash_encrypted(enc, before, restored)
    assert trashed == []


def test_trash_encrypted_needs_the_result(doc: Path, tmp_path: Path, trashed: list[Path]) -> None:
    enc, _ = _encrypt(doc)
    with pytest.raises(trash.NotMoved, match="couldn't be found"):
        trash.trash_encrypted(enc, trash.snapshot(enc), tmp_path / "missing.pdf")
    assert trashed == []


def test_trash_encrypted_failure(
    doc: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fail(path: Path) -> None:
        raise platform.TrashError("it couldn't be moved to the Trash (read-only drive)")

    monkeypatch.setattr(trash, "move_to_trash", fail)
    enc, _ = _encrypt(doc)
    restored, before = _decrypt(enc, tmp_path / "restored.pdf")
    with pytest.raises(trash.NotMoved, match="read-only drive"):
        trash.trash_encrypted(enc, before, restored)
    assert enc.exists()
