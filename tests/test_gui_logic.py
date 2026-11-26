from __future__ import annotations

from pathlib import Path

import pytest

from seal import crypto
from seal.gui.logic import (
    ONE_FILE_ONLY,
    Mode,
    initial_file_from_argv,
    mode_for_file,
    pick_dropped_file,
    suggest_output,
    validate_job,
)

PASSWORD = "a long passphrase"


@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crypto, "SCRYPT_LOG2_N", 14)


def test_mode_labels_round_trip() -> None:
    assert [m.label for m in Mode] == ["Encrypt", "Decrypt"]
    for mode in Mode:
        assert Mode.from_label(mode.label) is mode


@pytest.mark.parametrize(
    ("name", "mode", "expected"),
    [
        ("report.pdf", Mode.ENCRYPT, "report.pdf.seal"),
        ("report.pdf.seal", Mode.DECRYPT, "report.pdf"),
        ("REPORT.PDF.SEAL", Mode.DECRYPT, "REPORT.PDF"),
        ("backup.bin", Mode.DECRYPT, "backup.bin.decrypted"),
        (".seal", Mode.DECRYPT, ".seal.decrypted"),
    ],
)
def test_suggest_output(tmp_path: Path, name: str, mode: Mode, expected: str) -> None:
    assert suggest_output(tmp_path / name, mode) == tmp_path / expected


def test_mode_for_file_uses_content_not_extension(tmp_path: Path) -> None:
    plain = tmp_path / "looks-encrypted.seal"
    plain.write_bytes(b"just text")
    src = tmp_path / "doc.txt"
    src.write_bytes(b"hello")
    enc = tmp_path / "renamed.txt"
    crypto.encrypt_file(src, enc, PASSWORD)
    assert mode_for_file(plain) is Mode.ENCRYPT
    assert mode_for_file(enc) is Mode.DECRYPT


def test_initial_file_from_argv(tmp_path: Path) -> None:
    f = tmp_path / "a.txt"
    f.write_text("x")
    assert initial_file_from_argv([]) is None
    assert initial_file_from_argv(["-psn_0_12345", str(f)]) == f.resolve()
    assert initial_file_from_argv([str(tmp_path / "missing.txt")]) is None
    assert initial_file_from_argv([str(tmp_path)]) is None  # folders not supported yet


# ------------------------------------------------------------- validate_job --


@pytest.fixture
def plain_file(tmp_path: Path) -> Path:
    f = tmp_path / "doc.txt"
    f.write_text("hello")
    return f


@pytest.fixture
def seal_file(tmp_path: Path, plain_file: Path) -> Path:
    enc = tmp_path / "doc.txt.seal"
    crypto.encrypt_file(plain_file, enc, PASSWORD)
    return enc


def test_valid_encrypt_job(plain_file: Path) -> None:
    out = plain_file.with_name("doc.txt.seal")
    assert validate_job(Mode.ENCRYPT, plain_file, out, PASSWORD, PASSWORD) is None


def test_valid_decrypt_job(seal_file: Path, tmp_path: Path) -> None:
    assert validate_job(Mode.DECRYPT, seal_file, tmp_path / "out.txt", PASSWORD, "") is None


@pytest.mark.parametrize(
    ("password", "confirmation", "message"),
    [
        ("short", "short", "at least 10 characters"),
        (PASSWORD, PASSWORD + "x", "do not match"),
    ],
)
def test_encrypt_password_errors(
    plain_file: Path, password: str, confirmation: str, message: str
) -> None:
    error = validate_job(
        Mode.ENCRYPT, plain_file, plain_file.with_suffix(".seal"), password, confirmation
    )
    assert error is not None and message in error


def test_decrypt_needs_password(seal_file: Path, tmp_path: Path) -> None:
    error = validate_job(Mode.DECRYPT, seal_file, tmp_path / "out.txt", "", "")
    assert error == "Please enter the password."


def test_decrypt_rejects_non_seal_file(plain_file: Path, tmp_path: Path) -> None:
    error = validate_job(Mode.DECRYPT, plain_file, tmp_path / "out.txt", PASSWORD, "")
    assert error == "This is not a Seal file."


@pytest.mark.parametrize(
    ("case", "message"),
    [
        ("missing_input", "does not exist"),
        ("input_is_folder", "not a folder"),
        ("output_is_folder", "is a folder"),
        ("same_file", "must be different"),
        ("missing_output_folder", "folder does not exist"),
    ],
)
def test_path_errors(tmp_path: Path, plain_file: Path, case: str, message: str) -> None:
    in_path, out_path = {
        "missing_input": (tmp_path / "nope.txt", tmp_path / "nope.txt.seal"),
        "input_is_folder": (tmp_path, tmp_path / "x.seal"),
        "output_is_folder": (plain_file, tmp_path),
        "same_file": (plain_file, plain_file),
        "missing_output_folder": (plain_file, tmp_path / "missing" / "x.seal"),
    }[case]
    error = validate_job(Mode.ENCRYPT, in_path, out_path, PASSWORD, PASSWORD)
    assert error is not None and message in error


# -------------------------------------------------------- pick_dropped_file --


def test_pick_dropped_single_file(plain_file: Path) -> None:
    assert pick_dropped_file([str(plain_file)]) == (plain_file, None)


def test_pick_dropped_nothing() -> None:
    assert pick_dropped_file([]) == (None, None)


def test_pick_dropped_rejects_several_files_and_folders(plain_file: Path, tmp_path: Path) -> None:
    other = tmp_path / "other.txt"
    other.write_text("x")
    assert pick_dropped_file([str(plain_file), str(other)]) == (None, ONE_FILE_ONLY)
    assert pick_dropped_file([str(tmp_path)]) == (None, ONE_FILE_ONLY)


def test_pick_dropped_missing_file(tmp_path: Path) -> None:
    path, message = pick_dropped_file([str(tmp_path / "gone.txt")])
    assert path is None and message is not None
