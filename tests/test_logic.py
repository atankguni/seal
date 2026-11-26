from __future__ import annotations

from pathlib import Path

import pytest

from seal import crypto, strength
from seal.logic import (
    DECRYPT,
    ENCRYPT,
    initial_file_from_argv,
    mode_for_file,
    suggest_output,
)


@pytest.mark.parametrize(
    ("name", "mode", "expected"),
    [
        ("report.pdf", ENCRYPT, "report.pdf.seal"),
        ("report.pdf.seal", DECRYPT, "report.pdf"),
        ("REPORT.PDF.SEAL", DECRYPT, "REPORT.PDF"),
        ("backup.bin", DECRYPT, "backup.bin.decrypted"),
        (".seal", DECRYPT, ".seal.decrypted"),
    ],
)
def test_suggest_output(tmp_path: Path, name: str, mode: str, expected: str) -> None:
    assert suggest_output(tmp_path / name, mode) == tmp_path / expected


def test_mode_for_file_uses_content_not_extension(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crypto, "SCRYPT_LOG2_N", 14)
    plain = tmp_path / "looks-encrypted.seal"
    plain.write_bytes(b"just text")
    src = tmp_path / "doc.txt"
    src.write_bytes(b"hello")
    enc = tmp_path / "renamed.txt"
    crypto.encrypt_file(src, enc, "a long passphrase")
    assert mode_for_file(plain) == ENCRYPT
    assert mode_for_file(enc) == DECRYPT


def test_initial_file_from_argv(tmp_path: Path) -> None:
    f = tmp_path / "a.txt"
    f.write_text("x")
    assert initial_file_from_argv([]) is None
    assert initial_file_from_argv(["-psn_0_12345", str(f)]) == f.resolve()
    assert initial_file_from_argv([str(tmp_path / "missing.txt")]) is None
    assert initial_file_from_argv([str(tmp_path)]) is None  # folders not supported yet


@pytest.mark.parametrize(
    ("password", "label"),
    [
        ("short", strength.TOO_SHORT),
        ("password123", strength.WEAK),
        ("Password2026!", strength.WEAK),
        ("P@ssw0rd!!!", strength.WEAK),
        ("Summer2026!!", strength.WEAK),
        ("aaaaaaaaaaaaaaaa", strength.WEAK),
        ("1234567890", strength.WEAK),
        ("qwertyuiopasdf", strength.WEAK),
        ("Tr0ub4dor&3x", strength.FAIR),
        ("correct horse battery staple", strength.STRONG),
        ("x7#Kp2!vQm9$Lz", strength.STRONG),
    ],
)
def test_strength_labels(password: str, label: str) -> None:
    assert strength.estimate(password).label == label
