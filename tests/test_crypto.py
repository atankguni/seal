from __future__ import annotations

import struct
import threading
from pathlib import Path

import pytest

from seal import crypto
from seal.crypto import (
    CHUNK_SIZE,
    HEADER_SIZE,
    TAG_SIZE,
    AuthenticationError,
    CancelledError,
    InvalidHeaderError,
    NotASealFileError,
    SealError,
    UnsupportedVersionError,
    WeakPasswordError,
    decrypt_file,
    encrypt_file,
    is_seal_file,
)

PASSWORD = "correct horse battery"


@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch: pytest.MonkeyPatch) -> None:
    # Cheaper scrypt for encryption in tests; decryption reads it from the header.
    monkeypatch.setattr(crypto, "SCRYPT_LOG2_N", 14)


def _encrypt(tmp_path: Path, data: bytes, password: str = PASSWORD) -> Path:
    src = tmp_path / "plain.bin"
    src.write_bytes(data)
    enc = tmp_path / "plain.bin.seal"
    encrypt_file(src, enc, password)
    return enc


def _decrypt_to(tmp_path: Path, enc: Path, password: str = PASSWORD) -> Path:
    out = tmp_path / "out.bin"
    decrypt_file(enc, out, password)
    return out


@pytest.mark.parametrize(
    "size", [0, 1, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, 3 * CHUNK_SIZE + 7]
)
def test_round_trip(tmp_path: Path, size: int) -> None:
    data = bytes((i * 31 + 7) % 256 for i in range(size))
    enc = _encrypt(tmp_path, data)
    assert is_seal_file(enc)
    assert _decrypt_to(tmp_path, enc).read_bytes() == data


def test_unicode_password_nfc_nfd_equivalent(tmp_path: Path) -> None:
    nfc = "café crème brûlée"
    nfd = "café crème brûlée"
    assert nfc != nfd
    enc = _encrypt(tmp_path, b"dessert", password=nfc)
    assert _decrypt_to(tmp_path, enc, password=nfd).read_bytes() == b"dessert"


def test_wrong_password_creates_no_output(tmp_path: Path) -> None:
    enc = _encrypt(tmp_path, b"secret data")
    out = tmp_path / "out.bin"
    with pytest.raises(AuthenticationError):
        decrypt_file(enc, out, "wrong password!!")
    assert not out.exists()
    assert not list(tmp_path.glob(".seal-*.tmp"))


def test_failed_decrypt_leaves_existing_output_untouched(tmp_path: Path) -> None:
    enc = _encrypt(tmp_path, b"secret data")
    out = tmp_path / "out.bin"
    out.write_bytes(b"precious")
    with pytest.raises(AuthenticationError):
        decrypt_file(enc, out, "wrong password!!")
    assert out.read_bytes() == b"precious"


@pytest.mark.parametrize("where", ["header_salt", "first_chunk", "last_chunk"])
def test_flipped_byte_fails(tmp_path: Path, where: str) -> None:
    enc = _encrypt(tmp_path, b"x" * (2 * CHUNK_SIZE + 100))
    blob = bytearray(enc.read_bytes())
    offset = {"header_salt": 12, "first_chunk": HEADER_SIZE + 5, "last_chunk": len(blob) - 3}[where]
    blob[offset] ^= 0x01
    enc.write_bytes(bytes(blob))
    with pytest.raises(AuthenticationError):
        _decrypt_to(tmp_path, enc)


def test_flipped_chunk_size_field_fails(tmp_path: Path) -> None:
    enc = _encrypt(tmp_path, b"x" * 5000)
    blob = bytearray(enc.read_bytes())
    blob[HEADER_SIZE - 2] ^= 0x01  # still a valid chunk size, but authenticated
    enc.write_bytes(bytes(blob))
    with pytest.raises(SealError):
        _decrypt_to(tmp_path, enc)


def _chunks(blob: bytes) -> tuple[bytes, list[bytes]]:
    block = CHUNK_SIZE + TAG_SIZE
    body = blob[HEADER_SIZE:]
    return blob[:HEADER_SIZE], [body[i : i + block] for i in range(0, len(body), block)]


def test_removed_final_chunk_fails(tmp_path: Path) -> None:
    enc = _encrypt(tmp_path, b"y" * (2 * CHUNK_SIZE + 10))
    header, chunks = _chunks(enc.read_bytes())
    assert len(chunks) == 3
    enc.write_bytes(header + b"".join(chunks[:-1]))
    with pytest.raises(AuthenticationError):
        _decrypt_to(tmp_path, enc)


def test_appended_data_fails(tmp_path: Path) -> None:
    enc = _encrypt(tmp_path, b"z" * 1000)
    enc.write_bytes(enc.read_bytes() + b"extra bytes appended")
    with pytest.raises(AuthenticationError):
        _decrypt_to(tmp_path, enc)


def test_swapped_chunks_fail(tmp_path: Path) -> None:
    data = b"A" * CHUNK_SIZE + b"B" * CHUNK_SIZE + b"C" * 50
    enc = _encrypt(tmp_path, data)
    header, chunks = _chunks(enc.read_bytes())
    chunks[0], chunks[1] = chunks[1], chunks[0]
    enc.write_bytes(header + b"".join(chunks))
    with pytest.raises(AuthenticationError):
        _decrypt_to(tmp_path, enc)


def test_bad_magic(tmp_path: Path) -> None:
    f = tmp_path / "notes.txt"
    f.write_bytes(b"hello, this is plain text and definitely long enough")
    assert not is_seal_file(f)
    with pytest.raises(NotASealFileError):
        _decrypt_to(tmp_path, f)


def test_unsupported_version(tmp_path: Path) -> None:
    enc = _encrypt(tmp_path, b"data")
    blob = bytearray(enc.read_bytes())
    blob[4] = 2
    enc.write_bytes(bytes(blob))
    with pytest.raises(UnsupportedVersionError):
        _decrypt_to(tmp_path, enc)


def test_huge_kdf_params_rejected_before_kdf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    enc = _encrypt(tmp_path, b"data")
    blob = bytearray(enc.read_bytes())
    blob[6] = 30  # N = 2**30
    enc.write_bytes(bytes(blob))

    def kdf_must_not_run(*args: object, **kwargs: object) -> bytes:
        raise AssertionError("KDF ran on an invalid header")

    monkeypatch.setattr(crypto, "_derive_key", kdf_must_not_run)
    with pytest.raises(InvalidHeaderError):
        _decrypt_to(tmp_path, enc)


def test_truncated_header(tmp_path: Path) -> None:
    f = tmp_path / "short.seal"
    f.write_bytes(b"SEAL\x01\x01")
    with pytest.raises(InvalidHeaderError):
        _decrypt_to(tmp_path, f)


def test_short_password_rejected(tmp_path: Path) -> None:
    src = tmp_path / "a.txt"
    src.write_bytes(b"hi")
    with pytest.raises(WeakPasswordError):
        encrypt_file(src, tmp_path / "a.txt.seal", "short")


def test_same_input_and_output_rejected(tmp_path: Path) -> None:
    src = tmp_path / "a.txt"
    src.write_bytes(b"hi")
    with pytest.raises(SealError):
        encrypt_file(src, src, PASSWORD)


def test_encryption_is_randomized(tmp_path: Path) -> None:
    src = tmp_path / "a.txt"
    src.write_bytes(b"same content")
    encrypt_file(src, tmp_path / "1.seal", PASSWORD)
    encrypt_file(src, tmp_path / "2.seal", PASSWORD)
    assert (tmp_path / "1.seal").read_bytes() != (tmp_path / "2.seal").read_bytes()


def test_header_layout(tmp_path: Path) -> None:
    enc = _encrypt(tmp_path, b"")
    blob = enc.read_bytes()
    assert len(blob) == HEADER_SIZE + TAG_SIZE  # one empty final chunk
    magic, version, kdf, log2_n, r, p, _salt, _prefix, chunk = struct.unpack(
        crypto.HEADER_FORMAT, blob[:HEADER_SIZE]
    )
    assert (magic, version, kdf, log2_n, r, p, chunk) == (b"SEAL", 1, 1, 14, 8, 1, CHUNK_SIZE)


def test_progress_reports_start_and_end(tmp_path: Path) -> None:
    src = tmp_path / "a.bin"
    src.write_bytes(b"q" * (CHUNK_SIZE * 2 + 1))
    calls: list[tuple[int, int]] = []
    encrypt_file(src, tmp_path / "a.seal", PASSWORD, progress=lambda d, t: calls.append((d, t)))
    assert calls[0] == (0, CHUNK_SIZE * 2 + 1)
    assert calls[-1] == (CHUNK_SIZE * 2 + 1, CHUNK_SIZE * 2 + 1)


# --------------------------------------------------------------- cancellation --


def _cancel_after_first_chunk() -> tuple[threading.Event, crypto.ProgressCallback]:
    event = threading.Event()

    def progress(done: int, total: int) -> None:
        if done > 0:
            event.set()

    return event, progress


def test_cancel_mid_encrypt_leaves_nothing(tmp_path: Path) -> None:
    src = tmp_path / "a.bin"
    src.write_bytes(b"e" * (CHUNK_SIZE * 4))
    out = tmp_path / "a.seal"
    event, progress = _cancel_after_first_chunk()
    with pytest.raises(CancelledError):
        encrypt_file(src, out, PASSWORD, progress, event)
    assert not out.exists()
    assert not list(tmp_path.glob(".seal-*.tmp"))


def test_cancel_mid_decrypt_leaves_nothing(tmp_path: Path) -> None:
    enc = _encrypt(tmp_path, b"d" * (CHUNK_SIZE * 4))
    out = tmp_path / "out.bin"
    out.write_bytes(b"precious")
    event, progress = _cancel_after_first_chunk()
    with pytest.raises(CancelledError):
        decrypt_file(enc, out, PASSWORD, progress, event)
    assert out.read_bytes() == b"precious"
    assert not list(tmp_path.glob(".seal-*.tmp"))


def test_cancel_before_start(tmp_path: Path) -> None:
    src = tmp_path / "a.bin"
    src.write_bytes(b"x")
    event = threading.Event()
    event.set()
    with pytest.raises(CancelledError):
        encrypt_file(src, tmp_path / "a.seal", PASSWORD, cancel=event)
    assert not (tmp_path / "a.seal").exists()
