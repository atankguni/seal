from __future__ import annotations

import hashlib
import io
import os
import struct
import sys
import tarfile
import threading
from pathlib import Path

import pytest

from seal import crypto
from seal.crypto import api, archive, format, kdf
from seal.crypto.errors import (
    AuthenticationError,
    CancelledError,
    InvalidHeaderError,
    KeyfileError,
    NotASealFileError,
    SealError,
    UnsupportedVersionError,
    WeakPasswordError,
)
from seal.crypto.format import CHUNK_SIZE, METADATA_SIZE, TAG_SIZE, V2_HEADER_SIZE, Kind

PASSWORD = "correct horse battery"
FIXTURES = Path(__file__).parent / "fixtures"
BODY_START = V2_HEADER_SIZE + METADATA_SIZE + TAG_SIZE  # first content chunk


def _data(size: int) -> bytes:
    return bytes((i * 31 + 7) % 256 for i in range(size))


def _encrypt(
    tmp_path: Path, data: bytes, password: str = PASSWORD, keyfile: Path | None = None
) -> Path:
    src = tmp_path / "plain.bin"
    src.write_bytes(data)
    enc = tmp_path / "plain.bin.seal"
    crypto.encrypt_file(src, enc, password, keyfile=keyfile)
    return enc


def _decrypt(
    tmp_path: Path, enc: Path, password: str = PASSWORD, keyfile: Path | None = None
) -> Path:
    return crypto.decrypt_file(enc, tmp_path / "out.bin", password, keyfile=keyfile).path


def _chunks(blob: bytes) -> tuple[bytes, list[bytes]]:
    block = CHUNK_SIZE + TAG_SIZE
    body = blob[BODY_START:]
    return blob[:BODY_START], [body[i : i + block] for i in range(0, len(body), block)]


def _no_temp_files(folder: Path) -> bool:
    return not list(folder.glob(".seal-*.tmp"))


# ------------------------------------------------------------------ round trips --


@pytest.mark.parametrize(
    "size", [0, 1, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE + 1, 3 * CHUNK_SIZE + 7]
)
def test_round_trip(tmp_path: Path, size: int) -> None:
    data = _data(size)
    enc = _encrypt(tmp_path, data)
    assert crypto.is_seal_file(enc)
    assert _decrypt(tmp_path, enc).read_bytes() == data


def test_empty_file_layout(tmp_path: Path) -> None:
    enc = _encrypt(tmp_path, b"")
    assert enc.stat().st_size == BODY_START + TAG_SIZE  # one empty final chunk


def test_header_layout(tmp_path: Path) -> None:
    raw = _encrypt(tmp_path, b"x").read_bytes()[:V2_HEADER_SIZE]
    magic, version, flags, kdf_id, params, _salt, _prefix, chunk = struct.unpack(
        format.V2_HEADER_FORMAT, raw
    )
    assert (magic, version, flags, kdf_id, chunk) == (b"SEAL", 2, 0, kdf.KDF_ARGON2ID, CHUNK_SIZE)
    assert kdf.unpack_params(kdf_id, params) == kdf.DEFAULT_ARGON2


def test_unicode_password_nfc_nfd_equivalent(tmp_path: Path) -> None:
    nfc = "café crème brûlée"
    nfd = "café crème brûlée"
    enc = _encrypt(tmp_path, b"dessert", password=nfc)
    assert _decrypt(tmp_path, enc, password=nfd).read_bytes() == b"dessert"


def test_encryption_is_randomized(tmp_path: Path) -> None:
    src = tmp_path / "a.txt"
    src.write_bytes(b"same content")
    crypto.encrypt_file(src, tmp_path / "1.seal", PASSWORD)
    crypto.encrypt_file(src, tmp_path / "2.seal", PASSWORD)
    assert (tmp_path / "1.seal").read_bytes() != (tmp_path / "2.seal").read_bytes()


def test_scrypt_fallback_when_argon2_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(kdf, "argon2_available", lambda: False)
    enc = _encrypt(tmp_path, b"fallback")
    assert crypto.read_info(enc).kdf_name == "scrypt"
    assert _decrypt(tmp_path, enc).read_bytes() == b"fallback"


# ------------------------------------------------------------- name metadata --


def test_original_name_restored_after_rename(tmp_path: Path) -> None:
    src = tmp_path / "Quarterly report.pdf"
    src.write_bytes(b"numbers")
    enc = tmp_path / "k7m2xq9fhd.seal"
    crypto.encrypt_file(src, enc, PASSWORD)
    src.unlink()
    seen: list[crypto.Metadata] = []

    def choose(meta: crypto.Metadata) -> Path:
        seen.append(meta)
        return tmp_path / meta.name

    result = crypto.decrypt_file(enc, choose, PASSWORD)
    assert seen == [crypto.Metadata(Kind.FILE, "Quarterly report.pdf")]
    assert result.path.read_bytes() == b"numbers"


def test_name_length_is_hidden(tmp_path: Path) -> None:
    short, long = tmp_path / "a", tmp_path / ("b" * 200)
    short.write_bytes(b"same")
    long.write_bytes(b"same")
    crypto.encrypt_file(short, tmp_path / "1.seal", PASSWORD)
    crypto.encrypt_file(long, tmp_path / "2.seal", PASSWORD)
    assert (tmp_path / "1.seal").stat().st_size == (tmp_path / "2.seal").stat().st_size


@pytest.mark.parametrize("evil", ["../../.bashrc", "/etc/passwd", "a\\b", "..", "", "x\0y"])
def test_unsafe_stored_name_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, evil: str
) -> None:
    monkeypatch.setattr(api, "_metadata_for", lambda p: crypto.Metadata(Kind.FILE, evil))
    enc = _encrypt(tmp_path, b"payload")
    names: list[str] = []

    def choose(meta: crypto.Metadata) -> Path:
        names.append(meta.name)
        return tmp_path / "out"

    crypto.decrypt_file(enc, choose, PASSWORD)
    assert names == ["plain.bin"]  # fallback: input name without .seal


def test_metadata_unpack_rejects_garbage() -> None:
    with pytest.raises(InvalidHeaderError):
        format.unpack_metadata(b"\xff" * METADATA_SIZE, "fallback")


# --------------------------------------------------------------------- folders --


def _make_folder(root: Path) -> Path:
    folder = root / "Photos 2026"
    (folder / "trip" / "day 1").mkdir(parents=True)
    (folder / "empty").mkdir()
    (folder / "notes.txt").write_text("hello", encoding="utf-8")
    (folder / "trip" / "day 1" / "img.raw").write_bytes(_data(3 * CHUNK_SIZE + 5))
    (folder / "trip" / "café.txt").write_text("unicode name", encoding="utf-8")
    (folder / "trip" / "zero.bin").write_bytes(b"")
    return folder


def _tree(folder: Path) -> dict[str, bytes | None]:
    return {
        p.relative_to(folder).as_posix(): (p.read_bytes() if p.is_file() else None)
        for p in sorted(folder.rglob("*"))
    }


def test_folder_round_trip(tmp_path: Path) -> None:
    folder = _make_folder(tmp_path)
    enc = tmp_path / "photos.seal"
    result = crypto.encrypt_file(folder, enc, PASSWORD)
    assert result.kind is Kind.FOLDER and result.skipped == 0

    out = crypto.decrypt_file(enc, lambda m: tmp_path / f"restored {m.name}", PASSWORD)
    assert out.kind is Kind.FOLDER
    assert out.path.name == "restored Photos 2026"
    assert _tree(out.path) == _tree(folder)
    assert _no_temp_files(tmp_path)


def test_empty_folder_round_trip(tmp_path: Path) -> None:
    folder = tmp_path / "nothing"
    folder.mkdir()
    crypto.encrypt_file(folder, tmp_path / "n.seal", PASSWORD)
    out = crypto.decrypt_file(tmp_path / "n.seal", tmp_path / "back", PASSWORD)
    assert out.path.is_dir() and not list(out.path.iterdir())


@pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")
def test_folder_symlinks_skipped(tmp_path: Path) -> None:
    folder = _make_folder(tmp_path)
    os.symlink("/etc/hosts", folder / "outside-link")
    os.symlink("notes.txt", folder / "inside-link")
    result = crypto.encrypt_file(folder, tmp_path / "p.seal", PASSWORD)
    assert result.skipped == 2
    out = crypto.decrypt_file(tmp_path / "p.seal", tmp_path / "back", PASSWORD).path
    assert not (out / "outside-link").exists() and not (out / "inside-link").exists()


def test_folder_output_must_not_exist(tmp_path: Path) -> None:
    folder = _make_folder(tmp_path)
    crypto.encrypt_file(folder, tmp_path / "p.seal", PASSWORD)
    existing = tmp_path / "taken"
    existing.mkdir()
    with pytest.raises(SealError, match="already exists"):
        crypto.decrypt_file(tmp_path / "p.seal", existing, PASSWORD)


def test_cannot_save_inside_folder_being_encrypted(tmp_path: Path) -> None:
    folder = _make_folder(tmp_path)
    with pytest.raises(SealError, match="outside the folder"):
        crypto.encrypt_file(folder, folder / "trip" / "x.seal", PASSWORD)


def _encrypt_evil_archive(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, member: str) -> Path:
    """A .seal folder whose tar contains `member`, as a malicious sender could make."""

    def evil_writer(folder: Path, sink: object, counter: object, cancel: object) -> int:
        with tarfile.open(fileobj=sink, mode="w|") as tar:  # type: ignore[call-overload]
            info = tarfile.TarInfo(member)
            info.size = 4
            tar.addfile(info, io.BytesIO(b"evil"))
        return 0

    folder = _make_folder(tmp_path)
    monkeypatch.setattr(archive, "write_folder", evil_writer)
    crypto.encrypt_file(folder, tmp_path / "evil.seal", PASSWORD)
    return tmp_path / "evil.seal"


@pytest.mark.parametrize("member", ["../escape.txt", "sub/../../escape.txt"])
def test_archive_paths_escaping_output_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, member: str
) -> None:
    enc = _encrypt_evil_archive(tmp_path, monkeypatch, member)
    with pytest.raises(SealError, match="unsafe"):
        crypto.decrypt_file(enc, tmp_path / "out", PASSWORD)
    assert not (tmp_path / "out").exists()
    assert not (tmp_path / "escape.txt").exists()
    assert _no_temp_files(tmp_path)


def test_absolute_archive_paths_stay_inside_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The "data" filter strips the leading "/" instead of failing.
    enc = _encrypt_evil_archive(tmp_path, monkeypatch, "/abs/path.txt")
    out = crypto.decrypt_file(enc, tmp_path / "out", PASSWORD).path
    assert (out / "abs" / "path.txt").read_bytes() == b"evil"


def test_truncated_folder_archive_fails_and_cleans_up(tmp_path: Path) -> None:
    folder = _make_folder(tmp_path)
    enc = tmp_path / "p.seal"
    crypto.encrypt_file(folder, enc, PASSWORD)
    header, chunks = _chunks(enc.read_bytes())
    enc.write_bytes(header + b"".join(chunks[:-1]))
    with pytest.raises(SealError):
        crypto.decrypt_file(enc, tmp_path / "out", PASSWORD)
    assert not (tmp_path / "out").exists() and _no_temp_files(tmp_path)


# -------------------------------------------------------------------- keyfiles --


@pytest.fixture
def keyfile(tmp_path: Path) -> Path:
    k = tmp_path / "key.jpg"
    k.write_bytes(os.urandom(5000))
    return k


def test_keyfile_round_trip(tmp_path: Path, keyfile: Path) -> None:
    enc = _encrypt(tmp_path, b"two factors", keyfile=keyfile)
    assert crypto.read_info(enc).needs_keyfile
    assert _decrypt(tmp_path, enc, keyfile=keyfile).read_bytes() == b"two factors"


def test_keyfile_required(tmp_path: Path, keyfile: Path) -> None:
    enc = _encrypt(tmp_path, b"x", keyfile=keyfile)
    with pytest.raises(KeyfileError, match="needs its keyfile"):
        _decrypt(tmp_path, enc)


def test_wrong_keyfile(tmp_path: Path, keyfile: Path) -> None:
    enc = _encrypt(tmp_path, b"x", keyfile=keyfile)
    other = tmp_path / "other.jpg"
    other.write_bytes(keyfile.read_bytes()[:-1] + b"!")
    with pytest.raises(AuthenticationError, match="keyfile"):
        _decrypt(tmp_path, enc, keyfile=other)


def test_keyfile_ignored_when_not_needed(tmp_path: Path, keyfile: Path) -> None:
    enc = _encrypt(tmp_path, b"plain password")
    assert _decrypt(tmp_path, enc, keyfile=keyfile).read_bytes() == b"plain password"


def test_empty_or_missing_keyfile(tmp_path: Path) -> None:
    empty = tmp_path / "empty.key"
    empty.write_bytes(b"")
    with pytest.raises(KeyfileError, match="empty"):
        _encrypt(tmp_path, b"x", keyfile=empty)
    with pytest.raises(KeyfileError, match="does not exist"):
        _encrypt(tmp_path, b"x", keyfile=tmp_path / "missing.key")


# ------------------------------------------------------------- authentication --


def test_wrong_password_creates_no_output(tmp_path: Path) -> None:
    enc = _encrypt(tmp_path, b"secret data")
    out = tmp_path / "out.bin"
    with pytest.raises(AuthenticationError):
        crypto.decrypt_file(enc, out, "wrong password!!")
    assert not out.exists() and _no_temp_files(tmp_path)


def test_wrong_password_never_calls_output_chooser(tmp_path: Path) -> None:
    enc = _encrypt(tmp_path, b"secret data")
    calls: list[crypto.Metadata] = []

    def choose(meta: crypto.Metadata) -> Path:
        calls.append(meta)
        return tmp_path / "o"

    with pytest.raises(AuthenticationError):
        crypto.decrypt_file(enc, choose, "wrong password!!")
    assert calls == []


def test_failed_decrypt_leaves_existing_output_untouched(tmp_path: Path) -> None:
    enc = _encrypt(tmp_path, b"x" * (CHUNK_SIZE * 3))
    header, chunks = _chunks(enc.read_bytes())
    enc.write_bytes(header + b"".join(chunks[:-1]))  # fails only at the end
    out = tmp_path / "out.bin"
    out.write_bytes(b"precious")
    with pytest.raises(AuthenticationError):
        crypto.decrypt_file(enc, out, PASSWORD)
    assert out.read_bytes() == b"precious"


@pytest.mark.parametrize(
    "offset",
    [
        pytest.param(9, id="header-kdf-params"),
        pytest.param(20, id="header-salt"),
        pytest.param(V2_HEADER_SIZE + 5, id="metadata"),
        pytest.param(BODY_START + 5, id="first-chunk"),
        pytest.param(-3, id="last-chunk"),
    ],
)
def test_flipped_byte_fails(tmp_path: Path, offset: int) -> None:
    enc = _encrypt(tmp_path, b"x" * (2 * CHUNK_SIZE + 100))
    blob = bytearray(enc.read_bytes())
    blob[offset] ^= 0x01
    enc.write_bytes(bytes(blob))
    with pytest.raises(SealError):
        _decrypt(tmp_path, enc)


def test_removed_final_chunk_fails(tmp_path: Path) -> None:
    enc = _encrypt(tmp_path, b"y" * (2 * CHUNK_SIZE + 10))
    header, chunks = _chunks(enc.read_bytes())
    assert len(chunks) == 3
    enc.write_bytes(header + b"".join(chunks[:-1]))
    with pytest.raises(AuthenticationError):
        _decrypt(tmp_path, enc)


def test_only_metadata_left_fails(tmp_path: Path) -> None:
    enc = _encrypt(tmp_path, b"y" * 100)
    enc.write_bytes(enc.read_bytes()[:BODY_START])
    with pytest.raises(AuthenticationError):
        _decrypt(tmp_path, enc)


def test_appended_data_fails(tmp_path: Path) -> None:
    enc = _encrypt(tmp_path, b"z" * 1000)
    enc.write_bytes(enc.read_bytes() + b"extra bytes appended")
    with pytest.raises(AuthenticationError):
        _decrypt(tmp_path, enc)


def test_swapped_chunks_fail(tmp_path: Path) -> None:
    enc = _encrypt(tmp_path, b"A" * CHUNK_SIZE + b"B" * CHUNK_SIZE + b"C" * 50)
    header, chunks = _chunks(enc.read_bytes())
    chunks[0], chunks[1] = chunks[1], chunks[0]
    enc.write_bytes(header + b"".join(chunks))
    with pytest.raises(AuthenticationError):
        _decrypt(tmp_path, enc)


# --------------------------------------------------------------------- headers --


def test_bad_magic(tmp_path: Path) -> None:
    f = tmp_path / "notes.txt"
    f.write_bytes(b"hello, this is plain text and definitely long enough")
    assert not crypto.is_seal_file(f)
    with pytest.raises(NotASealFileError):
        _decrypt(tmp_path, f)


def test_unsupported_version(tmp_path: Path) -> None:
    enc = _encrypt(tmp_path, b"data")
    blob = bytearray(enc.read_bytes())
    blob[4] = 3
    enc.write_bytes(bytes(blob))
    with pytest.raises(UnsupportedVersionError):
        _decrypt(tmp_path, enc)


def test_unknown_flags_rejected(tmp_path: Path) -> None:
    enc = _encrypt(tmp_path, b"data")
    blob = bytearray(enc.read_bytes())
    blob[5] |= 0x80
    enc.write_bytes(bytes(blob))
    with pytest.raises(UnsupportedVersionError):
        _decrypt(tmp_path, enc)


@pytest.mark.parametrize(
    "params",
    [
        kdf.Argon2Params(memory_kib=4 * 1024 * 1024, iterations=3, lanes=4),  # 4 GiB
        kdf.Argon2Params(memory_kib=64 * 1024, iterations=200, lanes=4),
        kdf.Argon2Params(memory_kib=64 * 1024, iterations=3, lanes=255),
    ],
)
def test_huge_kdf_params_rejected_before_kdf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, params: kdf.Argon2Params
) -> None:
    enc = _encrypt(tmp_path, b"data")
    blob = bytearray(enc.read_bytes())
    blob[7:15] = params.pack()
    enc.write_bytes(bytes(blob))

    def kdf_must_not_run(*args: object, **kwargs: object) -> bytes:
        raise AssertionError("KDF ran on an invalid header")

    monkeypatch.setattr(kdf, "derive_key", kdf_must_not_run)
    with pytest.raises(InvalidHeaderError):
        _decrypt(tmp_path, enc)


def test_truncated_header(tmp_path: Path) -> None:
    f = tmp_path / "short.seal"
    f.write_bytes(b"SEAL\x02\x00\x02")
    with pytest.raises(InvalidHeaderError):
        _decrypt(tmp_path, f)


# ------------------------------------------------------------ version 1 files --


@pytest.mark.parametrize(
    ("name", "size", "sha256"),
    [
        ("v1-empty", 0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (
            "v1-three-chunks",
            2 * CHUNK_SIZE + 1234,
            "e81e85748d66b94be94f27c66c5ffe4d25bd0120d18ec4638a8b402b6da8ed93",
        ),
    ],
)
def test_v1_fixtures_still_decrypt(tmp_path: Path, name: str, size: int, sha256: str) -> None:
    enc = FIXTURES / f"{name}.seal"
    info = crypto.read_info(enc)
    assert (info.version, info.needs_keyfile, info.kdf_name) == (1, False, "scrypt")
    names: list[str] = []

    def choose(meta: crypto.Metadata) -> Path:
        names.append(meta.name)
        return tmp_path / "out"

    data = crypto.decrypt_file(enc, choose, "fixture password 1").path.read_bytes()
    assert names == [name]  # v1 has no metadata: the name comes from the file name
    assert len(data) == size and hashlib.sha256(data).hexdigest() == sha256


def test_v1_wrong_password(tmp_path: Path) -> None:
    with pytest.raises(AuthenticationError):
        crypto.decrypt_file(FIXTURES / "v1-three-chunks.seal", tmp_path / "o", "wrong password!")


# ---------------------------------------------------------------- input checks --


def test_short_password_rejected(tmp_path: Path) -> None:
    src = tmp_path / "a.txt"
    src.write_bytes(b"hi")
    with pytest.raises(WeakPasswordError):
        crypto.encrypt_file(src, tmp_path / "a.txt.seal", "short")


def test_same_input_and_output_rejected(tmp_path: Path) -> None:
    src = tmp_path / "a.txt"
    src.write_bytes(b"hi")
    with pytest.raises(SealError):
        crypto.encrypt_file(src, src, PASSWORD)


def test_progress_reports_start_and_end(tmp_path: Path) -> None:
    src = tmp_path / "a.bin"
    size = CHUNK_SIZE * 2 + 1
    src.write_bytes(b"q" * size)
    calls: list[tuple[int, int]] = []

    def progress(done: int, total: int) -> None:
        calls.append((done, total))

    crypto.encrypt_file(src, tmp_path / "a.seal", PASSWORD, progress=progress)
    assert calls[0] == (0, size) and calls[-1] == (size, size)

    calls.clear()
    crypto.decrypt_file(tmp_path / "a.seal", tmp_path / "b", PASSWORD, progress=progress)
    body = (tmp_path / "a.seal").stat().st_size - V2_HEADER_SIZE
    assert calls[0] == (0, body) and calls[-1] == (body, body)


# ---------------------------------------------------------------- cancellation --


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
        crypto.encrypt_file(src, out, PASSWORD, progress=progress, cancel=event)
    assert not out.exists() and _no_temp_files(tmp_path)


def test_cancel_mid_decrypt_leaves_nothing(tmp_path: Path) -> None:
    enc = _encrypt(tmp_path, b"d" * (CHUNK_SIZE * 4))
    out = tmp_path / "out.bin"
    out.write_bytes(b"precious")
    event, progress = _cancel_after_first_chunk()
    with pytest.raises(CancelledError):
        crypto.decrypt_file(enc, out, PASSWORD, progress=progress, cancel=event)
    assert out.read_bytes() == b"precious" and _no_temp_files(tmp_path)


def test_cancel_mid_folder_decrypt_leaves_nothing(tmp_path: Path) -> None:
    folder = _make_folder(tmp_path)
    crypto.encrypt_file(folder, tmp_path / "p.seal", PASSWORD)
    event, progress = _cancel_after_first_chunk()
    with pytest.raises(CancelledError):
        crypto.decrypt_file(
            tmp_path / "p.seal", tmp_path / "out", PASSWORD, progress=progress, cancel=event
        )
    assert not (tmp_path / "out").exists() and _no_temp_files(tmp_path)


def test_cancel_before_start(tmp_path: Path) -> None:
    src = tmp_path / "a.bin"
    src.write_bytes(b"x")
    event = threading.Event()
    event.set()
    with pytest.raises(CancelledError):
        crypto.encrypt_file(src, tmp_path / "a.seal", PASSWORD, cancel=event)
    assert not (tmp_path / "a.seal").exists()
