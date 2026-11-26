"""Seal file format (version 1) and streaming encryption/decryption.

This module has no UI imports so it can be tested and reused on its own.

File layout (all integers big-endian):

    magic         4 bytes   b"SEAL"
    version       1 byte    1
    kdf_id        1 byte    1 = scrypt
    scrypt_log2_n 1 byte    N = 2 ** scrypt_log2_n
    scrypt_r      1 byte
    scrypt_p      1 byte
    salt         16 bytes   random per file
    nonce_prefix  7 bytes   random per file
    chunk_size    4 bytes   plaintext bytes per chunk
    -- then one or more AES-256-GCM chunks, the last of which is "final" --

Each chunk is encrypted with nonce = nonce_prefix || counter (uint32) || last_flag
and the whole 36-byte header as associated data.
"""

from __future__ import annotations

import contextlib
import errno
import os
import secrets
import struct
import tempfile
import threading
import unicodedata
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# --------------------------------------------------------------------------- #
# Constants (defaults used when *encrypting*; decryption always trusts the
# validated header instead, so future defaults never break old files).
# --------------------------------------------------------------------------- #

MAGIC = b"SEAL"
VERSION = 1
KDF_SCRYPT = 1

SCRYPT_LOG2_N = 17  # N = 131072 -> ~128 MiB of memory with r = 8
SCRYPT_R = 8
SCRYPT_P = 1

SALT_SIZE = 16
NONCE_PREFIX_SIZE = 7
KEY_SIZE = 32  # AES-256
TAG_SIZE = 16  # GCM authentication tag appended to every chunk
CHUNK_SIZE = 64 * 1024

MIN_PASSWORD_LENGTH = 10

HEADER_FORMAT = ">4sBBBBB16s7sI"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)  # 36

# Limits applied to headers read from (untrusted) files *before* running the
# KDF, so a crafted file cannot make Seal allocate gigabytes or spin for hours.
MIN_LOG2_N, MAX_LOG2_N = 14, 20
MIN_R, MAX_R = 1, 16
MIN_P, MAX_P = 1, 4
MIN_CHUNK_SIZE, MAX_CHUNK_SIZE = 1024, 16 * 1024 * 1024
MAX_SCRYPT_MEMORY = 1024 * 1024 * 1024  # 1 GiB (scrypt uses ~128 * N * r bytes)

MAX_CHUNK_INDEX = 2**32 - 1

LAST_CHUNK = b"\x01"
NOT_LAST_CHUNK = b"\x00"

ProgressCallback = Callable[[int, int], None]
"""Called as progress(bytes_done, bytes_total).

The first call, progress(0, total), happens right after key derivation, so a UI
can show an indeterminate indicator until then.
"""


# --------------------------------------------------------------------------- #
# Errors. Every message is safe to show to the user and never contains the
# password or key.
# --------------------------------------------------------------------------- #


class SealError(Exception):
    """Base class for expected, user-presentable failures."""


class NotASealFileError(SealError):
    pass


class UnsupportedVersionError(SealError):
    pass


class InvalidHeaderError(SealError):
    pass


class AuthenticationError(SealError):
    """Wrong password, or the file was damaged, modified or truncated."""


class WeakPasswordError(SealError):
    pass


class CancelledError(SealError):
    """The user cancelled; no output file was written."""


AUTH_FAILED_MESSAGE = "Wrong password, or the file is damaged or has been modified."
CANCELLED_MESSAGE = "Cancelled. No file was written."


# --------------------------------------------------------------------------- #
# Header
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Header:
    log2_n: int
    r: int
    p: int
    salt: bytes
    nonce_prefix: bytes
    chunk_size: int

    def pack(self) -> bytes:
        return struct.pack(
            HEADER_FORMAT,
            MAGIC,
            VERSION,
            KDF_SCRYPT,
            self.log2_n,
            self.r,
            self.p,
            self.salt,
            self.nonce_prefix,
            self.chunk_size,
        )


def _new_header() -> Header:
    # Fresh salt and nonce prefix for every file: the salt gives every file its
    # own key, and the random prefix makes (key, nonce) reuse impossible.
    return Header(
        log2_n=SCRYPT_LOG2_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        salt=secrets.token_bytes(SALT_SIZE),
        nonce_prefix=secrets.token_bytes(NONCE_PREFIX_SIZE),
        chunk_size=CHUNK_SIZE,
    )


def _parse_header(raw: bytes) -> Header:
    """Validate an untrusted header. Runs before any expensive work."""
    if len(raw) < len(MAGIC) or raw[: len(MAGIC)] != MAGIC:
        raise NotASealFileError("This is not a Seal file.")
    if len(raw) < HEADER_SIZE:
        raise InvalidHeaderError("The file is damaged: its header is incomplete.")

    magic, version, kdf_id, log2_n, r, p, salt, nonce_prefix, chunk_size = struct.unpack(
        HEADER_FORMAT, raw[:HEADER_SIZE]
    )
    if version != VERSION:
        raise UnsupportedVersionError("This file was made by a newer version of Seal.")
    if kdf_id != KDF_SCRYPT:
        raise InvalidHeaderError("The file is damaged: unknown key derivation method.")
    if not (
        MIN_LOG2_N <= log2_n <= MAX_LOG2_N
        and MIN_R <= r <= MAX_R
        and MIN_P <= p <= MAX_P
        and 128 * (2**log2_n) * r <= MAX_SCRYPT_MEMORY
    ):
        raise InvalidHeaderError("The file is damaged: invalid key derivation settings.")
    if not MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE:
        raise InvalidHeaderError("The file is damaged: invalid chunk size.")

    return Header(log2_n, r, p, salt, nonce_prefix, chunk_size)


def is_seal_file(path: Path) -> bool:
    """True if the file starts with Seal's magic bytes (extension is ignored)."""
    try:
        with open(path, "rb") as f:
            return f.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


# --------------------------------------------------------------------------- #
# Key derivation and nonces
# --------------------------------------------------------------------------- #


def _password_bytes(password: str) -> bytes:
    # NFC normalization: "é" typed as one code point (common on Windows/Linux)
    # or as "e" + combining accent (common on macOS) must derive the same key.
    return unicodedata.normalize("NFC", password).encode("utf-8")


def _derive_key(password: str, header: Header) -> bytes:
    kdf = Scrypt(
        salt=header.salt,
        length=KEY_SIZE,
        n=2**header.log2_n,
        r=header.r,
        p=header.p,
    )
    return kdf.derive(_password_bytes(password))


def _nonce(header: Header, index: int, last: bool) -> bytes:
    # 7-byte random prefix || 4-byte chunk counter || 1-byte final flag.
    # The counter stops chunks from being reordered or dropped from the middle;
    # the final flag stops truncation at a chunk boundary and appended data.
    if index > MAX_CHUNK_INDEX:
        raise SealError("The file is too large for the Seal format.")
    return header.nonce_prefix + index.to_bytes(4, "big") + (LAST_CHUNK if last else NOT_LAST_CHUNK)


# --------------------------------------------------------------------------- #
# File helpers
# --------------------------------------------------------------------------- #


@contextlib.contextmanager
def _atomic_writer(out_path: Path) -> Iterator[IO[bytes]]:
    """Write to a hidden temp file next to out_path; move it into place only
    if the block finishes without an exception.

    For decryption this is what guarantees unverified plaintext never appears
    at the output path, and that an existing output file is left untouched when
    anything goes wrong. Same directory -> os.replace is atomic and never
    crosses filesystems. The temp file is created with 0600 permissions.
    """
    # Not opened with `with` here: the path must outlive the file object so the
    # except branch can delete it. The `with tmp:` below closes it.
    tmp = tempfile.NamedTemporaryFile(  # noqa: SIM115
        dir=out_path.parent, prefix=".seal-", suffix=".tmp", delete=False
    )
    tmp_path = Path(tmp.name)
    try:
        with tmp:
            yield tmp
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_path, out_path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def _friendly_os_error(exc: OSError) -> SealError:
    if exc.errno == errno.ENOSPC:
        reason = "there is not enough disk space"
    elif exc.errno in (errno.EACCES, errno.EPERM):
        reason = "permission denied"
    elif exc.errno == errno.ENOENT:
        reason = "the file or folder does not exist"
    else:
        reason = (exc.strerror or str(exc)).lower()
    where = f" ({exc.filename})" if exc.filename else ""
    return SealError(f"File error: {reason}{where}.")


def check_paths(in_path: Path, out_path: Path) -> None:
    """Raise SealError if this input/output pair can't be used.

    Shared by encrypt_file/decrypt_file and the UI, so the rules live in one place.
    """
    in_path, out_path = Path(in_path), Path(out_path)
    if not in_path.exists():
        raise SealError("The input file does not exist.")
    if not in_path.is_file():
        raise SealError("The input must be a file, not a folder.")
    if out_path.is_dir():
        raise SealError("The output path is a folder. Choose a file name.")
    if in_path.resolve() == out_path.resolve() or (
        out_path.exists() and os.path.samefile(in_path, out_path)
    ):
        raise SealError("The output file must be different from the input file.")
    if not out_path.parent.is_dir():
        raise SealError("The output folder does not exist.")


def check_new_password(password: str) -> None:
    """Raise WeakPasswordError if a password is too short to encrypt with."""
    if len(unicodedata.normalize("NFC", password)) < MIN_PASSWORD_LENGTH:
        raise WeakPasswordError(
            f"The password must be at least {MIN_PASSWORD_LENGTH} characters long."
        )


def _report(progress: ProgressCallback | None, done: int, total: int) -> None:
    if progress is not None:
        progress(done, total)


def _check_cancel(cancel: threading.Event | None) -> None:
    # Raised inside _atomic_writer, this deletes the temp file, so a cancelled
    # decrypt never leaves partial (unverified) plaintext on disk.
    if cancel is not None and cancel.is_set():
        raise CancelledError(CANCELLED_MESSAGE)


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #


def encrypt_file(
    in_path: Path,
    out_path: Path,
    password: str,
    progress: ProgressCallback | None = None,
    cancel: threading.Event | None = None,
) -> None:
    """Encrypt in_path to out_path. Streams the file; memory use stays flat.

    Setting `cancel` from another thread stops the operation at the next chunk
    with CancelledError; out_path is then not created or changed.
    """
    in_path, out_path = Path(in_path), Path(out_path)
    check_new_password(password)
    check_paths(in_path, out_path)

    header = _new_header()
    header_bytes = header.pack()
    try:
        total = in_path.stat().st_size
        _check_cancel(cancel)
        aesgcm = AESGCM(_derive_key(password, header))
        _check_cancel(cancel)
        _report(progress, 0, total)

        cs = header.chunk_size
        done = 0
        index = 0
        with open(in_path, "rb") as fin, _atomic_writer(out_path) as fout:
            fout.write(header_bytes)
            current = fin.read(cs)
            while True:
                _check_cancel(cancel)
                # Read one chunk ahead so we know whether `current` is the last.
                # A short (or empty) chunk is always last; a full chunk is last
                # only if EOF follows. An empty file yields one empty final chunk.
                if len(current) < cs:
                    following, last = b"", True
                else:
                    following = fin.read(cs)
                    last = not following

                # The header is authenticated as associated data on every chunk,
                # so tampering with any header field breaks decryption.
                fout.write(aesgcm.encrypt(_nonce(header, index, last), current, header_bytes))
                done += len(current)
                _report(progress, done, total)

                if last:
                    break
                current = following
                index += 1
    except OSError as exc:
        raise _friendly_os_error(exc) from None


def decrypt_file(
    in_path: Path,
    out_path: Path,
    password: str,
    progress: ProgressCallback | None = None,
    cancel: threading.Event | None = None,
) -> None:
    """Decrypt in_path to out_path, verifying every chunk.

    On any failure, including cancellation via `cancel`, the output path is not
    created or changed.
    """
    in_path, out_path = Path(in_path), Path(out_path)
    if not password:
        raise SealError("Please enter the password.")
    check_paths(in_path, out_path)

    try:
        with open(in_path, "rb") as fin:
            header_bytes = fin.read(HEADER_SIZE)
            # Validate before deriving the key (cheap checks before costly work).
            header = _parse_header(header_bytes)

            body_total = in_path.stat().st_size - HEADER_SIZE
            if body_total < TAG_SIZE:
                raise AuthenticationError(AUTH_FAILED_MESSAGE)

            _check_cancel(cancel)
            aesgcm = AESGCM(_derive_key(password, header))
            _check_cancel(cancel)
            _report(progress, 0, body_total)

            block = header.chunk_size + TAG_SIZE
            done = 0
            index = 0
            with _atomic_writer(out_path) as fout:
                current = fin.read(block)
                while True:
                    _check_cancel(cancel)
                    if len(current) < block:
                        following, last = b"", True
                    else:
                        following = fin.read(block)
                        last = not following

                    if len(current) < TAG_SIZE:
                        raise AuthenticationError(AUTH_FAILED_MESSAGE)
                    try:
                        plaintext = aesgcm.decrypt(
                            _nonce(header, index, last), current, header_bytes
                        )
                    except InvalidTag:
                        # Raising inside _atomic_writer deletes the temp file, so
                        # nothing unverified reaches out_path.
                        raise AuthenticationError(AUTH_FAILED_MESSAGE) from None
                    fout.write(plaintext)
                    done += len(current)
                    _report(progress, done, body_total)

                    if last:
                        break
                    current = following
                    index += 1
    except OSError as exc:
        raise _friendly_os_error(exc) from None
