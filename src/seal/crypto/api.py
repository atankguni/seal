"""Public operations: encrypt/decrypt files and folders, inspect .seal files,
and the input checks shared by the GUI and command line."""

from __future__ import annotations

import contextlib
import errno
import os
import threading
import unicodedata
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from seal.crypto import archive, kdf
from seal.crypto.errors import (
    AUTH_FAILED_KEYFILE_MESSAGE,
    AUTH_FAILED_MESSAGE,
    AuthenticationError,
    KeyfileError,
    SealError,
    WeakPasswordError,
)
from seal.crypto.format import (
    MAGIC,
    METADATA_SIZE,
    TAG_SIZE,
    Header,
    Kind,
    Metadata,
    new_header,
    pack_metadata,
    read_header,
    unpack_metadata,
)
from seal.crypto.stream import (
    ChunkDecryptor,
    ChunkEncryptor,
    ProgressReader,
    atomic_dir,
    atomic_file,
    check_cancel,
    nonce,
    remove_stale_temps,
)
from seal.paths import decrypted_name

MIN_PASSWORD_LENGTH = 10

ProgressCallback = Callable[[int, int], None]
"""progress(bytes_done, bytes_total). The first call, progress(0, total),
comes right after key derivation, so a UI can show an indeterminate
indicator until then."""

OutputChooser = Callable[[Metadata], Path]
"""Picks the output path once the original name and kind are known (after the
password has been verified, before anything is written)."""


@dataclass(frozen=True)
class FileInfo:
    """What can be learned from a .seal file without the password."""

    version: int
    needs_keyfile: bool
    kdf_name: str
    kdf_settings: str = ""  # e.g. "256 MiB, 3 iterations, 4 lanes"
    name_stored: bool = True  # False for v1 files (name comes from the file name)


@dataclass(frozen=True)
class Result:
    path: Path
    kind: Kind
    skipped: int = 0  # folder entries not stored (symlinks, special files)


# --------------------------------------------------------------------------- #
# Inspection and shared checks
# --------------------------------------------------------------------------- #


def is_seal_file(path: Path) -> bool:
    """True if path is a file starting with Seal's magic bytes (extension ignored)."""
    try:
        with open(path, "rb") as f:
            return f.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def read_info(path: Path) -> FileInfo:
    """Read a .seal file's header. Raises SealError if it isn't a valid one."""
    try:
        with open(path, "rb") as f:
            header = read_header(f)
    except OSError as exc:
        raise _friendly_os_error(exc) from None
    return FileInfo(
        header.version,
        header.needs_keyfile,
        header.kdf.name,
        header.kdf.describe(),
        name_stored=header.version >= 2,
    )


def check_new_password(password: str) -> None:
    """Raise WeakPasswordError if a password is too short to encrypt with."""
    if len(unicodedata.normalize("NFC", password)) < MIN_PASSWORD_LENGTH:
        raise WeakPasswordError(
            f"The password must be at least {MIN_PASSWORD_LENGTH} characters long."
        )


def check_encrypt_paths(in_path: Path, out_path: Path, keyfile: Path | None = None) -> None:
    """Raise SealError if in_path (file or folder) can't be encrypted to out_path
    (with keyfile, if given)."""
    in_path, out_path = Path(in_path), Path(out_path)
    if not in_path.exists():
        raise SealError("The file or folder to encrypt does not exist.")
    if not (in_path.is_file() or in_path.is_dir()):
        raise SealError("Only regular files and folders can be encrypted.")
    _check_output_file(in_path, out_path)
    if in_path.is_dir() and out_path.resolve().is_relative_to(in_path.resolve()):
        raise SealError("Save the encrypted file outside the folder being encrypted.")
    if keyfile is not None:
        check_keyfile(keyfile)
        _check_keyfile_location(Path(keyfile), in_path, out_path)


def _same_file(a: Path, b: Path) -> bool:
    if a.resolve() == b.resolve():
        return True
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def _check_keyfile_location(keyfile: Path, in_path: Path, out_path: Path) -> None:
    """A keyfile locked inside the file it unlocks is lost once the original is
    deleted, and one used as the output would be overwritten."""
    if _same_file(keyfile, out_path):
        raise KeyfileError("The keyfile can't be the output file: it would be overwritten.")
    if in_path.is_dir():
        if keyfile.resolve().is_relative_to(in_path.resolve()):
            raise KeyfileError(
                "The keyfile is inside the folder being encrypted. Move it somewhere else "
                "first, or it would end up locked inside the encrypted file."
            )
    elif _same_file(keyfile, in_path):
        raise KeyfileError(
            "The keyfile can't be the file being encrypted: once the original is "
            "deleted, the keyfile would be gone too."
        )


def check_decrypt_input(in_path: Path) -> None:
    in_path = Path(in_path)
    if not in_path.exists():
        raise SealError("The file to decrypt does not exist.")
    if not in_path.is_file():
        raise SealError("The file to decrypt must be a file, not a folder.")


def check_keyfile(keyfile: Path | None) -> None:
    if keyfile is not None and not Path(keyfile).is_file():
        raise KeyfileError("The keyfile does not exist.")


def _check_output_file(in_path: Path, out_path: Path) -> None:
    if out_path.is_dir():
        raise SealError("The output path is a folder. Choose a file name.")
    if not out_path.parent.is_dir():
        raise SealError("The output folder does not exist.")
    if in_path.resolve() == out_path.resolve() or (
        out_path.exists() and os.path.samefile(in_path, out_path)
    ):
        raise SealError("The output must be different from the input.")


def _check_output_for(kind: Kind, in_path: Path, out_path: Path) -> None:
    if kind is Kind.FILE:
        _check_output_file(in_path, out_path)
        return
    if out_path.exists():
        raise SealError(f'"{out_path.name}" already exists. Choose another name or location.')
    if not out_path.parent.is_dir():
        raise SealError("The output folder does not exist.")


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


def _report(progress: ProgressCallback | None, done: int, total: int) -> None:
    if progress is not None:
        progress(done, total)


# --------------------------------------------------------------------------- #
# Encrypt
# --------------------------------------------------------------------------- #


def _metadata_for(in_path: Path) -> Metadata:
    return Metadata(Kind.FOLDER if in_path.is_dir() else Kind.FILE, in_path.name)


def encrypt_file(
    in_path: Path,
    out_path: Path,
    password: str,
    *,
    keyfile: Path | None = None,
    progress: ProgressCallback | None = None,
    cancel: threading.Event | None = None,
) -> Result:
    """Encrypt a file or folder to out_path (format v2).

    The original name is stored inside, encrypted, so the output can have any
    name (e.g. a random one) and decrypting still restores it. Setting `cancel`
    from another thread stops at the next chunk with CancelledError; out_path
    is then not created or changed.
    """
    in_path, out_path = Path(in_path), Path(out_path)
    check_new_password(password)
    check_keyfile(keyfile)
    check_encrypt_paths(in_path, out_path, keyfile)
    meta = _metadata_for(in_path)
    remove_stale_temps(out_path.parent)

    try:
        secret = kdf.keyfile_secret(keyfile) if keyfile is not None else None
        total = archive.folder_size(in_path) if meta.kind is Kind.FOLDER else in_path.stat().st_size
        header = new_header(kdf.default_params(), needs_keyfile=secret is not None)

        check_cancel(cancel)
        aead = AESGCM(kdf.derive_key(password, header.kdf, header.salt, secret))
        check_cancel(cancel)
        _report(progress, 0, total)

        done = 0

        def count(n: int) -> None:
            nonlocal done
            done += n
            _report(progress, done, total)

        skipped = 0
        with atomic_file(out_path) as out:
            out.write(header.raw)
            out.write(aead.encrypt(nonce(header, 0, False), pack_metadata(meta), header.raw))
            encryptor = ChunkEncryptor(aead, header, out, cancel)
            if meta.kind is Kind.FOLDER:
                skipped = archive.write_folder(in_path, encryptor, count, cancel)
            else:
                with open(in_path, "rb") as f:
                    reader = ProgressReader(f, count, cancel)
                    while block := reader.read(header.chunk_size):
                        encryptor.write(block)
            encryptor.close()
    except OSError as exc:
        raise _friendly_os_error(exc) from None
    return Result(out_path, meta.kind, skipped)


# --------------------------------------------------------------------------- #
# Decrypt
# --------------------------------------------------------------------------- #


@dataclass
class _Opened:
    """A .seal file whose password has been verified (metadata decrypted)."""

    header: Header
    meta: Metadata
    reader: ChunkDecryptor  # the content, verified chunk by chunk


@contextlib.contextmanager
def _open_sealed(
    in_path: Path,
    password: str,
    keyfile: Path | None,
    progress: ProgressCallback | None,
    cancel: threading.Event | None,
) -> Iterator[_Opened]:
    """Validate the header, derive the key and check it against the metadata
    block (v2) before yielding. OSErrors in the body become SealErrors."""
    if not password:
        raise SealError("Please enter the password.")
    check_decrypt_input(in_path)
    check_keyfile(keyfile)
    try:
        with open(in_path, "rb") as f:
            header = read_header(f)  # validated before any expensive work
            if header.needs_keyfile and keyfile is None:
                raise KeyfileError("This file needs its keyfile. Choose the keyfile and try again.")
            # A keyfile given for a file that doesn't use one is ignored.
            secret = kdf.keyfile_secret(keyfile) if header.needs_keyfile and keyfile else None
            auth_message = (
                AUTH_FAILED_KEYFILE_MESSAGE if header.needs_keyfile else AUTH_FAILED_MESSAGE
            )

            body_total = in_path.stat().st_size - header.size
            if body_total < TAG_SIZE:
                raise AuthenticationError(auth_message)

            check_cancel(cancel)
            aead = AESGCM(kdf.derive_key(password, header.kdf, header.salt, secret))
            check_cancel(cancel)
            _report(progress, 0, body_total)

            done = 0

            def count(n: int) -> None:
                nonlocal done
                done += n
                _report(progress, done, body_total)

            meta = _read_metadata(f, header, aead, in_path, auth_message, count)
            reader = ChunkDecryptor(aead, header, f, auth_message, count, cancel)
            yield _Opened(header, meta, reader)
    except OSError as exc:
        raise _friendly_os_error(exc) from None


def decrypt_file(
    in_path: Path,
    output: Path | OutputChooser,
    password: str,
    *,
    keyfile: Path | None = None,
    progress: ProgressCallback | None = None,
    cancel: threading.Event | None = None,
) -> Result:
    """Decrypt a .seal file (v1 or v2), verifying every chunk.

    `output` is either the path to write, or a function that picks it from the
    file's metadata (original name and kind). For a folder, the output path is
    the folder to create; it must not exist yet.

    On any failure, including cancellation, nothing is created and an existing
    output file is left unchanged.
    """
    in_path = Path(in_path)
    with _open_sealed(in_path, password, keyfile, progress, cancel) as sealed:
        meta, reader = sealed.meta, sealed.reader
        out_path = Path(output(meta) if callable(output) else output)
        _check_output_for(meta.kind, in_path, out_path)
        remove_stale_temps(out_path.parent)
        if meta.kind is Kind.FOLDER:
            with atomic_dir(out_path) as tmp:
                archive.extract(reader, tmp)
                reader.verify_complete()
        else:
            with atomic_file(out_path) as out:
                while block := reader.read(sealed.header.chunk_size):
                    out.write(block)
                reader.verify_complete()
    return Result(out_path, meta.kind)


def verify_file(
    in_path: Path,
    password: str,
    *,
    keyfile: Path | None = None,
    progress: ProgressCallback | None = None,
    cancel: threading.Event | None = None,
) -> Metadata:
    """Check the password (and keyfile) and authenticate the whole file
    without writing anything. Returns the stored name and kind.

    Raises AuthenticationError if the password is wrong or any part of the
    file was damaged, modified or cut off.
    """
    in_path = Path(in_path)
    with _open_sealed(in_path, password, keyfile, progress, cancel) as sealed:
        sealed.reader.verify_complete()
    return sealed.meta


def rekey_file(
    in_path: Path,
    out_path: Path,
    password: str,
    new_password: str,
    *,
    keyfile: Path | None = None,
    new_keyfile: Path | None = None,
    progress: ProgressCallback | None = None,
    cancel: threading.Event | None = None,
) -> Result:
    """Re-encrypt a .seal file with a new password and/or keyfile.

    The content streams straight from the decryptor into the encryptor, so no
    plaintext is written to disk. out_path may be in_path (replace in place):
    the new file only replaces it once every chunk of the old one has been
    verified. The result is always format v2 with the current KDF defaults
    (a v1 file keeps the name it would decrypt to).
    """
    in_path, out_path = Path(in_path), Path(out_path)
    check_new_password(new_password)
    check_decrypt_input(in_path)
    check_keyfile(new_keyfile)
    in_place = _same_file(in_path, out_path)
    if not in_place:
        _check_output_file(in_path, out_path)
    if new_keyfile is not None and (
        _same_file(new_keyfile, in_path) or _same_file(new_keyfile, out_path)
    ):
        raise KeyfileError("The keyfile can't be the encrypted file itself.")
    remove_stale_temps(out_path.parent)

    try:
        secret = kdf.keyfile_secret(new_keyfile) if new_keyfile is not None else None
        header = new_header(kdf.default_params(), needs_keyfile=secret is not None)
        # Output outside, input inside: the input is closed before the temp file
        # replaces it (Windows can't replace a file that is still open).
        with (
            atomic_file(out_path) as out,
            _open_sealed(in_path, password, keyfile, progress, cancel) as sealed,
        ):
            aead = AESGCM(kdf.derive_key(new_password, header.kdf, header.salt, secret))
            check_cancel(cancel)
            out.write(header.raw)
            out.write(aead.encrypt(nonce(header, 0, False), pack_metadata(sealed.meta), header.raw))
            encryptor = ChunkEncryptor(aead, header, out, cancel)
            while block := sealed.reader.read(header.chunk_size):
                encryptor.write(block)
            sealed.reader.verify_complete()  # before the new file can replace anything
            encryptor.close()
    except OSError as exc:
        raise _friendly_os_error(exc) from None
    return Result(out_path, sealed.meta.kind)


def _read_metadata(
    f: BinaryIO,
    header: Header,
    aead: AESGCM,
    in_path: Path,
    auth_message: str,
    count: Callable[[int], None],
) -> Metadata:
    fallback = decrypted_name(in_path).name
    if header.version == 1:
        return Metadata(Kind.FILE, fallback)  # v1 has no metadata block
    block = f.read(METADATA_SIZE + TAG_SIZE)
    try:
        plain = aead.decrypt(nonce(header, 0, False), block, header.raw)
    except InvalidTag:
        # The first thing checked with the key: this is where a wrong password shows.
        raise AuthenticationError(auth_message) from None
    count(len(block))
    return unpack_metadata(plain, fallback)
