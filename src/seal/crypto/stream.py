"""Chunked AES-256-GCM streams and atomic output.

ChunkEncryptor is a write-only file object and ChunkDecryptor a read-only one,
so the same code path serves plain files and tar archives (tarfile reads and
writes through them in streaming mode).

Each chunk's nonce is nonce_prefix || chunk index (uint32) || final flag. The
index stops chunks being reordered or dropped from the middle; the final flag
stops truncation at a chunk boundary and appended data. The header is
associated data for every chunk, so any change to it breaks decryption.
"""

from __future__ import annotations

import contextlib
import io
import os
import shutil
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import IO, BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from seal.crypto.errors import CANCELLED_MESSAGE, AuthenticationError, CancelledError, SealError
from seal.crypto.format import TAG_SIZE, Header

MAX_CHUNK_INDEX = 2**32 - 1

ByteCounter = Callable[[int], None]
"""Called with the number of bytes just processed."""


def check_cancel(cancel: threading.Event | None) -> None:
    # Raised inside atomic_file/atomic_dir, this deletes the temp output, so a
    # cancelled decrypt never leaves partial (unverified) plaintext on disk.
    if cancel is not None and cancel.is_set():
        raise CancelledError(CANCELLED_MESSAGE)


def nonce(header: Header, index: int, last: bool) -> bytes:
    if index > MAX_CHUNK_INDEX:
        raise SealError("The file is too large for the Seal format.")
    return header.nonce_prefix + index.to_bytes(4, "big") + (b"\x01" if last else b"\x00")


# --------------------------------------------------------------------------- #
# Atomic output
# --------------------------------------------------------------------------- #


@contextlib.contextmanager
def atomic_file(out_path: Path) -> Iterator[IO[bytes]]:
    """Write to a hidden temp file next to out_path; move it into place only
    if the block finishes without an exception (then it replaces out_path).

    Same directory -> os.replace is atomic and never crosses filesystems. The
    temp file is created with 0600 permissions.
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


@contextlib.contextmanager
def atomic_dir(out_path: Path) -> Iterator[Path]:
    """Like atomic_file, for a folder. out_path must not exist yet."""
    tmp_path = Path(tempfile.mkdtemp(dir=out_path.parent, prefix=".seal-", suffix=".tmp"))
    try:
        yield tmp_path
        if out_path.exists():
            raise SealError(f'"{out_path.name}" already exists.')
        os.rename(tmp_path, out_path)
    except BaseException:
        shutil.rmtree(tmp_path, ignore_errors=True)
        raise


TEMP_PATTERN = ".seal-*.tmp"
STALE_AFTER = 60 * 60  # seconds without any write


def _newest_mtime(path: Path) -> float:
    newest = path.lstat().st_mtime
    if path.is_dir() and not path.is_symlink():
        for root, dirs, files in os.walk(path):
            for name in (*dirs, *files):
                with contextlib.suppress(OSError):
                    newest = max(newest, os.lstat(os.path.join(root, name)).st_mtime)
    return newest


def remove_stale_temps(folder: Path, stale_after: float = STALE_AFTER) -> int:
    """Delete temp files/folders that a crash or power loss left in folder.

    Cancel and errors clean up after themselves; only a killed process leaves
    a temp behind, possibly holding partial (unverified) plaintext. A temp
    still being written has recent modification times, so anything untouched
    for `stale_after` seconds is abandoned. Returns how many were removed.
    """
    removed = 0
    cutoff = time.time() - stale_after
    try:
        candidates = list(Path(folder).glob(TEMP_PATTERN))
    except OSError:
        return 0
    for path in candidates:
        try:
            if _newest_mtime(path) > cutoff:
                continue
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
            else:
                path.unlink()
            removed += 1
        except OSError:
            continue  # best effort: never fail an operation over cleanup
    return removed


# --------------------------------------------------------------------------- #
# Streams
# --------------------------------------------------------------------------- #


class ChunkEncryptor:
    """Write-only file object that encrypts into `sink` chunk by chunk.

    A chunk is emitted only once more data follows it, so close() always has a
    final chunk to flag (empty if no data was written at all).
    """

    def __init__(
        self,
        aead: AESGCM,
        header: Header,
        sink: IO[bytes],
        cancel: threading.Event | None = None,
    ) -> None:
        self._aead = aead
        self._header = header
        self._sink = sink
        self._cancel = cancel
        self._index = header.first_content_index
        self._buffer = bytearray()
        self.closed = False

    def write(self, data: bytes) -> int:
        self._buffer += data
        size = self._header.chunk_size
        while len(self._buffer) > size:
            self._emit(bytes(self._buffer[:size]), last=False)
            del self._buffer[:size]
        return len(data)

    def close(self) -> None:
        if not self.closed:
            self._emit(bytes(self._buffer), last=True)
            self._buffer.clear()
            self.closed = True

    # A write-only stream: the rest of the file-object interface (which
    # tarfile's type hints ask for) is unsupported, as for a pipe.
    def read(self, size: int = -1, /) -> bytes:
        raise io.UnsupportedOperation("not readable")

    def tell(self) -> int:
        raise io.UnsupportedOperation("not seekable")

    def seek(self, pos: int, /) -> int:
        raise io.UnsupportedOperation("not seekable")

    def _emit(self, chunk: bytes, last: bool) -> None:
        check_cancel(self._cancel)
        n = nonce(self._header, self._index, last)
        self._sink.write(self._aead.encrypt(n, chunk, self._header.raw))
        self._index += 1


class ChunkDecryptor:
    """Read-only file object that yields verified plaintext from `source`.

    Every chunk is authenticated before any of its bytes are returned. The
    stream is complete only once `finished` is True (the final chunk was
    verified); callers must call verify_complete() after consuming it.
    """

    def __init__(
        self,
        aead: AESGCM,
        header: Header,
        source: BinaryIO,
        auth_message: str,
        consumed: ByteCounter | None = None,
        cancel: threading.Event | None = None,
    ) -> None:
        self._aead = aead
        self._header = header
        self._source = source
        self._auth_message = auth_message
        self._consumed = consumed
        self._cancel = cancel
        self._index = header.first_content_index
        self._block = header.chunk_size + TAG_SIZE
        self._next = source.read(self._block)
        self._plain = b""
        self._pos = 0
        self.finished = False

    def _decrypt_next(self) -> None:
        check_cancel(self._cancel)
        current = self._next
        # Read one block ahead: a block is the final one when EOF follows it.
        if len(current) < self._block:
            self._next, last = b"", True
        else:
            self._next = self._source.read(self._block)
            last = not self._next
        if len(current) < TAG_SIZE:
            raise AuthenticationError(self._auth_message)
        try:
            self._plain = self._aead.decrypt(
                nonce(self._header, self._index, last), current, self._header.raw
            )
        except InvalidTag:
            raise AuthenticationError(self._auth_message) from None
        self._pos = 0
        self._index += 1
        self.finished = last
        if self._consumed is not None:
            self._consumed(len(current))

    def read(self, size: int = -1) -> bytes:
        out = bytearray()
        while size < 0 or len(out) < size:
            if self._pos >= len(self._plain):
                if self.finished:
                    break
                self._decrypt_next()
                continue
            want = len(self._plain) - self._pos if size < 0 else size - len(out)
            out += self._plain[self._pos : self._pos + want]
            self._pos += want
        return bytes(out)

    # A read-only stream: the rest of the file-object interface is unsupported.
    def write(self, data: bytes, /) -> int:
        raise io.UnsupportedOperation("not writable")

    def tell(self) -> int:
        raise io.UnsupportedOperation("not seekable")

    def seek(self, pos: int, /) -> int:
        raise io.UnsupportedOperation("not seekable")

    def close(self) -> None:
        """Nothing to release: the underlying file belongs to the caller."""

    def verify_complete(self) -> None:
        """Authenticate everything up to the final chunk, even data the caller
        didn't need (e.g. tar padding). Raises if the file was truncated."""
        while not self.finished:
            self._decrypt_next()
        if self._pos < len(self._plain):
            self._pos = len(self._plain)


class ProgressReader:
    """Wraps a file being read: reports bytes read and checks for cancel."""

    def __init__(self, f: BinaryIO, counter: ByteCounter, cancel: threading.Event | None) -> None:
        self._f = f
        self._counter = counter
        self._cancel = cancel

    def read(self, size: int = -1) -> bytes:
        check_cancel(self._cancel)
        data = self._f.read(size)
        self._counter(len(data))
        return data
