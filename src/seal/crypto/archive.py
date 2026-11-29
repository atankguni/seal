"""Folders as tar archives, streamed through the encryptor/decryptor.

The archive never exists unencrypted on disk: tarfile writes straight into a
ChunkEncryptor and reads straight from a ChunkDecryptor (streaming modes "w|"
and "r|").

Writing: regular files, folders and hard links are stored; symbolic links and
special files (sockets, devices, FIFOs) are skipped and counted. Following a
symlink could pull in files from outside the folder, and storing it could
point outside the folder when restored.

Reading: extraction uses tarfile's "data" filter, which rejects absolute paths,
"..", links pointing outside the destination and device files, and drops
set-uid bits. The archive is authenticated, but only as trustworthy as whoever
knew the password.
"""

from __future__ import annotations

import os
import tarfile
import threading
from pathlib import Path

from seal.crypto.errors import SealError
from seal.crypto.stream import (
    ByteCounter,
    ChunkDecryptor,
    ChunkEncryptor,
    ProgressReader,
    check_cancel,
)

UNSAFE_ARCHIVE_MESSAGE = "The folder inside this file can't be restored safely (unsafe paths)."


def _require_data_filter() -> None:
    # Python 3.12+, and security releases 3.10.12+ / 3.11.4+.
    if not hasattr(tarfile, "data_filter"):
        raise SealError("Folders need Python 3.10.12, 3.11.4 or newer.")


def _walk(folder: Path) -> list[Path]:
    """Every entry under folder (not folder itself), parents before children,
    in a stable order. Symlinked folders are not followed."""
    entries: list[Path] = []
    for root, dirs, files in os.walk(folder, followlinks=False):
        dirs.sort()
        base = Path(root)
        entries.extend(base / d for d in dirs)
        entries.extend(base / f for f in sorted(files))
    return entries


def folder_size(folder: Path) -> int:
    """Total bytes of regular files, for progress reporting."""
    total = 0
    for path in _walk(folder):
        if path.is_file() and not path.is_symlink():
            total += path.stat().st_size
    return total


def write_folder(
    folder: Path, sink: ChunkEncryptor, counter: ByteCounter, cancel: threading.Event | None
) -> int:
    """Write folder's contents as a tar stream into sink. Returns how many
    entries were skipped (symlinks, special files)."""
    _require_data_filter()
    skipped = 0
    with tarfile.open(fileobj=sink, mode="w|", format=tarfile.PAX_FORMAT) as tar:
        for path in _walk(folder):
            check_cancel(cancel)
            arcname = path.relative_to(folder).as_posix()
            info = tar.gettarinfo(str(path), arcname=arcname)
            if info.isreg():
                with open(path, "rb") as f:
                    tar.addfile(info, ProgressReader(f, counter, cancel))
            elif info.isdir() or info.islnk():
                tar.addfile(info)
            else:
                skipped += 1
    return skipped


def extract(source: ChunkDecryptor, dest: Path) -> None:
    """Extract a tar stream into the (empty, temporary) folder dest."""
    _require_data_filter()
    try:
        with tarfile.open(fileobj=source, mode="r|") as tar:
            tar.extractall(dest, filter="data")
    except tarfile.FilterError:
        raise SealError(UNSAFE_ARCHIVE_MESSAGE) from None
    except tarfile.TarError:
        raise SealError("The folder inside this file is damaged.") from None
