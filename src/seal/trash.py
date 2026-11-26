"""Moving the original to the Trash after encrypting, only when it is safe.

The sequence, shared by the app and the command line:

1. snapshot(original) before encrypting,
2. encrypt,
3. trash_original(): decrypt the new .seal file in memory with the same
   password and keyfile (every chunk authenticated, nothing written), check
   that it holds the original's name and kind, check that the original wasn't
   changed while it was being encrypted, and only then move it to the Trash.

If any step fails, the original stays where it is. Moving to the Trash is not
secure deletion: see platform.move_to_trash.
"""

from __future__ import annotations

import os
import threading
from dataclasses import dataclass
from pathlib import Path

from seal import crypto
from seal.platform import TrashError, move_to_trash


class OriginalKept(Exception):
    """The original was not moved; str(exc) says why (user-facing)."""


@dataclass(frozen=True)
class Snapshot:
    """Names, sizes and modification times: enough to notice a change."""

    entries: tuple[tuple[str, bool, int, int], ...]


def snapshot(path: Path) -> Snapshot:
    def entry(p: Path, rel: str) -> tuple[str, bool, int, int]:
        st = p.lstat()
        return (rel, p.is_dir() and not p.is_symlink(), st.st_size, st.st_mtime_ns)

    entries = [entry(path, ".")]
    if path.is_dir() and not path.is_symlink():
        for root, dirs, files in os.walk(path, followlinks=False):
            dirs.sort()
            for name in (*dirs, *sorted(files)):
                full = Path(root) / name
                entries.append(entry(full, full.relative_to(path).as_posix()))
    return Snapshot(tuple(entries))


def trash_original(
    original: Path,
    encrypted: Path,
    password: str,
    before: Snapshot,
    *,
    keyfile: Path | None = None,
    progress: crypto.ProgressCallback | None = None,
    cancel: threading.Event | None = None,
) -> None:
    """Verify `encrypted`, then move `original` to the Trash.

    Raises OriginalKept (original untouched) if anything is off. A wrong
    password can't happen here (it was just used to encrypt), so any
    verification failure means the new file is damaged.
    """
    try:
        meta = crypto.verify_file(
            encrypted, password, keyfile=keyfile, progress=progress, cancel=cancel
        )
    except crypto.CancelledError:
        raise OriginalKept("checking the encrypted file was cancelled") from None
    except crypto.SealError as exc:
        raise OriginalKept(f"the encrypted file didn't pass the check ({exc})") from None

    expected = crypto.Kind.FOLDER if original.is_dir() else crypto.Kind.FILE
    if meta.kind is not expected or meta.name != original.name:
        raise OriginalKept("the encrypted file doesn't match it")
    try:
        changed = snapshot(original) != before
    except OSError:
        changed = True
    if changed:
        raise OriginalKept(
            "it changed while it was being encrypted, so the encrypted copy may be out of date"
        )
    try:
        move_to_trash(original)
    except TrashError as exc:
        raise OriginalKept(str(exc)) from None
