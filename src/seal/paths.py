"""Output file naming, shared by the GUI and the command-line tool."""

from __future__ import annotations

import secrets
from pathlib import Path

EXTENSION = ".seal"
_RANDOM_ALPHABET = "abcdefghijkmnpqrstuvwxyz23456789"  # no look-alikes (l/1, o/0)


def encrypted_name(in_path: Path) -> Path:
    """report.pdf -> report.pdf.seal; Photos/ -> Photos.seal"""
    return in_path.with_name(in_path.name + EXTENSION)


def decrypted_name(in_path: Path) -> Path:
    """report.pdf.seal -> report.pdf; anything else -> <name>.decrypted"""
    name = in_path.name
    if name.lower().endswith(EXTENSION) and len(name) > len(EXTENSION):
        return in_path.with_name(name[: -len(EXTENSION)])
    return in_path.with_name(name + ".decrypted")


def random_name() -> str:
    """A name that says nothing about the content, e.g. "k7m2xq9fhd.seal".

    The real name is stored inside the encrypted file and restored on decrypt.
    """
    return "".join(secrets.choice(_RANDOM_ALPHABET) for _ in range(10)) + EXTENSION


def unique_path(path: Path) -> Path:
    """path if it's free, else "name (1).ext", "name (2).ext", ... like browsers
    do for downloads. Folders get "name (1)"."""
    if not path.exists():
        return path
    stem, suffix = (
        (path.stem, path.suffix) if path.suffix and not path.is_dir() else (path.name, "")
    )
    n = 1
    while True:
        candidate = path.with_name(f"{stem} ({n}){suffix}")
        if not candidate.exists():
            return candidate
        n += 1
