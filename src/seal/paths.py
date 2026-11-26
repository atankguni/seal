"""Output file naming, shared by the GUI and the command-line tool."""

from __future__ import annotations

from pathlib import Path

EXTENSION = ".seal"


def encrypted_name(in_path: Path) -> Path:
    """report.pdf -> report.pdf.seal"""
    return in_path.with_name(in_path.name + EXTENSION)


def decrypted_name(in_path: Path) -> Path:
    """report.pdf.seal -> report.pdf; anything else -> <name>.decrypted"""
    name = in_path.name
    if name.lower().endswith(EXTENSION) and len(name) > len(EXTENSION):
        return in_path.with_name(name[: -len(EXTENSION)])
    return in_path.with_name(name + ".decrypted")
