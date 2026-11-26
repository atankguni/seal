"""UI decisions that don't need a window, kept here so they can be unit-tested."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from seal import crypto

ENCRYPT = "Encrypt"
DECRYPT = "Decrypt"
EXTENSION = ".seal"


def suggest_output(in_path: Path, mode: str) -> Path:
    """report.pdf -> report.pdf.seal; report.pdf.seal -> report.pdf;
    anything else being decrypted -> <name>.decrypted."""
    if mode == ENCRYPT:
        return in_path.with_name(in_path.name + EXTENSION)
    name = in_path.name
    if name.lower().endswith(EXTENSION) and len(name) > len(EXTENSION):
        return in_path.with_name(name[: -len(EXTENSION)])
    return in_path.with_name(name + ".decrypted")


def mode_for_file(path: Path) -> str:
    """Decrypt if the file is a Seal file (by content, not extension)."""
    return DECRYPT if crypto.is_seal_file(path) else ENCRYPT


def initial_file_from_argv(argv: list[str]) -> Path | None:
    """First argument that is an existing file, e.g. `main.py report.pdf`.

    Ignores options and the `-psn_...` argument old macOS versions pass to apps.
    """
    for arg in argv:
        if arg.startswith("-"):
            continue
        path = Path(arg).expanduser()
        if path.is_file():
            return path.resolve()
    return None


def reveal_label() -> str:
    if sys.platform == "darwin":
        return "Show in Finder"
    if sys.platform == "win32":
        return "Show in Explorer"
    return "Open folder"


def reveal_in_file_manager(path: Path) -> None:
    """Open the system file manager with `path` selected (or its folder on Linux)."""
    if sys.platform == "darwin":
        subprocess.Popen(["open", "-R", str(path)])
    elif sys.platform == "win32":
        subprocess.Popen(["explorer", f"/select,{os.path.normpath(path)}"])
    else:
        subprocess.Popen(["xdg-open", str(path.parent)])
