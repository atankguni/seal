"""Operating-system integration: everything that differs between macOS,
Windows and Linux lives here, so the rest of the code stays portable."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


def reveal_label() -> str:
    """Button text for revealing a file in the system file manager."""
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
