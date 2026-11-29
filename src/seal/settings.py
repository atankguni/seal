"""The app's remembered preferences, stored as a small JSON file.

Only harmless choices are stored: the "hide the file name" option, the last
folder a file was chosen from, and the window size. Never passwords, never
keyfile paths (where a keyfile lives is part of the secret) and never names of
files that were encrypted.

A missing, unreadable or malformed file just means defaults, and a failed save
is ignored: preferences must never stop Seal from working.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

_SIZE = re.compile(r"^(\d{2,5})x(\d{2,5})$")


@dataclass
class Settings:
    hide_name: bool = False
    last_folder: str = ""  # where the last file or folder was chosen from
    window_size: str = ""  # "WIDTHxHEIGHT", position is left to the OS

    def last_folder_path(self) -> Path | None:
        """The remembered folder, if it still exists."""
        if self.last_folder and Path(self.last_folder).is_dir():
            return Path(self.last_folder)
        return None

    def size(self, minimum: tuple[int, int]) -> tuple[int, int] | None:
        """The remembered window size, at least `minimum`, or None."""
        match = _SIZE.match(self.window_size)
        if not match:
            return None
        return max(int(match[1]), minimum[0]), max(int(match[2]), minimum[1])


def config_dir() -> Path:
    if override := os.environ.get("SEAL_CONFIG_DIR"):
        return Path(override)
    if sys.platform == "darwin":
        folder = Path.home() / "Library" / "Application Support" / "Seal"
    elif sys.platform == "win32":
        base = os.environ.get("APPDATA")
        folder = Path(base) / "Seal" if base else Path.home() / "AppData" / "Roaming" / "Seal"
    else:
        base = os.environ.get("XDG_CONFIG_HOME")
        folder = (Path(base) if base else Path.home() / ".config") / "seal"
    return folder


def settings_path() -> Path:
    return config_dir() / "settings.json"


def load(path: Path | None = None) -> Settings:
    path = path or settings_path()
    try:
        parsed: object = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return Settings()
    if not isinstance(parsed, dict):
        return Settings()
    # Each field read explicitly, with its type checked: a value of the wrong
    # type (a hand-edited or future file) falls back to the default.
    defaults = Settings()
    hide_name: object = parsed.get("hide_name")
    last_folder: object = parsed.get("last_folder")
    window_size: object = parsed.get("window_size")
    return Settings(
        hide_name=hide_name if isinstance(hide_name, bool) else defaults.hide_name,
        last_folder=last_folder if isinstance(last_folder, str) else defaults.last_folder,
        window_size=window_size if isinstance(window_size, str) else defaults.window_size,
    )


def save(settings: Settings, path: Path | None = None) -> None:
    path = path or settings_path()
    with contextlib.suppress(OSError):
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".settings-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(asdict(settings), f, indent=2)
            os.replace(tmp, path)
        except OSError:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
