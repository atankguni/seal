"""GUI decisions that don't need a window, so they can be unit-tested."""

from __future__ import annotations

from enum import Enum
from pathlib import Path

from seal import crypto

EXTENSION = ".seal"


class Mode(Enum):
    ENCRYPT = "encrypt"
    DECRYPT = "decrypt"

    @property
    def label(self) -> str:
        """Text shown on the mode selector and the action button."""
        return self.value.capitalize()

    @classmethod
    def from_label(cls, label: str) -> Mode:
        return cls(label.lower())


def suggest_output(in_path: Path, mode: Mode) -> Path:
    """report.pdf -> report.pdf.seal; report.pdf.seal -> report.pdf;
    anything else being decrypted -> <name>.decrypted."""
    if mode is Mode.ENCRYPT:
        return in_path.with_name(in_path.name + EXTENSION)
    name = in_path.name
    if name.lower().endswith(EXTENSION) and len(name) > len(EXTENSION):
        return in_path.with_name(name[: -len(EXTENSION)])
    return in_path.with_name(name + ".decrypted")


def mode_for_file(path: Path) -> Mode:
    """Decrypt if the file is a Seal file (by content, not extension)."""
    return Mode.DECRYPT if crypto.is_seal_file(path) else Mode.ENCRYPT


def initial_file_from_argv(argv: list[str]) -> Path | None:
    """First argument that is an existing file, e.g. `seal report.pdf`.

    Ignores options and the `-psn_...` argument old macOS versions pass to apps.
    """
    for arg in argv:
        if arg.startswith("-"):
            continue
        path = Path(arg).expanduser()
        if path.is_file():
            return path.resolve()
    return None


def validate_job(
    mode: Mode, in_path: Path, out_path: Path, password: str, confirmation: str
) -> str | None:
    """Return a user-facing error message, or None if the job can start.

    Uses the same checks as seal.crypto, so the UI and the crypto layer can
    never disagree. Questions for the user (overwrite? encrypt twice?) are
    asked separately by the UI after this passes.
    """
    try:
        crypto.check_paths(in_path, out_path)
        if mode is Mode.ENCRYPT:
            crypto.check_new_password(password)
            if password != confirmation:
                return "The passwords do not match."
        elif not password:
            return "Please enter the password."
        elif not crypto.is_seal_file(in_path):
            return "This is not a Seal file."
    except crypto.SealError as exc:
        return str(exc)
    return None
