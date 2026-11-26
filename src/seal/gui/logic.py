"""GUI decisions that don't need a window, so they can be unit-tested."""

from __future__ import annotations

from collections.abc import Sequence
from enum import Enum
from pathlib import Path

from seal import crypto
from seal.paths import encrypted_name, random_name, unique_path
from seal.platform import trash_name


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


ONE_AT_A_TIME = "Drop one file or folder at a time."


def suggest_output(in_path: Path, mode: Mode, hide_name: bool = False) -> Path:
    """Default output for the selection.

    Encrypt: the .seal file to write (a random name if hide_name).
    Decrypt: the folder to restore into; the name comes from the file itself.
    """
    if mode is Mode.DECRYPT:
        return in_path.parent
    return in_path.parent / random_name() if hide_name else encrypted_name(in_path)


def decrypt_destination(folder: Path, meta: crypto.Metadata) -> Path:
    """Where a decrypted file/folder goes: its original name in `folder`,
    numbered ("report (1).pdf") instead of overwriting anything."""
    return unique_path(folder / meta.name)


def mode_for_file(path: Path) -> Mode:
    """Decrypt if the file is a Seal file (by content, not extension)."""
    return Mode.DECRYPT if path.is_file() and crypto.is_seal_file(path) else Mode.ENCRYPT


def needs_keyfile(path: Path) -> bool:
    try:
        return crypto.read_info(path).needs_keyfile
    except crypto.SealError:
        return False


def initial_file_from_argv(argv: list[str]) -> Path | None:
    """First argument that is an existing file or folder, e.g. `seal report.pdf`.

    Ignores options and the `-psn_...` argument old macOS versions pass to apps.
    """
    for arg in argv:
        if arg.startswith("-"):
            continue
        path = Path(arg).expanduser()
        if path.is_file() or path.is_dir():
            return path.resolve()
    return None


def pick_dropped_path(paths: Sequence[str]) -> tuple[Path | None, str | None]:
    """Choose the file or folder from a drop or an "open with" request.

    Returns (path, None) for one usable path, or (None, message) explaining why
    the drop can't be used.
    """
    if not paths:
        return None, None
    if len(paths) > 1:
        return None, ONE_AT_A_TIME
    path = Path(paths[0])
    if not (path.is_file() or path.is_dir()):
        return None, "That item can't be opened."
    return path, None


def validate_job(
    mode: Mode,
    in_path: Path,
    out_path: Path,
    password: str,
    confirmation: str,
    keyfile: Path | None = None,
) -> str | None:
    """Return a user-facing error message, or None if the job can start.

    Uses the same checks as seal.crypto, so the UI and the crypto layer can
    never disagree. Questions for the user (overwrite? encrypt twice?) are
    asked separately by the UI after this passes.
    """
    try:
        crypto.check_keyfile(keyfile)
        if mode is Mode.ENCRYPT:
            crypto.check_encrypt_paths(in_path, out_path, keyfile)
            crypto.check_new_password(password)
            if password != confirmation:
                return "The passwords do not match."
            return None

        crypto.check_decrypt_input(in_path)
        info = crypto.read_info(in_path)
        if not out_path.is_dir():
            return "Choose an existing folder to save the decrypted file in."
        if not password:
            return "Please enter the password."
        if info.needs_keyfile and keyfile is None:
            return "This file needs its keyfile. Choose it under Keyfile."
    except crypto.NotASealFileError:
        return "This is not a Seal file."
    except crypto.SealError as exc:
        return str(exc)
    return None


def describe_result(mode: Mode, result: crypto.Result, trashed: bool = False) -> str:
    folder = result.kind is crypto.Kind.FOLDER
    if mode is Mode.ENCRYPT:
        what = "folder" if folder else "file"
        fate = f"was moved to the {trash_name()}" if trashed else "was not deleted"
        message = f"Encrypted to {result.path.name}. The original {what} {fate}."
    else:
        message = f"Decrypted {'folder' if folder else 'to'} {result.path.name}."
    if result.skipped:
        items = "item was" if result.skipped == 1 else "items were"
        message += f" {result.skipped} {items} skipped (links or special files)."
    return message


def trash_confirmation(in_path: Path) -> str:
    """Asked once before an encrypt that will move the original to the Trash."""
    what = "folder" if in_path.is_dir() else "file"
    return (
        f"After encrypting, Seal will check the encrypted file and then move the original "
        f'{what} "{in_path.name}" to the {trash_name()}.\n\n'
        "Make sure you remember the password"
        " (and keep the keyfile, if you use one): without them the encrypted file can't "
        "be opened.\n\n"
        f"The {trash_name()} is not secure deletion: empty it when you're sure."
    )


def describe_kept(result: crypto.Result, reason: str) -> str:
    """Encryption worked, but the original couldn't be moved to the Trash."""
    what = "folder" if result.kind is crypto.Kind.FOLDER else "file"
    return f"Encrypted to {result.path.name}, but the original {what} was kept: {reason}."
