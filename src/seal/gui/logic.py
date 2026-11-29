"""GUI decisions that don't need a window, so they can be unit-tested."""

from __future__ import annotations

from collections.abc import Sequence
from enum import Enum
from pathlib import Path

from seal import crypto
from seal._typing import assert_never
from seal.paths import encrypted_name, random_name, unique_path
from seal.platform import trash_name


class Mode(Enum):
    ENCRYPT = "encrypt"
    DECRYPT = "decrypt"
    VERIFY = "verify"  # check password + whole file, write nothing
    REKEY = "rekey"  # change the password (and/or keyfile) in place

    # Every property matches on all members, so adding a mode makes mypy
    # point at each place that needs a decision for it.

    @property
    def label(self) -> str:
        """Text shown on the mode selector and the action button."""
        match self:
            case Mode.ENCRYPT:
                return "Encrypt"
            case Mode.DECRYPT:
                return "Decrypt"
            case Mode.VERIFY:
                return "Verify"
            case Mode.REKEY:
                return "Change Password"
            case _:
                assert_never(self)

    @classmethod
    def from_label(cls, label: str) -> Mode:
        for mode in cls:
            if mode.label == label:
                return mode
        raise ValueError(label)

    @property
    def needs_seal_file(self) -> bool:
        match self:
            case Mode.ENCRYPT:
                return False
            case Mode.DECRYPT | Mode.VERIFY | Mode.REKEY:
                return True
            case _:
                assert_never(self)

    @property
    def has_output(self) -> bool:
        """Verify writes nothing and Change Password replaces the file itself."""
        match self:
            case Mode.ENCRYPT | Mode.DECRYPT:
                return True
            case Mode.VERIFY | Mode.REKEY:
                return False
            case _:
                assert_never(self)

    @property
    def sets_new_password(self) -> bool:
        """Has a (new) password to confirm and rate."""
        match self:
            case Mode.ENCRYPT | Mode.REKEY:
                return True
            case Mode.DECRYPT | Mode.VERIFY:
                return False
            case _:
                assert_never(self)

    @property
    def working_status(self) -> str:
        """Status text while data is being processed."""
        match self:
            case Mode.ENCRYPT:
                return "Encrypting…"
            case Mode.DECRYPT:
                return "Decrypting…"
            case Mode.VERIFY:
                return "Verifying…"
            case Mode.REKEY:
                return "Re-encrypting…"
            case _:
                assert_never(self)


ONE_AT_A_TIME = "Drop one file or folder at a time."


def suggest_output(in_path: Path, mode: Mode, hide_name: bool = False) -> Path:
    """Default output for the selection.

    Encrypt: the .seal file to write (a random name if hide_name).
    Decrypt: the folder to restore into; the name comes from the file itself.
    """
    if mode is Mode.ENCRYPT:
        return in_path.parent / random_name() if hide_name else encrypted_name(in_path)
    if mode is Mode.DECRYPT:
        return in_path.parent
    return in_path  # Verify / Change Password: no separate output


def decrypt_destination(folder: Path, meta: crypto.Metadata) -> Path:
    """Where a decrypted file/folder goes: its original name in `folder`,
    numbered ("report (1).pdf") instead of overwriting anything."""
    return unique_path(folder / meta.name)


def mode_for_file(path: Path, current: Mode = Mode.ENCRYPT) -> Mode:
    """The mode that fits path: Encrypt for anything that isn't a Seal file
    (by content, not extension). For a Seal file, keep the current mode if it
    works on Seal files (Verify, Change Password), otherwise Decrypt."""
    if not (path.is_file() and crypto.is_seal_file(path)):
        return Mode.ENCRYPT
    return current if current.needs_seal_file else Mode.DECRYPT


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
    *,
    new_password: str = "",
    new_keyfile: Path | None = None,
) -> str | None:
    """Return a user-facing error message, or None if the job can start.

    `confirmation` confirms the password being set: `password` when
    encrypting, `new_password` when changing the password. `out_path` is
    ignored for Verify and Change Password.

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
        if mode is Mode.DECRYPT and not out_path.is_dir():
            return "Choose an existing folder to save the decrypted file in."
        if not password:
            return (
                "Please enter the password."
                if mode is not Mode.REKEY
                else ("Please enter the current password.")
            )
        if info.needs_keyfile and keyfile is None:
            return "This file needs its keyfile. Choose it under Keyfile."
        if mode is Mode.REKEY:
            if not new_password:
                return "Please enter a new password."
            if new_password != confirmation:
                return "The new passwords do not match."
            crypto.check_keyfile(new_keyfile)
            if new_keyfile is not None and new_keyfile.resolve() == in_path.resolve():
                return "The keyfile can't be the encrypted file itself."
    except crypto.NotASealFileError:
        return "This is not a Seal file."
    except crypto.SealError as exc:
        return str(exc)
    return None


def new_keyfile_for_rekey(
    file_needs_keyfile: bool, keep_current: bool, current: Path | None, chosen: Path | None
) -> Path | None:
    """The keyfile the file will need after Change Password (None: no keyfile).

    "Keep the current keyfile" only applies to files that have one; otherwise
    (or when unticked) the "New keyfile" choice decides, and empty means none.
    """
    if file_needs_keyfile and keep_current:
        return current
    return chosen


def describe_verified(meta: crypto.Metadata) -> str:
    what = "folder" if meta.kind is crypto.Kind.FOLDER else "file"
    return f'The password is correct and the file is intact. It contains the {what} "{meta.name}".'


def describe_rekeyed(
    result: crypto.Result, had_keyfile: bool, new_keyfile: Path | None, kept_keyfile: bool
) -> str:
    message = f"Password changed for {result.path.name}. The old password no longer opens it."
    if new_keyfile is None:
        if had_keyfile:
            message += " It no longer needs a keyfile."
    elif kept_keyfile:
        message += " It still needs the same keyfile."
    else:
        message += " It now needs the new keyfile: keep it safe."
    return message


def describe_result(mode: Mode, result: crypto.Result, trashed: bool = False) -> str:
    folder = result.kind is crypto.Kind.FOLDER
    if mode is Mode.ENCRYPT:
        what = "folder" if folder else "file"
        fate = f"was moved to the {trash_name()}" if trashed else "was not deleted"
        message = f"Encrypted to {result.path.name}. The original {what} {fate}."
    else:
        message = f"Decrypted {'folder' if folder else 'to'} {result.path.name}."
        if trashed:
            message += f" The encrypted file was moved to the {trash_name()}."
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


def describe_kept(mode: Mode, result: crypto.Result, reason: str) -> str:
    """The operation worked, but its input couldn't be moved to the Trash."""
    if mode is Mode.DECRYPT:
        what = "folder " if result.kind is crypto.Kind.FOLDER else ""
        return f"Decrypted {what}to {result.path.name}, but the encrypted file was kept: {reason}."
    what = "folder" if result.kind is crypto.Kind.FOLDER else "file"
    return f"Encrypted to {result.path.name}, but the original {what} was kept: {reason}."
