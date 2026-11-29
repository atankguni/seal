"""Command-line interface.

    seal                           open the app
    seal FILE                      open the app with FILE selected
    seal encrypt PATH [-o OUT]     encrypt a file or folder from the terminal
    seal decrypt FILE [-o OUT]     decrypt from the terminal
    seal verify FILE               check the password and the whole file, write nothing
    seal rekey FILE                change the password (or keyfile) of a .seal file
    seal info FILE                 show what can be known without the password

The GUI is imported only when needed, so the command line also works on
machines without Tk (servers, minimal containers).
"""

from __future__ import annotations

import argparse
import getpass
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO, TypedDict

from seal import __version__, crypto, strength, trash
from seal._typing import assert_never
from seal.paths import encrypted_name, random_name
from seal.platform import trash_name

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2  # argparse's own convention for bad arguments
EXIT_AUTH_FAILED = 3  # wrong password, or the file was damaged or modified
EXIT_NOT_MOVED = 4  # worked, but --trash-original / --trash-encrypted didn't move the input
EXIT_INTERRUPTED = 130  # Ctrl-C, as shells report it

COMMANDS = ("encrypt", "decrypt", "verify", "rekey", "info")


class CliError(Exception):
    """A user-facing error that ends the command with EXIT_ERROR."""


class NotMovedError(Exception):
    """The operation succeeded but its input wasn't moved to the Trash (EXIT_NOT_MOVED)."""


# --------------------------------------------------------------------------- #
# Typed arguments. argparse returns a Namespace whose attributes are untyped
# (Any); _typed_args() turns it into one of these, checking each value's type
# once, so the rest of the module is fully type-checked.
# --------------------------------------------------------------------------- #


@dataclass(frozen=True, kw_only=True)
class Options:
    """Arguments every command has."""

    path: Path
    quiet: bool = False
    keyfile: Path | None = None
    password_stdin: bool = False


@dataclass(frozen=True, kw_only=True)
class EncryptArgs(Options):
    output: Path | None = None
    hide_name: bool = False
    trash_original: bool = False
    force: bool = False


@dataclass(frozen=True, kw_only=True)
class DecryptArgs(Options):
    output: Path | None = None
    trash_encrypted: bool = False
    force: bool = False


@dataclass(frozen=True, kw_only=True)
class VerifyArgs(Options):
    pass


@dataclass(frozen=True, kw_only=True)
class RekeyArgs(Options):
    output: Path | None = None
    new_keyfile: Path | None = None
    remove_keyfile: bool = False
    force: bool = False


@dataclass(frozen=True, kw_only=True)
class InfoArgs(Options):
    pass


Command = EncryptArgs | DecryptArgs | VerifyArgs | RekeyArgs | InfoArgs


class _Common(TypedDict):
    """Options' fields, so they can be passed on with ** and still be checked."""

    path: Path
    quiet: bool
    keyfile: Path | None
    password_stdin: bool


def _flag(ns: argparse.Namespace, name: str) -> bool:
    value: object = getattr(ns, name, False)
    if not isinstance(value, bool):
        raise TypeError(f"--{name}: expected a flag, got {value!r}")
    return value


def _path(ns: argparse.Namespace, name: str) -> Path:
    value: object = getattr(ns, name)
    if not isinstance(value, Path):
        raise TypeError(f"{name}: expected a path, got {value!r}")
    return value


def _optional_path(ns: argparse.Namespace, name: str) -> Path | None:
    value: object = getattr(ns, name, None)
    return None if value is None else _path(ns, name)


def _typed_args(ns: argparse.Namespace) -> Command:
    """The parsed command line as a typed value (the only place that reads ns)."""
    base = _Common(
        path=_path(ns, "path"),
        quiet=_flag(ns, "quiet"),
        keyfile=_optional_path(ns, "keyfile"),
        password_stdin=_flag(ns, "password_stdin"),
    )
    command: object = getattr(ns, "command", None)
    if command == "encrypt":
        return EncryptArgs(
            **base,
            output=_optional_path(ns, "output"),
            hide_name=_flag(ns, "hide_name"),
            trash_original=_flag(ns, "trash_original"),
            force=_flag(ns, "force"),
        )
    if command == "decrypt":
        return DecryptArgs(
            **base,
            output=_optional_path(ns, "output"),
            trash_encrypted=_flag(ns, "trash_encrypted"),
            force=_flag(ns, "force"),
        )
    if command == "verify":
        return VerifyArgs(**base)
    if command == "rekey":
        return RekeyArgs(
            **base,
            output=_optional_path(ns, "output"),
            new_keyfile=_optional_path(ns, "new_keyfile"),
            remove_keyfile=_flag(ns, "remove_keyfile"),
            force=_flag(ns, "force"),
        )
    if command == "info":
        return InfoArgs(**base)
    raise ValueError(f"unknown command {command!r}")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="seal",
        description="Encrypt and decrypt files with a password (AES-256-GCM).",
        epilog="Run `seal` with no command to open the app. "
        f"Exit codes: {EXIT_OK} ok, {EXIT_ERROR} error, {EXIT_USAGE} bad arguments, "
        f"{EXIT_AUTH_FAILED} wrong password or damaged file, "
        f"{EXIT_NOT_MOVED} done, but the input was kept (--trash-original/--trash-encrypted).",
    )
    parser.add_argument("--version", action="version", version=f"seal {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    enc = sub.add_parser(
        "encrypt",
        help="encrypt a file or folder to NAME.seal",
        description="Encrypt a file or folder. The original name is stored inside, encrypted.",
    )
    enc.add_argument("path", type=Path, help="the file or folder to encrypt")
    enc.add_argument(
        "-o", "--output", type=Path, help="the .seal file to write (default: PATH.seal)"
    )
    enc.add_argument(
        "--hide-name",
        action="store_true",
        help="save under a random name next to PATH, so the name reveals nothing",
    )
    enc.add_argument(
        "--trash-original",
        action="store_true",
        help=f"after encrypting, check the new file and move PATH to the {trash_name()} "
        "(not secure deletion)",
    )

    dec = sub.add_parser(
        "decrypt",
        help="decrypt a .seal file",
        description="Decrypt a .seal file, restoring its original name next to it.",
    )
    dec.add_argument("path", type=Path, help="the .seal file to decrypt")
    dec.add_argument(
        "-o",
        "--output",
        type=Path,
        help="where to write the result (default: the original name, next to PATH); "
        "for a folder, the folder to create",
    )
    dec.add_argument(
        "--trash-encrypted",
        action="store_true",
        help=f"after decrypting, move PATH (the .seal file) to the {trash_name()}",
    )

    ver = sub.add_parser(
        "verify",
        help="check the password and that the file is intact, without writing anything",
        description="Decrypt in memory to check the password (and keyfile) and that no part "
        "of the file was damaged, modified or cut off. Nothing is written. Useful for backups.",
    )
    ver.add_argument("path", type=Path, help="the .seal file to check")

    rek = sub.add_parser(
        "rekey",
        help="change the password (or keyfile) of a .seal file",
        description="Re-encrypt a .seal file with a new password, without writing the "
        "decrypted contents to disk. The file is replaced only after it has been fully "
        "verified. With --password-stdin, give the current password on the first line "
        "and the new one on the second.",
    )
    rek.add_argument("path", type=Path, help="the .seal file")
    rek.add_argument(
        "-o", "--output", type=Path, help="write the result here instead of replacing PATH"
    )
    new_key = rek.add_mutually_exclusive_group()
    new_key.add_argument(
        "--new-keyfile", type=Path, help="require this keyfile from now on (instead of the old one)"
    )
    new_key.add_argument("--remove-keyfile", action="store_true", help="stop requiring a keyfile")

    inf = sub.add_parser(
        "info",
        help="show a .seal file's format and settings (no password needed)",
        description="Show what can be known about a .seal file without the password.",
    )
    inf.add_argument("path", type=Path, help="the .seal file")

    for cmd in (enc, dec, rek):
        cmd.add_argument(
            "-f", "--force", action="store_true", help="replace the output file if it exists"
        )
    for cmd in (enc, dec, ver, rek):
        help_text = (
            "the file's current keyfile"
            if cmd is rek
            else ("a keyfile, needed in addition to the password")
        )
        cmd.add_argument("-k", "--keyfile", type=Path, help=help_text)
        cmd.add_argument(
            "--password-stdin",
            action="store_true",
            help="read the password from the first line of standard input (for scripts)",
        )
        cmd.add_argument("-q", "--quiet", action="store_true", help="no progress or messages")
    inf.add_argument("-q", "--quiet", action="store_true", help=argparse.SUPPRESS)
    return parser


# --------------------------------------------------------------------------- #
# Password input. Never accepted as an argument: arguments are visible to
# other users in the process list and end up in shell history.
# --------------------------------------------------------------------------- #


def _read_password_stdin(stdin: TextIO) -> str:
    line = stdin.readline()
    password = line[:-1] if line.endswith("\n") else line
    return password[:-1] if password.endswith("\r") else password


def _prompt_password(confirm: bool, prompt: str = "Password") -> str:
    if not sys.stdin.isatty():
        raise CliError("No terminal to ask for the password. Use --password-stdin.")
    password = getpass.getpass(f"{prompt}: ")
    if confirm:
        crypto.check_new_password(password)
        if getpass.getpass(f"Confirm {prompt.lower()}: ") != password:
            raise CliError("The passwords do not match.")
    return password


def _get_password(args: Options, encrypting: bool, prompt: str = "Password") -> str:
    if args.password_stdin:
        password = _read_password_stdin(sys.stdin)
    else:
        password = _prompt_password(confirm=encrypting, prompt=prompt)
    if encrypting:
        crypto.check_new_password(password)
        if (warning := strength.warning(password)) is not None:
            _say(f"Warning: {warning}", args)
    elif not password:
        raise CliError("Please enter the password.")
    return password


# --------------------------------------------------------------------------- #
# Running a command
# --------------------------------------------------------------------------- #


def _say(message: str, args: Options) -> None:
    if not args.quiet:
        print(message, file=sys.stderr)


def _progress_printer(label: str, args: Options) -> crypto.ProgressCallback | None:
    """Live percentage on an interactive terminal; nothing when piped or quiet."""
    if args.quiet or not sys.stderr.isatty():
        return None
    last = -1

    def progress(done: int, total: int) -> None:
        nonlocal last
        percent = 100 if total == 0 else done * 100 // total
        if percent != last:
            last = percent
            end = "\n" if percent == 100 else ""
            print(f"\r{label}… {percent:3d}%", end=end, file=sys.stderr, flush=True)

    return progress


def _run(args: Command) -> None:
    match args:
        case EncryptArgs():
            _encrypt(args)
        case DecryptArgs():
            _decrypt(args)
        case VerifyArgs():
            _verify(args)
        case RekeyArgs():
            _rekey(args)
        case InfoArgs():
            _info(args)
        case _:
            assert_never(args)


def _encrypt(args: EncryptArgs) -> None:
    in_path = args.path
    if args.output and args.hide_name:
        raise CliError("Use either --output or --hide-name, not both.")
    if args.output:
        out_path = args.output
    elif args.hide_name:
        out_path = in_path.parent / random_name()
    else:
        out_path = encrypted_name(in_path)

    crypto.check_encrypt_paths(in_path, out_path, args.keyfile)
    if in_path.is_file() and crypto.is_seal_file(in_path) and not args.force:
        raise CliError("This file is already encrypted with Seal. Use --force to encrypt it again.")
    if out_path.exists() and not args.force:
        raise CliError(f"{out_path} already exists. Use --force to replace it.")

    # Ask for the password only after the cheap checks, so a typo in the
    # file name doesn't cost the user a password prompt.
    password = _get_password(args, encrypting=True)
    before = trash.snapshot(in_path) if args.trash_original else None
    result = crypto.encrypt_file(
        in_path,
        out_path,
        password,
        keyfile=args.keyfile,
        progress=_progress_printer("Encrypting", args),
    )
    what = "folder" if result.kind is crypto.Kind.FOLDER else "file"
    if result.skipped:
        _say(f"Skipped {result.skipped} symbolic link(s) or special file(s).", args)
    if args.keyfile:
        _say("Keep the keyfile safe: it's needed to decrypt.", args)
    if before is None:
        _say(f"Encrypted to {result.path}. The original {what} was not deleted.", args)
        return
    try:
        trash.trash_original(
            in_path,
            result.path,
            password,
            before,
            keyfile=args.keyfile,
            progress=_progress_printer("Checking", args),
        )
    except trash.NotMoved as exc:
        raise NotMovedError(
            f"Encrypted to {result.path}, but the original {what} was kept: {exc}."
        ) from None
    _say(
        f"Encrypted to {result.path}. The original {what} was checked against it and "
        f"moved to the {trash_name()}.",
        args,
    )


def _decrypt(args: DecryptArgs) -> None:
    in_path = args.path
    crypto.check_keyfile(args.keyfile)
    crypto.check_decrypt_input(in_path)
    if crypto.read_info(in_path).needs_keyfile and args.keyfile is None:
        raise CliError("This file needs its keyfile. Give it with --keyfile.")
    password = _get_password(args, encrypting=False)

    def choose(meta: crypto.Metadata) -> Path:
        # Called once the password is verified and the original name is known.
        target = args.output or in_path.parent / meta.name
        if target.exists():
            if meta.kind is crypto.Kind.FOLDER:
                raise CliError(f"{target} already exists. Choose another location with -o.")
            if not args.force:
                raise CliError(f"{target} already exists. Use --force to replace it.")
        return target

    before = trash.snapshot(in_path) if args.trash_encrypted else None
    result = crypto.decrypt_file(
        in_path,
        choose,
        password,
        keyfile=args.keyfile,
        progress=_progress_printer("Decrypting", args),
    )
    what = "folder " if result.kind is crypto.Kind.FOLDER else ""
    if before is None:
        _say(f"Decrypted {what}to {result.path}.", args)
        return
    try:
        trash.trash_encrypted(in_path, before, result.path)
    except trash.NotMoved as exc:
        raise NotMovedError(
            f"Decrypted {what}to {result.path}, but the encrypted file was kept: {exc}."
        ) from None
    _say(
        f"Decrypted {what}to {result.path}. The encrypted file was moved to the {trash_name()}.",
        args,
    )


def _check_sealed_input(args: Options) -> crypto.FileInfo:
    """Cheap checks before asking for a password."""
    crypto.check_keyfile(args.keyfile)
    crypto.check_decrypt_input(args.path)
    info = crypto.read_info(args.path)
    if info.needs_keyfile and args.keyfile is None:
        raise CliError("This file needs its keyfile. Give it with --keyfile.")
    return info


def _describe_meta(meta: crypto.Metadata) -> str:
    return f'{"folder" if meta.kind is crypto.Kind.FOLDER else "file"} "{meta.name}"'


def _verify(args: VerifyArgs) -> None:
    _check_sealed_input(args)
    password = _get_password(args, encrypting=False)
    meta = crypto.verify_file(
        args.path, password, keyfile=args.keyfile, progress=_progress_printer("Verifying", args)
    )
    _say(f"OK: the password is correct and the file is intact ({_describe_meta(meta)}).", args)


def _rekey(args: RekeyArgs) -> None:
    in_path = args.path
    info = _check_sealed_input(args)
    out_path = args.output or in_path
    if args.output and out_path.exists() and not args.force:
        raise CliError(f"{out_path} already exists. Use --force to replace it.")
    new_keyfile: Path | None
    if args.new_keyfile is not None:
        new_keyfile = args.new_keyfile
    elif args.remove_keyfile:
        new_keyfile = None
    else:
        new_keyfile = args.keyfile if info.needs_keyfile else None  # keep what it had
    crypto.check_keyfile(new_keyfile)

    password = _get_password(args, encrypting=False, prompt="Current password")
    new_password = _get_password(args, encrypting=True, prompt="New password")
    result = crypto.rekey_file(
        in_path,
        out_path,
        password,
        new_password,
        keyfile=args.keyfile,
        new_keyfile=new_keyfile,
        progress=_progress_printer("Re-encrypting", args),
    )
    _say(f"Re-encrypted {result.path} with the new password.", args)
    if new_keyfile is not None:
        _say("It needs the keyfile too. Keep the keyfile safe.", args)
    elif info.needs_keyfile:
        _say("It no longer needs a keyfile.", args)


def _info(args: InfoArgs) -> None:
    crypto.check_decrypt_input(args.path)
    info = crypto.read_info(args.path)
    name = (
        "stored inside, encrypted (shown when decrypting)"
        if info.name_stored
        else "not stored (version 1: taken from the file name)"
    )
    print(f"Seal file, format version {info.version}")
    print(f"Key derivation: {info.kdf_name} ({info.kdf_settings})")
    print(f"Keyfile: {'required' if info.needs_keyfile else 'not used'}")
    print(f"Original name: {name}")


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # Old macOS versions pass "-psn_0_12345" to apps opened from Finder.
    argv = [arg for arg in argv if not arg.startswith("-psn_")]

    # No command: open the app (optionally with a file). Anything that looks
    # like a command or an option goes to the command-line parser instead.
    if not argv or (argv[0] not in COMMANDS and not argv[0].startswith("-")):
        from seal.platform import return_freed_memory

        return_freed_memory()  # may restart the process, before the UI loads
        from seal.gui.app import main as gui_main  # imported late: needs Tk

        gui_main(argv)
        return EXIT_OK

    ns = _build_parser().parse_args(argv)  # untyped; _typed_args() checks it
    if ns.command is None:
        _build_parser().print_help(sys.stderr)
        return EXIT_USAGE
    try:
        _run(_typed_args(ns))
    except crypto.AuthenticationError as exc:
        print(f"seal: {exc}", file=sys.stderr)
        return EXIT_AUTH_FAILED
    except NotMovedError as exc:
        print(f"seal: {exc}", file=sys.stderr)
        return EXIT_NOT_MOVED
    except (crypto.SealError, CliError) as exc:
        print(f"seal: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        # encrypt_file/decrypt_file delete their temp file on any exception,
        # including this one, so nothing partial is left behind.
        print("\nseal: cancelled. No file was written.", file=sys.stderr)
        return EXIT_INTERRUPTED
    return EXIT_OK


def entry_point() -> None:
    """Console-script entry: exit with main()'s code."""
    sys.exit(main())
