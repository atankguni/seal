"""Command-line interface.

    seal                           open the app
    seal FILE                      open the app with FILE selected
    seal encrypt FILE [-o OUT]     encrypt from the terminal
    seal decrypt FILE [-o OUT]     decrypt from the terminal

The GUI is imported only when needed, so the command line also works on
machines without Tk (servers, minimal containers).
"""

from __future__ import annotations

import argparse
import getpass
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from seal import __version__, crypto, strength
from seal.paths import encrypted_name, random_name

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2  # argparse's own convention for bad arguments
EXIT_AUTH_FAILED = 3  # wrong password, or the file was damaged or modified
EXIT_INTERRUPTED = 130  # Ctrl-C, as shells report it

COMMANDS = ("encrypt", "decrypt")


class CliError(Exception):
    """A user-facing error that ends the command with EXIT_ERROR."""


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="seal",
        description="Encrypt and decrypt files with a password (AES-256-GCM).",
        epilog="Run `seal` with no command to open the app. "
        f"Exit codes: {EXIT_OK} ok, {EXIT_ERROR} error, {EXIT_USAGE} bad arguments, "
        f"{EXIT_AUTH_FAILED} wrong password or damaged file.",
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

    for cmd in (enc, dec):
        cmd.add_argument(
            "-f", "--force", action="store_true", help="replace the output file if it exists"
        )
        cmd.add_argument(
            "-k", "--keyfile", type=Path, help="a keyfile, needed in addition to the password"
        )
        cmd.add_argument(
            "--password-stdin",
            action="store_true",
            help="read the password from the first line of standard input (for scripts)",
        )
        cmd.add_argument("-q", "--quiet", action="store_true", help="no progress or messages")
    return parser


# --------------------------------------------------------------------------- #
# Password input. Never accepted as an argument: arguments are visible to
# other users in the process list and end up in shell history.
# --------------------------------------------------------------------------- #


def _read_password_stdin(stdin: TextIO) -> str:
    line = stdin.readline()
    password = line[:-1] if line.endswith("\n") else line
    return password[:-1] if password.endswith("\r") else password


def _prompt_password(confirm: bool) -> str:
    if not sys.stdin.isatty():
        raise CliError("No terminal to ask for the password. Use --password-stdin.")
    password = getpass.getpass("Password: ")
    if confirm:
        crypto.check_new_password(password)
        if getpass.getpass("Confirm password: ") != password:
            raise CliError("The passwords do not match.")
    return password


def _get_password(args: argparse.Namespace, encrypting: bool) -> str:
    if args.password_stdin:
        password = _read_password_stdin(sys.stdin)
    else:
        password = _prompt_password(confirm=encrypting)
    if encrypting:
        crypto.check_new_password(password)
        if not args.quiet and strength.estimate(password).label == strength.WEAK:
            _say("Warning: this password is weak and could be guessed.", args)
    elif not password:
        raise CliError("Please enter the password.")
    return password


# --------------------------------------------------------------------------- #
# Running a command
# --------------------------------------------------------------------------- #


def _say(message: str, args: argparse.Namespace) -> None:
    if not args.quiet:
        print(message, file=sys.stderr)


def _progress_printer(label: str, args: argparse.Namespace) -> crypto.ProgressCallback | None:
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


def _run(args: argparse.Namespace) -> None:
    if args.command == "encrypt":
        _encrypt(args)
    else:
        _decrypt(args)


def _encrypt(args: argparse.Namespace) -> None:
    in_path: Path = args.path
    if args.output and args.hide_name:
        raise CliError("Use either --output or --hide-name, not both.")
    if args.output:
        out_path: Path = args.output
    elif args.hide_name:
        out_path = in_path.parent / random_name()
    else:
        out_path = encrypted_name(in_path)

    crypto.check_keyfile(args.keyfile)
    crypto.check_encrypt_paths(in_path, out_path)
    if in_path.is_file() and crypto.is_seal_file(in_path) and not args.force:
        raise CliError("This file is already encrypted with Seal. Use --force to encrypt it again.")
    if out_path.exists() and not args.force:
        raise CliError(f"{out_path} already exists. Use --force to replace it.")

    # Ask for the password only after the cheap checks, so a typo in the
    # file name doesn't cost the user a password prompt.
    password = _get_password(args, encrypting=True)
    result = crypto.encrypt_file(
        in_path,
        out_path,
        password,
        keyfile=args.keyfile,
        progress=_progress_printer("Encrypting", args),
    )
    what = "folder" if result.kind is crypto.Kind.FOLDER else "file"
    _say(f"Encrypted to {result.path}. The original {what} was not deleted.", args)
    if result.skipped:
        _say(f"Skipped {result.skipped} symbolic link(s) or special file(s).", args)
    if args.keyfile:
        _say("Keep the keyfile safe: it's needed to decrypt.", args)


def _decrypt(args: argparse.Namespace) -> None:
    in_path: Path = args.path
    crypto.check_keyfile(args.keyfile)
    crypto.check_decrypt_input(in_path)
    if crypto.read_info(in_path).needs_keyfile and args.keyfile is None:
        raise CliError("This file needs its keyfile. Give it with --keyfile.")
    password = _get_password(args, encrypting=False)

    def choose(meta: crypto.Metadata) -> Path:
        # Called once the password is verified and the original name is known.
        target: Path = args.output or in_path.parent / meta.name
        if target.exists():
            if meta.kind is crypto.Kind.FOLDER:
                raise CliError(f"{target} already exists. Choose another location with -o.")
            if not args.force:
                raise CliError(f"{target} already exists. Use --force to replace it.")
        return target

    result = crypto.decrypt_file(
        in_path,
        choose,
        password,
        keyfile=args.keyfile,
        progress=_progress_printer("Decrypting", args),
    )
    what = "folder " if result.kind is crypto.Kind.FOLDER else ""
    _say(f"Decrypted {what}to {result.path}.", args)


def main(argv: Sequence[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)

    # No command: open the app (optionally with a file). Anything that looks
    # like a command or an option goes to the command-line parser instead.
    if not argv or (argv[0] not in COMMANDS and not argv[0].startswith("-")):
        from seal.gui.app import main as gui_main  # imported late: needs Tk

        gui_main(argv)
        return EXIT_OK

    args = _build_parser().parse_args(argv)
    if args.command is None:
        _build_parser().print_help(sys.stderr)
        return EXIT_USAGE
    try:
        _run(args)
    except crypto.AuthenticationError as exc:
        print(f"seal: {exc}", file=sys.stderr)
        return EXIT_AUTH_FAILED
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
