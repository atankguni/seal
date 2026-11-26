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
from seal.paths import decrypted_name, encrypted_name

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

    for name, help_text in (
        ("encrypt", "encrypt a file to FILE.seal"),
        ("decrypt", "decrypt a .seal file"),
    ):
        cmd = sub.add_parser(
            name, help=help_text, description=help_text[0].upper() + help_text[1:] + "."
        )
        cmd.add_argument("file", type=Path, help="the file to " + name)
        cmd.add_argument(
            "-o", "--output", type=Path, help="where to write the result (default: next to FILE)"
        )
        cmd.add_argument("-f", "--force", action="store_true", help="overwrite OUTPUT if it exists")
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
    encrypting = args.command == "encrypt"
    in_path: Path = args.file
    out_path: Path = args.output or (
        encrypted_name(in_path) if encrypting else decrypted_name(in_path)
    )

    crypto.check_paths(in_path, out_path)
    if not encrypting and not crypto.is_seal_file(in_path):
        raise crypto.NotASealFileError("This is not a Seal file.")
    if encrypting and crypto.is_seal_file(in_path) and not args.force:
        raise CliError("This file is already encrypted with Seal. Use --force to encrypt it again.")
    if out_path.exists() and not args.force:
        raise CliError(f"{out_path} already exists. Use --force to replace it.")

    # Ask for the password only after the cheap checks, so a typo in the
    # file name doesn't cost the user a password prompt.
    password = _get_password(args, encrypting)

    if encrypting:
        crypto.encrypt_file(in_path, out_path, password, _progress_printer("Encrypting", args))
        _say(f"Encrypted to {out_path}. The original file was not deleted.", args)
    else:
        crypto.decrypt_file(in_path, out_path, password, _progress_printer("Decrypting", args))
        _say(f"Decrypted to {out_path}.", args)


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
