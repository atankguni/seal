# Seal

Simple, secure, and lightweight desktop file encryption.

Seal encrypts a file with a password and saves it as `name.seal`. Decrypting gives the original file back. It uses AES-256-GCM (authenticated encryption) with a key derived from your password by scrypt, so a wrong password, a modified file or a cut-off file is always detected, and nothing is written when it is.

## Install and run

Requires Python 3.10+ **with Tk support**.

```sh
python3 -m venv .venv
.venv/bin/pip install .
.venv/bin/seal
```

On macOS with Homebrew Python, Tk is a separate package: `brew install python-tk@3.15` (match your Python version). On Debian/Ubuntu: `sudo apt install python3-tk`.

## Using Seal

1. Click **Browse…** to pick a file. Seal switches to **Decrypt** automatically for Seal files and to **Encrypt** for anything else, and suggests where to save the result (`report.pdf` ↔ `report.pdf.seal`). Click **Change…** to pick another location.
2. Enter the password (at least 10 characters when encrypting, typed twice). A strength rating appears as you type; **Show** reveals what you typed.
3. Click **Encrypt** or **Decrypt**. While it runs, the same button becomes **Cancel**.
4. When it's done, **Show in Finder** (or Explorer) takes you to the result.

You can also drop a file onto the window, or start Seal with a file already selected: `seal path/to/file`.

## Command line

The same encryption works from the terminal and in scripts:

```sh
seal encrypt report.pdf                 # asks for the password twice, writes report.pdf.seal
seal decrypt report.pdf.seal            # writes report.pdf
seal decrypt backup.seal -o ~/restore/backup.tar --force
echo "$PASSWORD" | seal encrypt data.csv --password-stdin --quiet
```

The password is never accepted as an argument (other users could see it in the process list). Exit codes: `0` success, `1` error, `2` bad arguments, `3` wrong password or damaged file, `130` interrupted. Run `seal encrypt --help` for all options. The command line doesn't need Tk.

Good to know:
- **The original file is not deleted** after encrypting. Delete it yourself if you need to; secure deletion is unreliable on SSDs.
- **There is no password recovery.** If you forget the password, the file cannot be decrypted.
- Decrypted files are created readable only by your user account (permissions `600` on macOS/Linux).
- If an operation fails or is cancelled, any existing file at the output path is left unchanged and no partial file is left behind. Closing the window during an operation cancels it first.

## File format (version 1)

A 36-byte header (`SEAL` magic, version, scrypt parameters, 16-byte salt, 7-byte nonce prefix, chunk size), followed by the file in 64 KiB chunks. Each chunk is encrypted with AES-256-GCM using a nonce of `prefix || chunk counter || final flag`, with the header as associated data. See [docs/spec.md](docs/spec.md) §4 for the full specification.

## Development

Install in editable mode with the development tools, then run the checks (all four must pass before merging):

```sh
.venv/bin/pip install -e ".[dev]"
.venv/bin/ruff check .
.venv/bin/ruff format --check .
.venv/bin/mypy
.venv/bin/pytest
```

Project layout:

| Path | What's there |
|------|--------------|
| `src/seal/crypto.py` | File format, encrypt/decrypt and shared input checks. No UI imports. |
| `src/seal/cli.py` | `seal encrypt` / `seal decrypt`; opens the app when given no command. |
| `src/seal/paths.py` | Output file naming, shared by the command line and the app. |
| `src/seal/strength.py` | Password strength estimate. |
| `src/seal/platform.py` | OS-specific code (reveal in Finder/Explorer). |
| `src/seal/gui/logic.py` | GUI decisions that can be tested without a window. |
| `src/seal/gui/app.py` | The CustomTkinter window: widgets and wiring only. |
| `tests/` | pytest suites, one per module. |
| `packaging/` | PyInstaller build (`seal.spec`), icons and their generator, Linux desktop files. |
| `docs/` | [Specification](docs/spec.md) and [roadmap](docs/roadmap.md). |

The version number lives only in `src/seal/__init__.py`. Record changes in `CHANGELOG.md`.

### Building a standalone app

```sh
.venv/bin/pyinstaller --noconfirm packaging/seal.spec
```

The app appears in `dist/` (`Seal.app` on macOS). On macOS it registers the `.seal` file type, so double-clicking a `.seal` file opens Seal; replace the `com.example` identifiers in `packaging/seal.spec` before distributing. On Linux, run `packaging/linux/install.sh` to add Seal to the app menu and register `.seal` files. To change the icon, edit and run `packaging/make_icons.py`. It needs no Python or OpenSSL on the target machine. Build on each OS you want to ship to. Unsigned builds trigger Gatekeeper warnings on macOS (sign and notarize to avoid them) and may trigger SmartScreen on Windows.

## License

MIT. See [LICENSE](LICENSE).
