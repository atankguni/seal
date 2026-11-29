# Seal

Simple, secure, and lightweight desktop file encryption.

Seal encrypts a file or folder with a password and saves it as one `.seal` file. Decrypting gives the original back, with its original name. It uses AES-256-GCM (authenticated encryption) with a key derived from your password by Argon2id, so a wrong password, a modified file or a cut-off file is always detected, and nothing is written when it is.

![Seal overview](docs/screenshots/Screenshot-1795704349.png)

**Documentation:** [user guide](docs/user-guide.md) · [security notes](docs/security.md) · [all docs](docs/README.md)

## Install and run

Requires Python 3.10+ **with Tk support**.

```sh
python3 -m venv .venv
.venv/bin/pip install .
.venv/bin/seal
```

On macOS with Homebrew Python, Tk is a separate package: `brew install python-tk@3.15` (match your Python version). On Debian/Ubuntu: `sudo apt install python3-tk`.

## Using Seal

1. Click **File…** or **Folder…** (or drop one onto the window). Seal switches to **Decrypt** for Seal files and to **Encrypt** for anything else.
2. When encrypting, Seal suggests `report.pdf.seal` next to the original; **Change…** picks another place. Tick **Hide the file name** to save under a random name like `k7m2xq9fhd.seal` instead, and **Move the original to the Trash** to have Seal remove the original once the encrypted file has been checked.
3. Optionally choose a **Keyfile**: any file (a photo, random bytes) that will be needed together with the password.
4. Enter the password (typed twice when encrypting). A strength rating appears as you type; **Show** reveals what you typed. Seal warns about weak or short passwords but lets you use them: the choice is yours.
5. Click **Encrypt** or **Decrypt**. While it runs, the same button becomes **Cancel**.
6. When it's done, **Show in Finder** (or Explorer) takes you to the result.

Two more modes work on `.seal` files:
- **Verify** checks the password and that every part of the file is intact, without writing anything. Handy for backups.
- **Change Password** re-encrypts the file in place with a new password, without ever writing the decrypted contents to disk. You can keep its keyfile, switch to a new one, or stop using one. The file is replaced only after it has been fully checked, so a wrong password or a damaged file changes nothing.

When decrypting, the result gets its original name in the folder shown under **Save to**. If that name is taken, Seal adds a number (`report (1).pdf`) instead of overwriting. Tick **Move the encrypted file to the Trash** to have Seal remove the `.seal` file once it has been decrypted successfully (careful if that `.seal` file was your only backup).

You can also start Seal with a file or folder already selected: `seal path/to/item`.

Good to know:
- **The original is kept** after encrypting, unless you tick **Move the original to the Trash** (`--trash-original` on the command line). Seal then first checks that the new `.seal` file decrypts correctly with your password and that the original didn't change meanwhile; if anything is off, the original stays. This is not secure deletion: empty the Trash when you're sure, and know that deleted data can linger on SSDs and in backups (Time Machine, iCloud). FileVault (on by default on recent Macs) keeps such leftovers encrypted.
- **There is no password recovery.** If you forget the password, or lose the keyfile, the file cannot be decrypted. Keep a copy of the keyfile somewhere safe; changing even one byte of it makes it useless.
- Decrypted files are created readable only by your user account (permissions `600` on macOS/Linux).
- Symbolic links inside a folder are skipped when encrypting (Seal tells you how many).
- If an operation fails or is cancelled, nothing is left behind and existing files are untouched. Closing the window during an operation cancels it first.
- Files made by Seal 1.0 still decrypt (`seal rekey` upgrades them to the current format).
- A keyfile can't be inside the folder you're encrypting: it would end up locked inside the file it unlocks.
- Seal remembers a few preferences ("Hide the file name", the last folder, the window size); never passwords, keyfiles or file names.
- If Seal is killed or the computer loses power mid-operation, a hidden `.seal-….tmp` may be left next to the output. Seal removes it before the next operation in that folder (after an hour), or you can delete it yourself.

## Command line

The same encryption works from the terminal and in scripts:

```sh
seal encrypt report.pdf                     # asks for the password twice, writes report.pdf.seal
seal encrypt Photos --hide-name             # a folder, saved as e.g. k7m2xq9fhd.seal
seal encrypt diary.txt --trash-original     # checks the result, then moves diary.txt to the Trash
seal encrypt taxes.pdf --keyfile key.jpg    # needs both the password and key.jpg to decrypt
seal decrypt k7m2xq9fhd.seal                # restores Photos/ next to it
seal decrypt diary.txt.seal --trash-encrypted   # then moves diary.txt.seal to the Trash
seal decrypt backup.seal -o ~/restore/backup.tar --force
echo "$PASSWORD" | seal encrypt data.csv --password-stdin --quiet

seal verify backup.seal                     # is the password right and the file intact? writes nothing
seal rekey backup.seal                      # change the password (asks for the old and new one)
seal rekey taxes.pdf.seal -k key.jpg --remove-keyfile
seal info backup.seal                       # format and settings; no password needed
```

The password is never accepted as an argument (other users could see it in the process list). Decrypting refuses to replace an existing file without `--force`, and never merges into an existing folder. Exit codes: `0` success, `1` error, `2` bad arguments, `3` wrong password or keyfile, or damaged file, `4` done, but the input wasn't moved to the Trash (`--trash-original` / `--trash-encrypted`), `130` interrupted. Run `seal encrypt --help` for all options. The command line doesn't need Tk.

## File format

Version 2: a 42-byte header (`SEAL` magic, version, flags, key-derivation method and settings, 16-byte salt, 7-byte nonce prefix, chunk size), a fixed-size encrypted block with the original name, then the content in 64 KiB chunks (a tar archive for folders). Every part is encrypted with AES-256-GCM using a nonce of `prefix || chunk counter || final flag`, with the header as associated data. Version 1 files are still read. See [docs/spec.md](docs/spec.md) §4 for the full specification.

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
| `src/seal/crypto/` | File format, encrypt/decrypt, key derivation, folder archives and shared input checks. No UI imports. |
| `src/seal/cli.py` | `seal encrypt` / `seal decrypt`; opens the app when given no command. |
| `src/seal/paths.py` | Output naming: `.seal` names, random names, numbered names. |
| `src/seal/strength.py` | Password strength estimate. |
| `src/seal/settings.py` | The app's remembered preferences. |
| `src/seal/platform.py` | OS-specific code (reveal in Finder/Explorer). |
| `src/seal/gui/logic.py` | GUI decisions that can be tested without a window. |
| `src/seal/gui/app.py` | The CustomTkinter window: widgets and wiring only. |
| `typings/` | Type stubs for CustomTkinter and tkinterdnd2, which ship none (see [development](docs/development.md#static-typing)). |
| `tests/` | pytest suites, one per module; `fixtures/` holds version 1 files that must keep decrypting. |
| `packaging/` | PyInstaller build (`seal.spec`), icons and their generator, Linux desktop files. |
| `docs/` | [User guide](docs/user-guide.md), [security notes](docs/security.md), [development](docs/development.md), [building and releasing](docs/building.md), [specification](docs/spec.md). |

The version number lives only in `src/seal/__init__.py`. Record changes in `CHANGELOG.md`.

### Building a standalone app

```sh
.venv/bin/pyinstaller --noconfirm packaging/seal.spec
```

The app appears in `dist/` (`Seal.app` on macOS) and needs no Python or OpenSSL on the target machine. Build on each OS you want to ship to.

- **macOS:** the app registers the `.seal` file type, so double-clicking a `.seal` file opens Seal. Replace the `com.example` identifiers in `packaging/seal.spec` before distributing. Unsigned builds trigger Gatekeeper warnings (sign and notarize to avoid them).
- **Linux:** run `packaging/linux/install.sh` to add Seal to the app menu and register `.seal` files.
- **Windows:** unsigned builds may trigger SmartScreen.

To change the icon, edit and run `packaging/make_icons.py`.

## License

MIT. See [LICENSE](LICENSE).
