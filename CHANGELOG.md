# Changelog

All notable changes to Seal are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Cancel button; closing the window during an operation cancels it and waits for cleanup, so no partial file is left on disk.
- Mode switches automatically to Decrypt for Seal files and to Encrypt for other files.
- Show/Hide password button.
- Password strength rating while typing.
- "Show in Finder/Explorer" button after a successful operation.
- Starting Seal with a file argument preselects that file.
- `seal` command and `python -m seal` entry points; `seal-gui` opens the app without a console on Windows.
- Command-line mode: `seal encrypt` / `seal decrypt` with `-o`, `--force`, `--quiet` and `--password-stdin`; exit code 3 for a wrong password or damaged file.
- Drag and drop a file onto the window (via `tkinterdnd2`).
- App icon, and a PyInstaller build (`packaging/seal.spec`) that registers `.seal` files on macOS.
- Linux desktop entry and `.seal` MIME type (`packaging/linux/install.sh`).
- **File format version 2** (Seal 1.0 files still decrypt):
  - Folders: encrypted as one `.seal` file (a tar archive streamed through the encryption; never written unencrypted) and restored safely.
  - The original name is stored inside, encrypted, in a fixed-size block. "Hide the file name" / `--hide-name` saves under a random name; decrypting restores the real one.
  - Argon2id key derivation (256 MiB, 3 iterations, 4 lanes) for new files, falling back to scrypt where Argon2id isn't available.
  - Optional keyfile, needed together with the password.
- GUI: File…/Folder… buttons, Keyfile option, "Hide the file name" option; decrypting saves into a folder under the original name and numbers it rather than overwriting.
- CLI: folders, `--hide-name`, `-k/--keyfile`; `decrypt` restores the original name next to the file.
- `seal verify` (check the password and the whole file, writing nothing), `seal rekey` (change the password or keyfile without decrypting to disk; also upgrades version 1 files) and `seal info`.
- Optional "Move the original to the Trash" after encrypting (app checkbox with confirmation; `--trash-original` with exit code 4 if the original was kept). The new file is verified first and the original must be unchanged; otherwise it is kept.
- Optional "Move the encrypted file to the Trash" after decrypting (app checkbox; `--trash-encrypted`, exit code 4 if kept).
- "Verify" and "Change Password" modes in the app (keep, replace or remove the keyfile when changing the password).
- The app remembers "Hide the file name", the last folder used and the window size.
- Leftover temp files from a crash or power loss are cleaned up before the next operation in that folder.

### Fixed
- The window's minimum size was too small to show everything; it is now 570x660.
- A keyfile inside the folder being encrypted (or the file itself) is refused: it would have been locked inside the encrypted file.
- Running out of memory during key derivation gives a clear message instead of "Unexpected error".

### Changed
- Weak and short passwords are allowed when encrypting, with a warning (GUI strength label, CLI message); only an empty password is refused. Previously 10 characters were required.
- `seal.crypto` is now a package (`api`, `errors`, `kdf`, `format`, `stream`, `archive`); `encrypt_file`/`decrypt_file` take keyword-only options and return a `Result`; `decrypt_file` accepts a function that picks the output once the original name is known.
- Project restructured: `src/` layout, `pyproject.toml`, GUI code in `seal.gui`, OS-specific code in `seal.platform`, docs in `docs/`.
- Input checks are shared between the GUI and the crypto layer (`crypto.check_paths`, `crypto.check_new_password`).
- Lighter app: about 3× less CPU while idle (CustomTkinter's light/dark and scaling checks run once a second instead of every 30 and 100 ms), and on macOS the app hands back the 256 MiB Argon2id uses as soon as the key is derived, instead of keeping about 270 MB after the first operation (the built app sets this in its Info.plist; other launches, such as a pip-installed `seal`, restart once at startup to turn it on).
- The built app also runs the command-line commands (`Seal.app/Contents/MacOS/Seal encrypt FILE`, `seal-cli.exe` on Windows); with no command it opens the window as before.
- Code is now statically typed end to end (no behavior change): type stubs for CustomTkinter and tkinterdnd2 in `typings/`, typed command-line arguments, enums and exhaustive `match` for modes and status, typed header parsing instead of `struct.unpack`, stricter mypy settings, and a `py.typed` marker.

## [1.0.0]

### Added
- First version: AES-256-GCM file encryption with scrypt key derivation, `.seal` file format v1, CustomTkinter desktop app.
