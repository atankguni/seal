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

### Changed
- Project restructured: `src/` layout, `pyproject.toml`, GUI code in `seal.gui`, OS-specific code in `seal.platform`, docs in `docs/`.
- Input checks are shared between the GUI and the crypto layer (`crypto.check_paths`, `crypto.check_new_password`).

## [1.0.0]

### Added
- First version: AES-256-GCM file encryption with scrypt key derivation, `.seal` file format v1, CustomTkinter desktop app.
