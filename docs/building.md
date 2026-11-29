# Building and Releasing Seal

How to turn the source into a standalone app for macOS, Windows and Linux, and the steps for a release. For setting up a development environment, see [development.md](development.md).

## Requirements

- Python 3.10 or newer **with Tk** (3.12+ recommended; folders need 3.10.12+ or 3.11.4+).
  - macOS with Homebrew: `brew install python@3.15 python-tk@3.15` (matching versions).
  - Debian/Ubuntu: `sudo apt install python3-venv python3-tk`.
  - Windows: the python.org installer includes Tk.
- The project's dev tools: `.venv/bin/pip install -e ".[dev]"` (includes PyInstaller).

PyInstaller doesn't cross-compile: build on each operating system you want to ship to, and on Macs, on the processor type you're targeting (a build on Apple Silicon runs on Apple Silicon Macs only).

## Building

```sh
.venv/bin/pyinstaller --noconfirm packaging/seal.spec
```

| OS | Result |
|---|---|
| macOS | `dist/Seal.app` |
| Windows | `dist\Seal\Seal.exe` (with its folder of libraries) |
| Linux | `dist/Seal/Seal` (with its folder of libraries) |

The build includes Python, Tk, the drag-and-drop library (tkdnd) and Seal's icon. It takes about 10 seconds; `build/` and `dist/` can be deleted at any time.

Check that Tk made it into the build (if Python had no Tk, the app would build but not start):

```sh
find dist/Seal.app -name "_tkinter*"     # macOS; expect a match
```

Then open the app and try encrypt and decrypt once. To see error output, start it from a terminal: `dist/Seal.app/Contents/MacOS/Seal`.

### What `packaging/` contains

| File | Purpose |
|---|---|
| `seal.spec` | PyInstaller configuration: entry script, icon, and on macOS the `Info.plist` (bundle ID, version, the `.seal` file type) |
| `launcher.py` | Entry script for the bundle: runs `seal.cli.main`, so the app also takes the terminal commands (`Seal info FILE`) and opens the window otherwise |
| `make_icons.py` | Draws the app icon and writes `icons/` and `src/seal/assets/` (needs Pillow; macOS for `.icns`) |
| `icons/` | `Seal.icns` (macOS) and `seal.png` (Linux) |
| `linux/` | Desktop entry, MIME type and `install.sh` |

The version shown in the app comes from `src/seal/__init__.py`; the spec reads it from there.

## macOS

### Before distributing

Replace the placeholder identifiers at the top of `packaging/seal.spec` with a reverse domain you control, for example `io.atankguni.seal`:

```python
BUNDLE_ID = "com.example.seal"
SEAL_FILE_TYPE = "com.example.seal.encrypted"
```

macOS uses these to tell apps and file types apart. Changing them later makes macOS treat it as a different app (preferences of the old one don't carry over).

### File type

The app declares the `.seal` type and registers as its default app, so double-clicking a `.seal` file opens Seal in Decrypt mode. It also appears under **Open With** for any file. macOS picks this up when the app is first opened from its final location (for example `/Applications`).

### Signing and notarization

Without signing, a downloaded copy of the app triggers "can't be verified" (users can still open it via **System Settings → Privacy & Security → Open Anyway**). Builds made on the same Mac aren't affected. To ship without the warning you need a paid Apple Developer account and a "Developer ID Application" certificate. *These steps haven't been run for this project yet; expect to adjust them.*

1. Sign with the hardened runtime:
   ```sh
   codesign --force --deep --options runtime --timestamp \
     --sign "Developer ID Application: Your Name (TEAMID)" dist/Seal.app
   codesign --verify --strict --verbose=2 dist/Seal.app
   ```
   (PyInstaller can also sign during the build: `codesign_identity=` in `EXE`/`BUNDLE`.) If the signed app fails to start, it may need an entitlements file, for example with `com.apple.security.cs.allow-unsigned-executable-memory`.
2. Zip and submit for notarization:
   ```sh
   ditto -c -k --keepParent dist/Seal.app Seal.zip
   xcrun notarytool submit Seal.zip --keychain-profile "notary" --wait
   ```
   (Create the profile once with `xcrun notarytool store-credentials notary`.)
3. Staple the ticket, then re-zip for distribution:
   ```sh
   xcrun stapler staple dist/Seal.app
   ```

### A disk image (optional)

```sh
hdiutil create -volname Seal -srcfolder dist/Seal.app -ov -format UDZO Seal.dmg
```

## Windows

Build on Windows (`.venv\Scripts\pyinstaller --noconfirm packaging\seal.spec`) and ship the whole `dist\Seal\` folder, for example as a zip. It has two programs sharing the same files: `Seal.exe` (the app, no console window) and `seal-cli.exe` (the command line, which needs a console to print and to ask for passwords). Not done yet:

- **File association:** double-clicking `.seal` files needs an installer (for example Inno Setup) that writes the registry keys. Until then, "Open with → Seal.exe" works.
- **Signing:** unsigned apps may trigger SmartScreen warnings; signing needs a code-signing certificate.

The Windows build hasn't been tested yet.

## Linux

Ship `dist/Seal/` (for example as a `.tar.gz`), or install from source with `pip install --user .`. To add Seal to the app menu and make `.seal` files open with it, for the current user:

```sh
packaging/linux/install.sh
```

It needs the `seal` command on `PATH` (from `pip install --user .`, or a symlink to the built `Seal`). The `.seal` type is recognized by its first bytes as well as by the extension.

## Release checklist

1. Run all checks (all must pass): `ruff check .`, `ruff format --check .`, `mypy`, `pytest`.
2. Set the version in `src/seal/__init__.py` (the only place it lives). Files written by this version can't be opened by Seal 1.0, so the next release is 2.0.0.
3. In `CHANGELOG.md`, rename **Unreleased** to the version and date, and start a new empty **Unreleased** section.
4. Build on each OS. On each: open the app, encrypt and decrypt a file and a folder, double-click a `.seal` file (macOS), run `info` and `verify` through the built program (`Seal.app/Contents/MacOS/Seal`, `seal-cli.exe`), and check the version (Finder → **Get Info** on `Seal.app`).
5. Sign and notarize (macOS), zip or package each build.
6. Commit, tag (for example `v2.0.0`) and publish the builds.
