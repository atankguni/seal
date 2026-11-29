# Seal

Simple, secure, and lightweight desktop file encryption.

Seal locks a file or folder with a password and saves it as one `.seal` file. Decrypting gives the original back, with its original name.

![Seal overview](docs/screenshots/Screenshot-1795704349.png)

## Features

- **Strong encryption:** AES-256-GCM with an Argon2id-derived key. A wrong password, a modified file or a cut-off file is always detected, and nothing is written when it is.
- **Files and folders**, with drag and drop.
- **Optional keyfile**, needed together with the password.
- **Hide the file name:** save as `k7m2xq9fhd.seal`; the real name comes back on decrypting.
- **Verify** a file without decrypting it, and **change its password** in place.
- **Move to Trash after encrypting or decrypting**, only once the result has been checked.
- **Command line** for scripts: `seal encrypt`, `decrypt`, `verify`, `rekey`, `info`.
- Runs on macOS, Windows and Linux.

## Install

Requires Python 3.10+ with Tk (on macOS with Homebrew: `brew install python-tk@3.15`, matching your Python).

```sh
python3 -m venv .venv
.venv/bin/pip install .
.venv/bin/seal            # opens the app
```

Or build a standalone app (`Seal.app` on macOS) that needs no Python: see [building](docs/building.md).

## Quick start

1. Drop a file or folder onto the window (or click **File…** / **Folder…**).
2. Type a password: twice to encrypt, once to decrypt.
3. Click **Encrypt** or **Decrypt**.

Seal picks **Decrypt** for `.seal` files and **Encrypt** for anything else.

```sh
seal encrypt report.pdf          # writes report.pdf.seal (asks for the password)
seal decrypt report.pdf.seal     # restores report.pdf
```

> **There is no password recovery.** If you forget the password, or lose the keyfile, the file can't be decrypted.

## Documentation

| | |
|---|---|
| [User guide](docs/user-guide.md) | Every mode and option, the command line, recipes, troubleshooting |
| [Security notes](docs/security.md) | What Seal protects against and what it doesn't |
| [Building and releasing](docs/building.md) | Standalone apps for macOS, Windows and Linux |
| [Development](docs/development.md) | Code layout, tests, typing rules, common changes |
| [Specification](docs/spec.md) | Requirements and the `.seal` file format |

## License

MIT. See [LICENSE](LICENSE).
