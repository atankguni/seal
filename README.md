# Seal

Simple, secure, and lightweight desktop file encryption.

Seal encrypts a file with a password and saves it as `name.seal`. Decrypting gives the original file back. It uses AES-256-GCM (authenticated encryption) with a key derived from your password by scrypt, so a wrong password, a modified file or a cut-off file is always detected, and nothing is written when it is.

## Install and run

Requires Python 3.10+ **with Tk support**.

```sh
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python main.py
```

On macOS with Homebrew Python, Tk is a separate package: `brew install python-tk@3.15` (match your Python version). On Debian/Ubuntu: `sudo apt install python3-tk`.

## Using Seal

1. Click **Browse…** to pick a file. Seal switches to **Decrypt** automatically for Seal files and to **Encrypt** for anything else, and suggests where to save the result (`report.pdf` ↔ `report.pdf.seal`). Click **Change…** to pick another location.
2. Enter the password (at least 10 characters when encrypting, typed twice). A strength rating appears as you type; **Show** reveals what you typed.
3. Click **Encrypt** or **Decrypt**. While it runs, the same button becomes **Cancel**.
4. When it's done, **Show in Finder** (or Explorer) takes you to the result.

You can also start Seal with a file already selected: `.venv/bin/python main.py path/to/file`.

Good to know:
- **The original file is not deleted** after encrypting. Delete it yourself if you need to; secure deletion is unreliable on SSDs.
- **There is no password recovery.** If you forget the password, the file cannot be decrypted.
- Decrypted files are created readable only by your user account (permissions `600` on macOS/Linux).
- If an operation fails or is cancelled, any existing file at the output path is left unchanged and no partial file is left behind. Closing the window during an operation cancels it first.

## File format (version 1)

A 36-byte header (`SEAL` magic, version, scrypt parameters, 16-byte salt, 7-byte nonce prefix, chunk size), followed by the file in 64 KiB chunks. Each chunk is encrypted with AES-256-GCM using a nonce of `prefix || chunk counter || final flag`, with the header as associated data. See `seal.md` §4 for the full specification.

## Development

```sh
.venv/bin/pip install pytest pyinstaller
.venv/bin/python -m pytest
```

`seal/crypto.py` contains the file format, `seal/logic.py` and `seal/strength.py` hold UI decisions that can be tested without a window, and `seal/app.py` is the CustomTkinter interface.

### Building a standalone app

```sh
.venv/bin/pyinstaller --noconfirm --windowed --name Seal --collect-data customtkinter main.py
```

The app appears in `dist/`. It needs no Python or OpenSSL on the target machine. Build on each OS you want to ship to. Unsigned builds trigger Gatekeeper warnings on macOS (sign and notarize to avoid them) and may trigger SmartScreen on Windows.
