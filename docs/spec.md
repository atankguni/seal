# Seal: Project Specification

## 1. Project Overview
Build a lightweight, cross-platform desktop GUI application named **Seal** using **Python**, **CustomTkinter** and the **`cryptography`** library. Seal encrypts and decrypts files with **authenticated encryption** (AES-256-GCM) and a password-derived key (scrypt).

Goals:
*   **Secure:** A wrong password, a tampered file or a truncated file is *always* detected. Seal never writes unverified plaintext to the final output path.
*   **Simple:** One window, pick a file, enter a password, click one button.
*   **Self-contained:** No dependency on system binaries (no `openssl` CLI). Works the same on Windows, macOS and Linux, and packages into a truly standalone executable.

Non-goals (out of scope for v1): folder encryption, multiple recipients / public-key encryption, secure deletion of the original file, compatibility with other tools' file formats.

## 2. Technology Stack
*   **Language:** Python 3.10 or higher.
*   **GUI Framework:** CustomTkinter (`customtkinter>=5.2`).
*   **Cryptography:** `cryptography>=42` — uses `cryptography.hazmat.primitives.ciphers.aead.AESGCM` and `cryptography.hazmat.primitives.kdf.scrypt.Scrypt`.
*   **Standard Libraries:** `os`, `pathlib`, `struct`, `secrets`, `tempfile`, `threading`, `unicodedata`, `tkinter.filedialog`, `tkinter.messagebox`.
*   **Development tools** (the `dev` extra): `pytest`, `ruff` (lint + format), `mypy` (strict), `pyinstaller`.

All metadata, dependencies and tool settings live in `pyproject.toml` (build backend: `hatchling`). Runtime dependencies:
```
customtkinter>=5.2
cryptography>=42
tkinterdnd2>=0.4     # drag and drop (optional at runtime: the app works if tkdnd can't load)
```

## 3. ⚠️ CRITICAL SECURITY REQUIREMENTS
*These rules are non-negotiable and must be strictly followed in the code.*

1.  **Authenticated encryption only.** Use AES-256-GCM via `AESGCM`. Never use CBC, CTR or any unauthenticated mode, and never implement crypto primitives by hand.
2.  **Fresh randomness per file.** Generate a new 16-byte salt and a new 7-byte nonce prefix with `secrets.token_bytes()` (or `os.urandom()`) for every encryption. Never reuse a (key, nonce) pair.
3.  **Authenticate the header.** The full file header is passed as associated data (AAD) to every chunk, so any change to the header (including KDF parameters) causes decryption to fail.
4.  **Detect truncation and reordering.** Use the chunked scheme in §4.3: a per-chunk counter in the nonce and a "final chunk" flag. A file missing its last chunk, with chunks reordered, or with extra bytes appended must fail to decrypt.
5.  **Never release unverified plaintext.** Decrypted data is written only to a temporary file. It is moved to the final path *only after every chunk, including the final one, has been authenticated*. On any failure, the temporary file is deleted.
6.  **Validate untrusted headers.** When decrypting, reject KDF parameters or chunk sizes outside the allowed ranges in §4.2 *before* running the KDF, so a malicious file cannot make Seal use huge amounts of memory or CPU.
7.  **Password handling.**
    *   Password fields are masked (`show="•"`).
    *   Never print, log or include the password (or derived key) in any error message, status text or exception string.
    *   Normalize the password with `unicodedata.normalize("NFC", ...)` before UTF-8 encoding, so the same password typed on different OSes derives the same key.
    *   Clear the password fields after a successful operation.
    *   Note: Python strings are immutable and cannot be reliably wiped from memory. Do not claim otherwise in comments; keep the password's lifetime as short as practical instead.
8.  **Minimum password length:** 10 characters for encryption (enforced in the UI and in `encrypt_file`). Decryption accepts any non-empty password.

## 4. File Format (`.seal`, version 1)

### 4.1. Layout
```
+-------------------+------------------------------------------------+
| Header (36 bytes) | Chunk 0 | Chunk 1 | ... | Chunk N (final)      |
+-------------------+------------------------------------------------+
```

All integers are big-endian.

| Offset | Size | Field           | Value (v1)                                   |
|-------:|-----:|-----------------|----------------------------------------------|
| 0      | 4    | `magic`         | `b"SEAL"`                                    |
| 4      | 1    | `version`       | `1`                                          |
| 5      | 1    | `kdf_id`        | `1` = scrypt                                 |
| 6      | 1    | `scrypt_log2_n` | `17` (N = 2^17)                              |
| 7      | 1    | `scrypt_r`      | `8`                                          |
| 8      | 1    | `scrypt_p`      | `1`                                          |
| 9      | 16   | `salt`          | random                                       |
| 25     | 7    | `nonce_prefix`  | random                                       |
| 32     | 4    | `chunk_size`    | `65536` (plaintext bytes per chunk)          |

Use `struct` with format `">4sBBBBB16s7sI"` (size 36) to pack/unpack the header.

### 4.2. Validation ranges on decrypt
Reject the file with a clear error if any of these fail:
*   `magic == b"SEAL"` — otherwise "This is not a Seal file."
*   `version == 1` — otherwise "This file was made by a newer version of Seal."
*   `kdf_id == 1`
*   `14 <= scrypt_log2_n <= 20`, `1 <= scrypt_r <= 16`, `1 <= scrypt_p <= 4`
*   scrypt memory `128 * N * r` must not exceed 1 GiB (the ranges above alone would allow 2 GiB)
*   `1024 <= chunk_size <= 16 * 1024 * 1024`
*   File is at least `36 + 16` bytes long (header + one empty final chunk's tag).

### 4.3. Key derivation and chunk encryption
*   **Key:** `Scrypt(salt=salt, length=32, n=2**log2_n, r=r, p=p).derive(normalized_password_bytes)`.
*   **Chunks:** Split the plaintext into chunks of `chunk_size` bytes. The last chunk may be shorter, and may be **empty** (an empty input file produces exactly one empty final chunk). Every file has exactly one final chunk.
*   **Nonce (12 bytes) for chunk `i`:** `nonce_prefix (7) || i as uint32 big-endian (4) || last_flag (1)`, where `last_flag` is `0x01` for the final chunk and `0x00` otherwise. Abort if `i` would exceed `2**32 - 1`.
*   **Ciphertext chunk:** `AESGCM(key).encrypt(nonce, chunk_plaintext, header_bytes)` → `len(chunk_plaintext) + 16` bytes (the 16-byte GCM tag is appended by the library).
*   **Decrypting:** Read ciphertext in blocks of `chunk_size + 16`. To know whether a block is the final one, read one block ahead: a block is final if it is followed by EOF. A non-final block must be exactly `chunk_size + 16` bytes. Decrypt each block with the matching nonce. Any `cryptography.exceptions.InvalidTag` → authentication failure.
*   Because the final flag is in the nonce, removing trailing chunks or appending data makes the last block fail authentication.

### 4.4. Error messages
A failure on chunk 0 usually means a wrong password, but Seal cannot tell that apart from corruption, so use one message for both: **"Wrong password, or the file is damaged or has been modified."**

## 5. Core Functional Requirements

### 5.1. Encryption Flow
1. User selects an input file (e.g., `report.pdf`).
2. Seal suggests the output path `report.pdf.seal` (user can change it).
3. User enters and confirms a password (min 10 characters, must match).
4. Seal streams the file through `encrypt_file` into a temp file next to the output, then atomically moves it into place.
5. **The original file is kept.** The success message says so: "Encrypted to report.pdf.seal. The original file was not deleted."

### 5.2. Decryption Flow
1. User selects an encrypted file (e.g., `report.pdf.seal`).
2. Seal checks the header (magic bytes, not the extension) and shows a friendly error if it is not a Seal file.
3. Seal suggests the output path:
    *   If the name ends in `.seal`: strip it (`report.pdf.seal` → `report.pdf`).
    *   Otherwise: append `.decrypted` (`backup.bin` → `backup.bin.decrypted`).
4. User enters the password.
5. Seal decrypts into a temp file; only after full authentication is it moved to the final path.

### 5.3. Output path rules (both modes)
*   Output path must never resolve (`Path.resolve()`) to the same file as the input. Show an error if it does.
*   Input must be an existing regular file (not a directory).
*   If the output already exists, ask with `messagebox.askyesno` **on the main thread before starting the worker**. Because of the temp-file approach, the existing file stays untouched if the operation fails.
*   Encrypting a file that already looks like a Seal file (valid magic bytes): ask "This file already appears to be encrypted with Seal. Encrypt it again?"

### 5.4. Atomic write procedure
1. Create the temp file with `tempfile.NamedTemporaryFile(dir=output.parent, prefix=".seal-", suffix=".tmp", delete=False)` (same directory, so `os.replace` is atomic and never crosses filesystems).
2. Write all data, `flush()`, then `os.fsync(fileno)`.
3. `os.replace(temp_path, output_path)`.
4. On *any* exception: close and delete the temp file (`try/finally`), then re-raise.

## 6. UI/UX Specifications (CustomTkinter)

### 6.1. Window Configuration
*   **Title:** "Seal"
*   **Minimum size:** 480x460 pixels.
*   **Theme:** Follow the system theme: `ctk.set_appearance_mode("system")`.

### 6.2. Layout (top to bottom, using `grid`)
1.  **Header:** Title "Seal", subtitle "Secure File Encryption".
2.  **Mode selector:** `CTkSegmentedButton` with "Encrypt" / "Decrypt". Switching mode clears the status, updates the button text, shows/hides Confirm Password and re-suggests the output path if an input is selected.
3.  **Input file:** read-only `CTkEntry` + "Browse…" button (`filedialog.askopenfilename`).
4.  **Output file:** read-only `CTkEntry` + "Change…" button (`filedialog.asksaveasfilename`, prefilled with the suggested path).
5.  **Password section:**
    *   "Password" `CTkEntry` (`show="•"`) with a "Show"/"Hide" button that toggles masking of both password fields (reset to hidden after each success).
    *   "Confirm password" `CTkEntry` (`show="•"`), visible in Encrypt mode only.
    *   In Encrypt mode: a strength label ("Too short (n/10)", "Strength: Weak/Fair/Strong", from `seal.strength`) and a hint label: "At least 10 characters. A passphrase of several words is best."
6.  **Action area:**
    *   Primary `CTkButton`, text "Encrypt" or "Decrypt" depending on mode. Disabled until an input file, output path and password (and confirmation in Encrypt mode) are filled. While an operation runs it becomes "Cancel" (then "Cancelling…").
    *   `CTkProgressBar` in **determinate** mode (0.0–1.0, based on bytes processed / total), hidden until an operation starts. Show it in indeterminate mode during key derivation (scrypt takes ~0.5 s), then switch to determinate.
7.  **Status label:** shows success (green), info (normal color) or error (red) messages, with wrapping enabled.
8.  **Reveal button:** after a success, "Show in Finder" / "Show in Explorer" / "Open folder" (per OS) reveals the output file. Hidden again when the mode, file or operation changes.

Choosing a file (Browse, or a file passed on the command line) switches the mode automatically: Decrypt for Seal files (by content), Encrypt otherwise.

### 6.3. Busy state
While an operation runs, disable **all** inputs: mode selector, both Browse/Change buttons, password fields and the Show/Hide button. The action button stays enabled as "Cancel". Re-enable everything when the operation finishes (success, failure or cancel).

## 7. Architecture & Code Structure

The project uses the standard `src/` layout. Dependencies point one way: `cli` → `gui` (only when opening the app) and `cli`/`gui` → `crypto`/`paths`/`strength`/`platform`; `crypto` imports nothing from Seal's UI, so it can be tested without a display and reused by the command-line tool.

```
seal/
├── pyproject.toml          # metadata, dependencies, `seal`/`seal-gui` commands, pytest/ruff/mypy config
├── README.md
├── CHANGELOG.md
├── LICENSE                 # MIT
├── docs/
│   ├── spec.md             # this document
│   └── roadmap.md          # to-do checklist
├── packaging/
│   ├── seal.spec           # PyInstaller build (icon, macOS Info.plist / file type)
│   ├── launcher.py         # PyInstaller entry script
│   ├── make_icons.py       # draws the icon and writes every format
│   ├── icons/              # Seal.icns, 1024 px seal.png
│   └── linux/              # .desktop entry, MIME type, install.sh
├── src/seal/
│   ├── __init__.py         # __version__ (single source of the version number)
│   ├── __main__.py         # `python -m seal ...`, same as the `seal` command
│   ├── cli.py              # `seal encrypt|decrypt ...`; opens the GUI when there is no command
│   ├── crypto.py           # file format + encrypt/decrypt + shared input checks; no UI imports
│   ├── paths.py            # output file naming (shared by CLI and GUI)
│   ├── strength.py         # password strength estimate
│   ├── platform.py         # OS-specific code (reveal in Finder/Explorer)
│   ├── assets/             # icon.png, icon.ico (window icon)
│   └── gui/
│       ├── __init__.py
│       ├── app.py          # SealApp: widgets and wiring only (incl. drag and drop, macOS open-file)
│       └── logic.py        # Mode enum, mode detection, input validation, dropped-file rules
└── tests/
    ├── test_crypto.py
    ├── test_strength.py
    ├── test_cli.py
    └── test_gui_logic.py
```

Rules for keeping it maintainable:
*   Anything that can be decided without a window goes in `gui/logic.py` (or a non-GUI module) and gets a test. `app.py` only reads widgets, calls those functions and shows the results.
*   OS-specific code goes in `platform.py`, never inline in the GUI.
*   Input rules live once, in `crypto.check_paths` / `crypto.check_new_password`; the GUI calls them through `gui.logic.validate_job`.
*   Split `crypto.py` into a `crypto/` package (format, KDF, streaming) when format v2 arrives, not before.
*   `ruff check`, `ruff format --check`, `mypy` and `pytest` must all pass before merging.

### 7.1. `seal/crypto.py` (backend)
Public API:
```python
class SealError(Exception): ...                 # base class; message is user-safe
class NotASealFileError(SealError): ...
class UnsupportedVersionError(SealError): ...
class InvalidHeaderError(SealError): ...
class AuthenticationError(SealError): ...       # wrong password / tampered / truncated
class WeakPasswordError(SealError): ...
class CancelledError(SealError): ...            # cancelled; nothing was written

MIN_PASSWORD_LENGTH = 10

ProgressCallback = Callable[[int, int], None]   # (bytes_done, bytes_total)

def is_seal_file(path: Path) -> bool: ...
def check_paths(in_path: Path, out_path: Path) -> None: ...      # raises SealError
def check_new_password(password: str) -> None: ...               # raises WeakPasswordError
def encrypt_file(in_path: Path, out_path: Path, password: str,
                 progress: ProgressCallback | None = None,
                 cancel: threading.Event | None = None) -> None: ...
def decrypt_file(in_path: Path, out_path: Path, password: str,
                 progress: ProgressCallback | None = None,
                 cancel: threading.Event | None = None) -> None: ...
```
*   `progress(0, total)` is called right after key derivation, then after each chunk.
*   `cancel` is checked before each chunk; when set, the function raises `CancelledError` and the atomic writer deletes its temp file.
*   Stream the file in chunks; never read the whole file into memory.
*   Both functions use the atomic write procedure in §5.4 internally.
*   Raise only `SealError` subclasses for expected failures. Wrap `OSError` into a `SealError` with a friendly message (e.g., "Could not read the input file: permission denied.") that never includes the password.
*   Constants for v1 parameters live at module top (`MAGIC`, `VERSION`, `SCRYPT_LOG2_N`, `CHUNK_SIZE`, etc.). Decryption always uses the values from the file header (after validation), never the constants, so future versions can change defaults without breaking old files.

### 7.2. `seal/gui/app.py` (UI)
*   `class SealApp(ctk.CTk)` holds widgets and state (`mode: Mode`, `busy`, `cancel_event`, `worker`), with `_build_ui()`, `_set_mode()`, `_select_input()`, `_browse_input()`, `_choose_output()`, `_update_action_state()`, `_on_action()`, `_request_cancel()`, `_set_busy(bool)`, `_on_done(...)`, `_on_close()`.
*   `_on_action()` calls `validate_job()`, asks the confirmation dialogs on the main thread, reads the password from the entry, then starts a `threading.Thread(daemon=True)` that calls `encrypt_file` / `decrypt_file` with a fresh `threading.Event` for cancelling.
*   Entry points: `seal.gui.app:main` is installed as the `seal` command (`[project.gui-scripts]`), and `python -m seal` runs it too. Both accept an optional file path.

### 7.3. Concurrency (UI thread safety)
*   Tkinter/CustomTkinter is **not** thread-safe. The worker thread must never touch widgets.
*   The worker reports progress and completion with `self.after(0, callback, args...)`.
*   Throttle progress updates to at most ~20 per second (e.g., only schedule an update when the percentage changes by at least 1%) so large files don't flood the event loop.
*   If the user closes the window during an operation, ask for confirmation; on confirm, set the cancel event and wait (polling with `after(50, ...)`) until the worker thread has finished its cleanup, then destroy the window. Never exit while the worker could still leave a partial temp file behind.

## 8. Edge Cases & Error Handling
1.  **Empty fields:** action button stays disabled.
2.  **Input missing / is a directory / unreadable:** show error, don't start.
3.  **Output same as input:** show error, don't start.
4.  **Output exists:** confirm overwrite before starting (§5.3).
5.  **Password mismatch or too short (encrypt):** show error, don't start.
6.  **Not a Seal file / newer version / invalid header:** show the specific message from §4.2.
7.  **Wrong password, tampering, truncation, appended data:** show the message from §4.4. No output file is created or changed.
8.  **Empty input file:** encrypts and decrypts correctly (single empty final chunk).
9.  **Disk full / permission denied while writing:** temp file removed, friendly error shown, existing output untouched.
10. **Large files (multi-GB):** memory stays flat thanks to streaming; progress bar moves smoothly.

## 9. Tests (pytest)
`tests/test_crypto.py` covers the format, `tests/test_strength.py` the strength estimate, and `tests/test_gui_logic.py` the GUI decisions (output names, mode detection, `validate_job`). Use `tmp_path`. For speed, allow tests to monkeypatch `SCRYPT_LOG2_N` down to 14 for encryption (decryption reads it from the header). Cover:
*   Round-trip for sizes `0`, `1`, `CHUNK_SIZE - 1`, `CHUNK_SIZE`, `CHUNK_SIZE + 1`, `3 * CHUNK_SIZE + 7`.
*   Unicode password round-trip, including NFC vs NFD forms of the same password.
*   Wrong password → `AuthenticationError`, and the output path does not exist.
*   Flip one byte in the header, the first chunk and the last chunk → each fails.
*   Remove the final chunk; append extra bytes; swap two chunks → each fails.
*   Bad magic → `NotASealFileError`; version `2` → `UnsupportedVersionError`; `scrypt_log2_n = 30` → `InvalidHeaderError` (and the KDF is never called).
*   Existing output file is left unchanged after a failed decrypt.
*   Short password → `WeakPasswordError`.
*   Two encryptions of the same file with the same password produce different ciphertext.
*   Cancelling mid-encrypt or mid-decrypt leaves no output and no temp file, and an existing output file unchanged.

## 10. Step-by-Step Execution Guide for the AI
1.  **Setup:** `pip install -e ".[dev]"`.
2.  **`src/seal/crypto.py`:** constants, exceptions, header pack/unpack + validation, key derivation, streaming `encrypt_file` / `decrypt_file` with the atomic write procedure.
3.  **`tests/test_crypto.py`:** all tests in §9. They must pass.
4.  **`src/seal/gui/`:** `logic.py` (pure, tested) and `app.py` (`SealApp` UI per §6, validation per §8, worker thread and `after()` callbacks per §7.3).
5.  **Entry points:** `src/seal/__main__.py`, the `seal` command in `pyproject.toml`, and `packaging/launcher.py` for PyInstaller.
6.  **`README.md`:** what Seal does, install/run, the file format summary, and the note that originals are not deleted.

## 11. Final Output Requirements
*   Provide every file from §7 in full. No placeholders, no `TODO`s, no "left as an exercise".
*   Comment the *why*, especially: why GCM and AAD, why the counter + final flag in the nonce, why decrypt writes to a temp file first, why header values are validated before the KDF, and why UI updates go through `after()`.
*   Use type hints throughout.
*   End with PyInstaller instructions, e.g.:
    ```
    pyinstaller --noconfirm packaging/seal.spec
    ```
    and note that macOS builds need code signing/notarization to open without Gatekeeper warnings, and Windows builds may trigger SmartScreen until signed.
