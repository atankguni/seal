# Seal: Project Specification

## 1. Project Overview
Build a lightweight, cross-platform desktop GUI application named **Seal** using **Python**, **CustomTkinter** and the **`cryptography`** library. Seal encrypts and decrypts files and folders with **authenticated encryption** (AES-256-GCM) and a key derived from a password (Argon2id, or scrypt), optionally combined with a keyfile. It also has a command-line interface.

Goals:
*   **Secure:** A wrong password or keyfile, a tampered file or a truncated file is *always* detected. Seal never writes unverified plaintext to the final output path.
*   **Simple:** One window, pick a file or folder, enter a password, click one button.
*   **Self-contained:** No dependency on system binaries (no `openssl` CLI). Works the same on Windows, macOS and Linux, and packages into a truly standalone executable.
*   **Private by default:** The original name is stored inside the encrypted file, so the `.seal` file can have a random name that reveals nothing.

Non-goals: multiple recipients / public-key encryption, secure deletion of the original (moving it to the Trash is supported, see §5.1), compatibility with other tools' file formats, encrypting several separate files into one `.seal` in a single step (put them in a folder).

## 2. Technology Stack
*   **Language:** Python 3.10 or higher (folders need 3.10.12+, 3.11.4+ or 3.12+, for `tarfile`'s `data` filter).
*   **GUI Framework:** CustomTkinter (`customtkinter>=5.2`), with `tkinterdnd2` for drag and drop.
*   **Cryptography:** `cryptography>=42`: `AESGCM`, `Argon2id` (used when available: needs `cryptography>=44` built with OpenSSL 3.2+, which the official wheels are), and `Scrypt`.
*   **Standard Libraries:** `hashlib`, `hmac`, `json`, `os`, `pathlib`, `secrets`, `shutil`, `struct`, `tarfile`, `tempfile`, `threading`, `unicodedata`, `tkinter`.
*   **Development tools** (the `dev` extra): `pytest`, `ruff` (lint + format), `mypy` (strict), `pyinstaller`, `pillow` (icon generation only).

All metadata, dependencies and tool settings live in `pyproject.toml` (build backend: `hatchling`). Runtime dependencies:
```
customtkinter>=5.2
cryptography>=42
tkinterdnd2>=0.4     # drag and drop (optional at runtime: the app works if tkdnd can't load)
```

## 3. ⚠️ CRITICAL SECURITY REQUIREMENTS
*These rules are non-negotiable and must be strictly followed in the code.*

1.  **Authenticated encryption only.** Use AES-256-GCM via `AESGCM`. Never use CBC, CTR or any unauthenticated mode, and never implement crypto primitives by hand.
2.  **Fresh randomness per file.** Generate a new 16-byte salt and a new 7-byte nonce prefix with `secrets.token_bytes()` for every encryption. Never reuse a (key, nonce) pair.
3.  **Authenticate the header.** The full file header is passed as associated data (AAD) to every chunk (including the metadata block), so any change to the header causes decryption to fail.
4.  **Detect truncation and reordering.** Use the chunked scheme in §4.4: a per-chunk counter in the nonce and a "final chunk" flag. A file missing its last chunk, with chunks reordered, or with extra bytes appended must fail to decrypt.
5.  **Never release unverified plaintext.** Decrypted data is written only to a temporary file or folder next to the output. It is moved to the final path *only after every chunk, including the final one, has been authenticated*. On any failure or cancel, the temporary output is deleted.
6.  **Validate untrusted headers.** When decrypting, reject KDF parameters, flags or chunk sizes outside the allowed ranges in §4.3 *before* running the KDF, so a malicious file cannot make Seal use huge amounts of memory or CPU.
7.  **Treat decrypted names and archives as untrusted.** A name stored in a file is only used if it is a single, harmless path component (§4.5); otherwise a fallback name is used. Folder archives are extracted with `tarfile`'s `data` filter (no `..` escapes, no links pointing outside, no device files, no set-uid bits).
8.  **Password and keyfile handling.**
    *   Password fields are masked (`show="•"`). The command line never accepts a password as an argument (only a hidden prompt or `--password-stdin`).
    *   Never print, log or include the password, keyfile contents or derived key in any error message, status text or exception string.
    *   Normalize the password with `unicodedata.normalize("NFC", ...)` before UTF-8 encoding, so the same password typed on different OSes derives the same key.
    *   Clear the password fields after a successful operation.
    *   Note: Python strings are immutable and cannot be reliably wiped from memory. Do not claim otherwise in comments; keep the password's lifetime as short as practical instead.
9.  **Weak passwords are allowed, with a warning.** Encryption only refuses an empty password (`WeakPasswordError`). Passwords under 10 characters, built on common words or predictable (`seal.strength`) are rated **Weak**: the GUI shows it next to the field, the CLI prints a warning. The choice is the user's.

## 4. File Format (`.seal`)

New files are always written as **version 2**. Version 1 files (written by Seal 1.0) are still read; `tests/fixtures/v1-*.seal` must keep decrypting forever.

### 4.1. Version 2 layout
```
+-------------------+--------------------------+---------------------------------------------+
| Header (42 bytes) | Metadata (1024 + 16 tag) | Chunk 1 | Chunk 2 | ... | Chunk N (final)   |
+-------------------+--------------------------+---------------------------------------------+
```

All integers are big-endian. `struct` format `">4sBBB8s16s7sI"`.

| Offset | Size | Field          | Value                                                         |
|-------:|-----:|----------------|---------------------------------------------------------------|
| 0      | 4    | `magic`        | `b"SEAL"`                                                     |
| 4      | 1    | `version`      | `2`                                                           |
| 5      | 1    | `flags`        | bit 0: a keyfile is required; other bits must be 0            |
| 6      | 1    | `kdf_id`       | `1` = scrypt, `2` = Argon2id                                  |
| 7      | 8    | `kdf_params`   | per KDF, zero-padded (below)                                  |
| 15     | 16   | `salt`         | random                                                        |
| 31     | 7    | `nonce_prefix` | random                                                        |
| 38     | 4    | `chunk_size`   | `65536` (plaintext bytes per content chunk)                   |

`kdf_params`:
*   Argon2id (`kdf_id = 2`): `memory_kib` (uint32), `iterations` (uint8), `lanes` (uint8), 2 zero bytes. Default for new files: 256 MiB, 3 iterations, 4 lanes.
*   scrypt (`kdf_id = 1`): `log2_n`, `r`, `p` (uint8 each), 5 zero bytes. Default (only when Argon2id is unavailable): `log2_n = 17`, `r = 8`, `p = 1`.

### 4.2. Version 1 layout (read-only)
36-byte header `">4sBBBBB16s7sI"`: `magic`, `version = 1`, `kdf_id = 1` (scrypt), `log2_n`, `r`, `p`, `salt` (16), `nonce_prefix` (7), `chunk_size`. No flags, no keyfile, no metadata block; content chunks start at index 0. The output name is derived from the file name (§5.2).

### 4.3. Validation on decrypt (before any expensive work)
Reject the file with a clear error if any of these fail:
*   `magic == b"SEAL"`, otherwise "This is not a Seal file."
*   `version` is 1 or 2, otherwise "This file was made by a newer version of Seal."
*   v2: no unknown `flags` bits; padding bytes in `kdf_params` are zero.
*   scrypt: `14 <= log2_n <= 20`, `1 <= r <= 16`, `1 <= p <= 4`, and memory `128 * N * r <= 1 GiB`.
*   Argon2id: `8 MiB <= memory <= 1 GiB`, `1 <= iterations <= 10`, `1 <= lanes <= 16`. If this installation lacks Argon2id, say so (update `cryptography`).
*   `1024 <= chunk_size <= 16 MiB`.
*   A keyfile is given if `flags` says one is required (otherwise: "This file needs its keyfile.").

### 4.4. Keys and chunk encryption
*   **KDF input:** the NFC-normalized password as UTF-8. With a keyfile: `HMAC-SHA256(key = SHA-256(keyfile contents), msg = password bytes)`. Both are needed, and every guess still costs a full KDF run. Keyfiles must be non-empty; any file works (a photo, random bytes).
*   **Key:** the KDF from the header, 32 bytes of output.
*   **Nonce (12 bytes) for chunk `i`:** `nonce_prefix (7) || i as uint32 (4) || last_flag (1)`, `last_flag = 0x01` only for the final content chunk. Abort if `i` would exceed `2**32 - 1`.
*   **Metadata block (v2):** chunk index 0, never final; 1024 bytes of plaintext + 16-byte tag.
*   **Content chunks:** v2 starts at index 1 (v1 at 0). Each is `AESGCM(key).encrypt(nonce, chunk, header_bytes)`; every chunk but the last is exactly `chunk_size` bytes of plaintext. The last may be shorter or empty (an empty file has one empty final chunk). Every file has exactly one final chunk.
*   **Decrypting:** read blocks of `chunk_size + 16`, one block ahead: a block is final if EOF follows it. Any `InvalidTag` → authentication failure. After the consumer (file copy or tar reader) is done, keep reading until the final chunk has been verified, so truncation is always detected.

### 4.5. Metadata block (v2)
1024 bytes: a 2-byte length, then UTF-8 JSON `{"kind": "file" | "folder", "name": "<original name>"}`, then zero padding. The fixed size hides the length of the original name.

On decrypt the name is accepted only if it is non-empty, not `.` or `..`, at most 255 bytes, and has no `/`, `\` or control characters; otherwise the v1 rule (§5.2) supplies a fallback name. On Windows, characters Windows doesn't allow (`:*?"<>|`) are replaced with `_`.

A `"folder"` holds a tar archive (PAX format) of the folder's contents, streamed through the encryptor (no unencrypted archive is ever written to disk). Regular files, folders and hard links are stored; symbolic links and special files are skipped and counted.

### 4.6. Error messages
A failure on the metadata block (or v1's first chunk) usually means a wrong password, but Seal cannot tell that apart from corruption, so one message covers both: **"Wrong password, or the file is damaged or has been modified."** For files that need a keyfile: **"Wrong password or keyfile, or the file is damaged or has been modified."**

## 5. Core Functional Requirements

### 5.1. Encryption flow
1. User selects a file or a folder.
2. Seal suggests the output: `report.pdf.seal` / `Photos.seal` next to it, or, with **Hide file name**, a random name like `k7m2xq9fhd.seal` (10 characters, no look-alike letters).
3. Optionally, user chooses a keyfile.
4. User enters and confirms a password (must match; weak passwords get a warning, not an error).
5. Seal streams the data through `encrypt_file` into a temp file next to the output, then atomically moves it into place.
6. **The original is kept** unless "Move the original to the Trash" (`--trash-original`) is chosen. The success message says which ("…was not deleted." / "…was moved to the Trash."), notes skipped links, and reminds the user to keep the keyfile safe if one was used.
7. **Move the original to the Trash** (`seal/trash.py`), in this order, keeping the original if any step fails:
    1. Before encrypting: `snapshot()` the original (names, sizes, modification times; the whole tree for a folder).
    2. Encrypt.
    3. `verify_file()` the new `.seal` with the same password and keyfile (every chunk authenticated, nothing written) and check its stored name and kind match the original.
    4. Compare a fresh snapshot: if the original changed during encryption, keep it.
    5. `platform.move_to_trash()`: `NSFileManager.trashItemAtURL` on macOS (via ctypes, no PyObjC; supports Finder's "Put Back"), `send2trash` on Windows/Linux.
    *   The GUI asks for confirmation each time (reminding the user to remember the password, and that the Trash is not secure deletion). The checkbox is off by default, never saved in preferences, and resets after each success and when another input is chosen.
    *   If the original is kept, encryption still counts as done: the GUI shows "Encrypted to X, but the original was kept: <reason>." in normal color; the CLI exits with `4`.
    *   For decryption, see §5.2 step 5 (moving the `.seal` file instead).

### 5.2. Decryption flow
1. User selects a `.seal` file. Seal checks the header (magic bytes, not the extension) and says if it is not a Seal file or needs a keyfile.
2. The output is a **folder** (default: the `.seal` file's folder). The name comes from inside the file once the password is verified. In the GUI it is numbered instead of overwriting (`report (1).pdf`, `Photos (1)`); the CLI refuses to replace a file without `--force` and never merges into an existing folder.
3. v1 files (no metadata): name = file name without `.seal`, or `<name>.decrypted` if it doesn't end in `.seal`.
4. Seal decrypts into a temp file or folder; only after full authentication is it moved to the final path.
5. **Move the encrypted file to the Trash** (opt-in: Decrypt-mode checkbox, `--trash-encrypted`): `trash.snapshot()` the `.seal` file before decrypting; after a successful decrypt (which already authenticated everything, so no second check), `trash.trash_encrypted()` checks the result exists and the `.seal` file is unchanged, then moves it to the Trash. Only encrypted data ends up in the Trash, so there is no confirmation dialog; the checkbox is off by default, never saved, and resets after each success and when another input is chosen. If it can't be moved, decryption still counts as done ("…but the encrypted file was kept: <reason>."; CLI exit code `4`). Never happens after a failed or cancelled decrypt.

### 5.3. Output path rules
*   Encrypt: the output must not be the input, must not be a folder, its folder must exist, and it must not be inside the folder being encrypted. If it already exists, ask with `messagebox.askyesno` **on the main thread before starting the worker** (unless the user just chose it in the native "Save as" dialog, which asks itself).
*   Encrypting a file that already looks like a Seal file: ask "This file already appears to be encrypted with Seal. Encrypt it again?"
*   Decrypt (GUI): never overwrites; numbers the name instead. Decrypt (CLI): see §5.2.
*   Keyfile (encrypt): must not be the input, the output, or inside the folder being encrypted.

### 5.3a. Other operations (command line)
*   `seal verify FILE`: checks the password and authenticates every chunk without writing anything. Exit 0 if intact, 3 otherwise.
*   `seal rekey FILE [-o OUT] [-k OLD] [--new-keyfile K | --remove-keyfile]`: new password (asked twice, or the second line of `--password-stdin`). Replaces FILE in place unless `-o` is given. Keeps the existing keyfile unless told otherwise.
*   `seal encrypt PATH --trash-original`: see §5.1 step 7. `seal decrypt FILE --trash-encrypted`: see §5.2 step 5. Exit code `4` if the operation worked but its input was kept.
*   `seal info FILE`: format version, KDF and settings, whether a keyfile is needed, whether the name is stored. No password.

### 5.4. Atomic write procedure
1. Files: `tempfile.NamedTemporaryFile(dir=output.parent, prefix=".seal-", suffix=".tmp", delete=False)`; write, `flush()`, `os.fsync()`, then `os.replace(temp, output)`.
2. Folders: `tempfile.mkdtemp(dir=output.parent, prefix=".seal-", suffix=".tmp")`; extract into it, then `os.rename(temp, output)` (output must not exist).
3. On *any* exception (including cancel and Ctrl-C): delete the temp file or folder, then re-raise.

## 6. UI/UX Specifications (CustomTkinter)

### 6.1. Window Configuration
*   **Title:** "Seal"
*   **Minimum size:** 570x660 (fits every mode; a test checks it). Default 580x680, or the remembered size.
*   **Theme:** Follow the system theme: `ctk.set_appearance_mode("system")`.

### 6.2. Layout (top to bottom, using `grid`)
1.  **Header:** Title "Seal", subtitle "Secure File Encryption".
2.  **Mode selector:** `CTkSegmentedButton` with "Encrypt" / "Decrypt" / "Verify" / "Change Password". Switching mode clears the status, updates labels and the button, shows/hides the widgets each mode uses and re-suggests the output.
    *   **Verify:** input (`.seal`), Keyfile, Password. No output row. Calls `verify_file`; success: 'The password is correct and the file is intact. It contains the file "report.pdf".' Nothing is written.
    *   **Change Password:** input (`.seal`), "Current keyfile", "Current password", "New password", "Confirm new password" (the strength label rates the new one). No output row: the file is replaced in place by `rekey_file`, only after full verification. Keyfile afterwards: "Keep the current keyfile" (shown only if the file has one, ticked by default; while ticked the next row is disabled), else "New keyfile" (Choose…/Clear; empty means password only). The message says whether it still needs the same keyfile, a new one, or none.
    *   Choosing a Seal file while in Verify or Change Password stays in that mode; otherwise Seal files switch to Decrypt and anything else to Encrypt.
3.  **Input:** read-only `CTkEntry` + "File…" (`askopenfilename`) and "Folder…" (`askdirectory`) buttons. A tip below mentions drag and drop (only if tkdnd loaded).
4.  **Output:** label "Save as" (encrypt: a `.seal` file, "Change…" opens `asksaveasfilename`) or "Save to" (decrypt: a folder, "Change…" opens `askdirectory`).
5.  **Options:**
    *   "Keyfile": read-only entry + "Choose…" and "Clear". In Encrypt mode a hint explains it is optional and must be kept.
    *   "Hide the file name (save under a random name)" checkbox, Encrypt mode only; toggling it re-suggests the output.
    *   "Move the original to the Trash after encrypting" checkbox ("Recycle Bin" on Windows), Encrypt mode only; see §5.1 step 7.
    *   "Move the encrypted file to the Trash after decrypting" checkbox, Decrypt mode only (same row); see §5.2 step 5.
6.  **Password section:**
    *   "Password" `CTkEntry` (`show="•"`) with a "Show"/"Hide" button that toggles masking of both password fields (reset to hidden after each success).
    *   "Confirm password" `CTkEntry` (`show="•"`), Encrypt mode only.
    *   In Encrypt mode: a strength label ("Strength: Weak/Fair/Strong", plus "(only n characters)" under 10, from `seal.strength`) and a hint: "A passphrase of several words is best. Under 10 characters is easy to guess."
7.  **Action area:**
    *   Primary `CTkButton`, "Encrypt" or "Decrypt". Disabled until an input, output and password (and confirmation in Encrypt mode) are filled. While an operation runs it becomes "Cancel" (then "Cancelling…").
    *   `CTkProgressBar`: indeterminate during key derivation, then determinate (bytes processed / total). Hidden when idle.
8.  **Status label:** success (green), info (normal color) or error (red) messages, wrapped.
9.  **Reveal button:** after a success, "Show in Finder" / "Show in Explorer" / "Open folder" (per OS) reveals the result. Hidden again when the mode, input or operation changes.

Choosing an input (buttons, drag and drop, a path on the command line, or macOS "Open With"/double-click) switches the mode automatically: Decrypt for Seal files (by content), Encrypt for anything else, including folders. If the chosen Seal file needs a keyfile, the status says so.

### 6.2a. Remembered preferences
`seal/settings.py` stores a small JSON file (macOS `~/Library/Application Support/Seal/`, Windows `%APPDATA%\Seal\`, Linux `$XDG_CONFIG_HOME/seal/`; `SEAL_CONFIG_DIR` overrides): the "Hide the file name" choice, the folder the last input was chosen from (where File…/Folder… dialogs open), and the window size (never smaller than the minimum; the position is left to the OS). Never passwords, keyfile paths or file names. A missing or malformed file means defaults; a failed save is ignored.

### 6.3. Busy state
While an operation runs, disable **all** inputs: mode selector, File/Folder/Change buttons, keyfile buttons, the hide-name checkbox, password fields and the Show/Hide button. The action button stays enabled as "Cancel". Drops and "Open With" requests are refused with a message. Re-enable everything when the operation finishes (success, failure or cancel).

## 7. Architecture & Code Structure

The project uses the standard `src/` layout. Dependencies point one way: `cli` → `gui` (only when opening the app) and `cli`/`gui` → `crypto`/`paths`/`strength`/`platform`; `crypto` imports nothing from Seal's UI, so it can be tested without a display and reused by the command-line tool.

```
seal/
├── pyproject.toml          # metadata, dependencies, `seal`/`seal-gui` commands, pytest/ruff/mypy config
├── README.md
├── CHANGELOG.md
├── LICENSE                 # MIT
├── docs/
│   ├── README.md           # index of the docs
│   ├── user-guide.md       # using the app and the command line
│   ├── security.md         # what Seal protects and doesn't, how it works
│   ├── development.md      # code layout, safety rules, tests, common changes
│   ├── building.md         # building the app, signing, release checklist
│   └── spec.md             # this document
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
│   ├── crypto/             # no UI imports anywhere in this package
│   │   ├── __init__.py     # the public API (re-exported from api.py, errors.py, format.py)
│   │   ├── api.py          # encrypt_file, decrypt_file, read_info, shared input checks
│   │   ├── errors.py       # exceptions with user-safe messages
│   │   ├── kdf.py          # password (+ keyfile) -> key: Argon2id, scrypt; parameter limits
│   │   ├── format.py       # headers (v1, v2), metadata block, safe names
│   │   ├── stream.py       # chunked AES-GCM file objects, atomic file/folder output
│   │   └── archive.py      # folders as streamed tar archives
│   ├── paths.py            # output naming: .seal names, random names, numbered names
│   ├── strength.py         # password strength estimate
│   ├── settings.py         # the app's remembered preferences (JSON)
│   ├── platform.py         # OS-specific code (reveal in Finder/Explorer, move to Trash)
│   ├── trash.py            # check-then-trash sequence for the original
│   ├── assets/             # icon.png, icon.ico (window icon)
│   └── gui/
│       ├── __init__.py
│       ├── app.py          # SealApp: widgets and wiring only (incl. drag and drop, macOS open-file)
│       └── logic.py        # Mode enum, mode detection, input validation, dropped-file rules
└── tests/
    ├── conftest.py         # cheapest KDF settings for new files; a private preferences folder
    ├── fixtures/           # v1 sample files that must keep decrypting
    ├── test_crypto.py
    ├── test_strength.py
    ├── test_cli.py
    └── test_gui_logic.py
```

Rules for keeping it maintainable:
*   Anything that can be decided without a window goes in `gui/logic.py` (or a non-GUI module) and gets a test. `app.py` only reads widgets, calls those functions and shows the results.
*   OS-specific code goes in `platform.py`, never inline in the GUI.
*   Input rules live once, in `crypto.check_encrypt_paths` / `check_decrypt_input` / `check_keyfile` / `check_new_password`; the GUI calls them through `gui.logic.validate_job`, the CLI directly.
*   Inside `crypto/`, dependencies point one way: `api` → `archive`/`stream`/`format`/`kdf` → `errors`. Other code imports from `seal.crypto` only, never from its modules (tests excepted).
*   A new file format version gets new fixtures in `tests/fixtures/`, and existing fixtures are never regenerated.
*   `ruff check`, `ruff format --check`, `mypy` and `pytest` must all pass before merging.

### 7.1. `seal/crypto/` (backend)
Public API (`from seal import crypto`):
```python
class SealError(Exception): ...                 # base class; message is user-safe
class NotASealFileError(SealError): ...
class UnsupportedVersionError(SealError): ...
class InvalidHeaderError(SealError): ...
class AuthenticationError(SealError): ...       # wrong password/keyfile, tampered, truncated
class WeakPasswordError(SealError): ...         # empty password when encrypting
class KeyfileError(SealError): ...              # keyfile missing, unreadable, empty or required
class CancelledError(SealError): ...            # cancelled; nothing was written

class Kind(Enum): FILE, FOLDER
@dataclass class Metadata: kind: Kind; name: str
@dataclass class FileInfo: version: int; needs_keyfile: bool; kdf_name: str
                          kdf_settings: str; name_stored: bool
@dataclass class Result: path: Path; kind: Kind; skipped: int = 0

ProgressCallback = Callable[[int, int], None]   # (bytes_done, bytes_total)
OutputChooser = Callable[[Metadata], Path]      # picks the output once the name is known

def is_seal_file(path: Path) -> bool: ...
def read_info(path: Path) -> FileInfo: ...                        # header only, no password
def check_new_password(password: str) -> None: ...
def check_encrypt_paths(in_path: Path, out_path: Path, keyfile: Path | None = None) -> None: ...
def check_decrypt_input(in_path: Path) -> None: ...
def check_keyfile(keyfile: Path | None) -> None: ...
def encrypt_file(in_path: Path, out_path: Path, password: str, *,
                 keyfile: Path | None = None,
                 progress: ProgressCallback | None = None,
                 cancel: threading.Event | None = None) -> Result: ...
def decrypt_file(in_path: Path, output: Path | OutputChooser, password: str, *,
                 keyfile: Path | None = None,
                 progress: ProgressCallback | None = None,
                 cancel: threading.Event | None = None) -> Result: ...
def verify_file(in_path: Path, password: str, *, keyfile=None, progress=None,
                cancel=None) -> Metadata: ...             # authenticate everything, write nothing
def rekey_file(in_path: Path, out_path: Path, password: str, new_password: str, *,
               keyfile=None, new_keyfile=None, progress=None, cancel=None) -> Result: ...
```
*   `in_path` for `encrypt_file` may be a file or a folder.
*   A keyfile may not be the input, the output, or inside the folder being encrypted (it would end up locked inside the file it unlocks).
*   `rekey_file` streams decrypted content straight into a new encryptor (no plaintext on disk). `out_path` may equal `in_path`; the replacement happens only after every old chunk is verified, and after the input is closed (Windows). The result is always v2 with current defaults; `new_keyfile=None` means no keyfile.
*   Before writing, `encrypt_file`, `decrypt_file` and `rekey_file` delete `.seal-*.tmp` items in the output folder that haven't been modified for an hour (left by a crash or power loss; an operation in progress keeps writing, so it is never touched).
*   A failed memory allocation in the KDF becomes a `SealError` saying how much memory is needed.
*   `decrypt_file` calls an `OutputChooser` only after the password is verified and before anything is written, so callers can name the output after the original.
*   `progress(0, total)` is called right after key derivation, then as data is processed.
*   `cancel` is checked before each chunk; when set, the function raises `CancelledError` and the temp output is deleted.
*   Raise only `SealError` subclasses for expected failures; `OSError` is wrapped into a `SealError` with a friendly message that never includes the password.
*   Decryption always uses the parameters from the file header (after validation), never the defaults, so defaults can change without breaking old files.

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
`tests/test_crypto.py` covers the format and operations, `tests/test_cli.py` the command line, `tests/test_settings.py` preferences, `tests/test_strength.py` the strength estimate, `tests/test_gui_logic.py` the GUI decisions (output names, mode detection, `validate_job`), and `tests/test_gui_app.py` the real window, hidden: it selects files, types passwords and clicks, with the real worker thread and `mainloop()` (skipped where Tk can't open a window). Use `tmp_path`. `tests/conftest.py` sets the cheapest allowed KDF settings for new files. Cover:
*   Round-trip for sizes `0`, `1`, `CHUNK_SIZE - 1`, `CHUNK_SIZE`, `CHUNK_SIZE + 1`, `3 * CHUNK_SIZE + 7`; folders (nested, empty folders, empty files, Unicode names).
*   Unicode password round-trip, including NFC vs NFD forms of the same password.
*   Wrong password → `AuthenticationError`, the output chooser is never called, and nothing is written.
*   Flip one byte in the header, the metadata block, the first chunk and the last chunk → each fails.
*   Remove the final chunk; leave only the metadata; append extra bytes; swap two chunks → each fails.
*   Bad magic → `NotASealFileError`; version `3` or unknown flags → `UnsupportedVersionError`; oversized KDF parameters → `InvalidHeaderError` (and the KDF is never called).
*   Names: original name restored after renaming the `.seal` file; equal file sizes for short and long names; unsafe stored names (`../x`, `/etc/passwd`, `a\b`, `..`, empty, NUL) replaced by the fallback.
*   Archives: `..` members rejected with no output and no temp folder left; absolute members end up inside the output; symlinks skipped and counted; truncated archives fail and clean up.
*   Keyfiles: round trip; missing → `KeyfileError`; wrong → `AuthenticationError`; empty or nonexistent keyfiles rejected; ignored for files that don't need one.
*   scrypt fallback when Argon2id is unavailable.
*   v1 fixtures still decrypt to the recorded SHA-256.
*   Existing output file is left unchanged after a failed decrypt; folder outputs must not exist.
*   Empty password → `WeakPasswordError`; a short one encrypts (and the CLI warns).
*   Two encryptions of the same file with the same password produce different ciphertext.
*   Cancelling mid-encrypt, mid-decrypt or mid-folder-decrypt leaves no output and no temp file, and an existing output file unchanged.

## 10. Step-by-Step Execution Guide for the AI
1.  **Setup:** `pip install -e ".[dev]"`.
2.  **`src/seal/crypto/`:** errors, KDFs with parameter validation, header and metadata format, chunked streams with atomic output, folder archives, then the public API in `api.py`.
3.  **`tests/test_crypto.py`:** all tests in §9. They must pass.
4.  **`src/seal/gui/`:** `logic.py` (pure, tested) and `app.py` (`SealApp` UI per §6, validation per §8, worker thread and `after()` callbacks per §7.3).
5.  **Entry points:** `src/seal/__main__.py`, the `seal` command in `pyproject.toml`, and `packaging/launcher.py` for PyInstaller.
6.  **`README.md`:** what Seal does, install/run, the file format summary, and what happens to originals (kept unless moved to the Trash; not secure deletion).

## 11. Final Output Requirements
*   Provide every file from §7 in full. No placeholders, no `TODO`s, no "left as an exercise".
*   Comment the *why*, especially: why GCM and AAD, why the counter + final flag in the nonce, why decrypt writes to a temp file first, why header values are validated before the KDF, and why UI updates go through `after()`.
*   Use type hints throughout.
*   End with PyInstaller instructions, e.g.:
    ```
    pyinstaller --noconfirm packaging/seal.spec
    ```
    and note that macOS builds need code signing/notarization to open without Gatekeeper warnings, and Windows builds may trigger SmartScreen until signed.
