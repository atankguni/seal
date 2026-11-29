# Developing Seal

How the code is organized, how to run and write tests, and the rules that keep Seal safe to change. For building the app, see [building.md](building.md); for the file format and requirements, [spec.md](spec.md).

## Setup

```sh
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/seal            # the app (needs Tk, see building.md)
.venv/bin/seal --help     # the command line (no Tk needed)
```

All four checks must pass before a change is done:

```sh
.venv/bin/ruff check .            # lint
.venv/bin/ruff format --check .   # formatting (run without --check to fix)
.venv/bin/mypy                    # strict type checking of src/ and tests/
.venv/bin/pytest                  # about 5 seconds
```

## How the code is organized

```
src/seal/
├── crypto/          the .seal format and operations; no UI code
│   ├── errors.py    exceptions with user-safe messages
│   ├── kdf.py       password (+ keyfile) -> key: Argon2id, scrypt, parameter limits
│   ├── format.py    headers (v1, v2), the metadata block, safe names
│   ├── stream.py    chunked AES-GCM file objects, atomic output, stale temp cleanup
│   ├── archive.py   folders as streamed tar archives
│   └── api.py       encrypt_file, decrypt_file, verify_file, rekey_file, read_info, checks
├── cli.py           `seal` command; opens the app when given no command
├── gui/
│   ├── logic.py     decisions the window makes, as plain functions (tested without Tk)
│   └── app.py       the CustomTkinter window: widgets and wiring
├── trash.py         check-then-trash sequences for originals and .seal files
├── platform.py      OS-specific code: reveal in Finder/Explorer, move to Trash
├── settings.py      remembered app preferences
├── strength.py      password strength estimate and warnings
├── paths.py         output naming (.seal names, random names, numbered names)
└── _typing.py       assert_never (for exhaustive matches on Python 3.10)
typings/             type stubs for CustomTkinter and tkinterdnd2
```

Dependencies point one way:

- `cli` and `gui` use everything else; nothing imports them (the CLI imports the GUI only when opening the app, so the CLI works without Tk).
- `crypto` imports nothing from Seal outside itself except `paths`. Inside it: `api` → `archive` / `stream` / `format` / `kdf` → `errors`.
- Other code imports from `seal.crypto` (the package), never from its modules. Tests may reach inside.
- OS-specific code lives in `platform.py`, never inline.

## Static typing

Seal is checked by mypy in strict mode, with extra checks turned on in `pyproject.toml` (unreachable code, exhaustive `match`, `# type: ignore` must name its error code, and more). The aim is that mypy, not a user, finds the mistake when something changes. Rules:

- **No `Any` outside library boundaries.** Values from untyped sources are read as `object` and narrowed with `isinstance` before use: argparse results (`cli._typed_args` turns the `Namespace` into one frozen dataclass per command), JSON (`format._json_object`, `settings.load`) and ctypes (the typed `send_*` helpers in `platform._mac_trash`). Check with `mypy --disallow-any-expr src`; what remains is in the standard library's own hints (ctypes, `getattr`, `functools.cache`).
- **Fixed sets of values are enums or `Literal`s, never bare strings:** `Mode`, `gui.app.Status`, `WidgetState`, `crypto.Kind`.
- **Every `match` on an enum ends with `case _: assert_never(value)`** (from `seal._typing`; Python 3.10 lacks `typing.assert_never`). Adding a member, say a new `Mode`, then makes mypy list every place that needs a decision for it.
- **Results are dataclasses, not tuples:** the worker returns an `Outcome`, operations a `crypto.Result`.
- **Binary headers are read with `crypto._binary.Reader`** (`u8`, `u16`, `u32`, `take`), which returns typed values, instead of `struct.unpack`.
- **Cross-thread calls are type-checked:** `SealApp._schedule(callback, *args)` uses `ParamSpec`, so the arguments must fit `callback`'s signature.

### Stubs for untyped libraries

CustomTkinter and tkinterdnd2 ship no type hints, so `typings/` holds stubs for just the parts Seal uses (mypy finds them through `mypy_path`). Widget options are keyword-only and listed exactly, so a misspelled option or a wrong value is a mypy error. When the app needs a widget, method or option that isn't there yet, add it to the stub, copying the name and type from the library's own signature (for example `inspect.signature(customtkinter.CTkButton.__init__)`), and recheck the stubs after upgrading either library.

## Rules that keep Seal safe

These are the ones easy to break by accident. The full list is in [spec.md](spec.md) §3.

- **Never write unverified plaintext to its final path.** Output goes through `stream.atomic_file` / `atomic_dir`, and the reader's `verify_complete()` must run inside that block, before it's renamed into place.
- **Validate untrusted header values before expensive work.** Anything read from a file (KDF settings, sizes, flags) is checked against fixed limits in `kdf.py` / `format.py` first.
- **Never include the password, keyfile contents or key in a message, log or exception.** Errors shown to users come from `SealError` messages written for that purpose; unexpected exceptions are shown by type name only.
- **Never regenerate the files in `tests/fixtures/`.** They were made by Seal 1.0 and prove old files still open.
- **The GUI's worker thread never touches widgets.** It hands results to the main thread with `self._schedule(...)` (`after()`); only the main thread changes the UI. Dialogs (`messagebox`) run on the main thread before the worker starts.
- **Dangerous options are opt-in and never remembered:** the Trash checkboxes reset after each operation and when another input is chosen.
- **Keep the CLI and app in agreement:** input checks live once in `seal.crypto` (`check_*` functions); the app calls them through `gui.logic.validate_job`.

## Tests

| File | Covers |
|---|---|
| `test_crypto.py` | Round trips, tampering, truncation, headers, names, folders, keyfiles, cancel, verify, rekey, v1 fixtures |
| `test_cli.py` | Every command and option, exit codes |
| `test_gui_logic.py` | The window's decisions: modes, suggested outputs, validation, messages |
| `test_gui_app.py` | The real window, hidden: selecting, typing, clicking through every mode |
| `test_trash.py` | Check-then-trash sequences (the real Trash is never used) |
| `test_settings.py`, `test_strength.py` | Preferences, password strength |

`conftest.py` makes tests fast and isolated: new files use the cheapest allowed key-derivation settings, and preferences go to a temporary folder. Decryption always uses the settings stored in the file, so this doesn't weaken what's tested.

### Testing the window

`test_gui_app.py` creates the real `SealApp`, hides it, and drives it like a user: `_select_input(path)`, typing into entries, then `click(app)`. It's skipped where Tk can't open a window (no Tk, or a headless machine without a display).

Two things to know when adding GUI tests:

- **Run the real main loop while waiting.** The worker thread reports back with `after()`, which Tkinter only accepts while the main thread is inside `mainloop()`. Pumping with `update()` silently drops the result and the test hangs. Use the `wait_until_idle()` / `click()` helpers.
- **Dialogs would block the test.** The `app` fixture makes any unexpected `messagebox.askyesno` fail the test; a test that expects a dialog replaces it with a function that answers.

Not covered automatically: drag and drop, the native file dialogs, and macOS "Open With" / double-click. Try those by hand after changing them.

## Common changes

### Adding an option to the app

1. Put the decision logic in `gui/logic.py` (a function or a `Mode` property) and test it in `test_gui_logic.py`.
2. Add the widget in `app.py` `_build_ui()`, show or hide it per mode in `_set_mode()`, and add it to the widget list in `_set_busy()`.
3. Read its value in `_validate()` into the `Job`, and use it in the worker.
4. Add a `test_gui_app.py` test, and check `test_every_mode_fits_the_minimum_window` still passes (raise `MIN_SIZE` if not).

### Adding a command-line option

Add it in `cli._build_parser()`, handle it in the command's function, and test the option and its exit code in `test_cli.py`. Keep the password out of arguments.

### Changing the file format

Existing files must keep opening.

1. In `format.py`, add the new version (for example `VERSION_3`) and point `CURRENT_VERSION` at it. New files use only the newest version; `read_header` keeps reading every old one.
2. Generate new fixtures with the *new* code into `tests/fixtures/` and add tests that decrypt them. Don't touch the existing fixtures.
3. Update [spec.md](spec.md) §4 and [security.md](security.md).
4. Mention it in `CHANGELOG.md`: older Seal versions can't open the new files.

Changing the *defaults* (for example stronger Argon2id settings) doesn't need a new version: settings are stored in each file.
