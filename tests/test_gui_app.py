"""The real window, hidden, driven like a user would: select, type, click.

Skipped where Tk can't open a window (no Tk, or a headless machine).
Background work runs on the app's real worker thread; the tests pump the Tk
event loop until it reports back.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from seal import crypto, trash
from seal.gui.logic import Mode

tk = pytest.importorskip("tkinter")
app_module = pytest.importorskip("seal.gui.app")

PASSWORD = "correct horse battery"
NEW_PASSWORD = "a different passphrase"


@pytest.fixture
def app(monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    try:
        window = app_module.SealApp()
    except tk.TclError as exc:
        pytest.skip(f"no display: {exc}")
    window.withdraw()
    # Dialogs would block a test; each test says how they'd be answered.
    monkeypatch.setattr(
        app_module.messagebox, "askyesno", lambda *a, **k: pytest.fail("unexpected dialog")
    )
    window.update()
    yield window
    window.destroy()


def type_into(app: Any, entry: Any, text: str) -> None:
    entry.delete(0, "end")
    entry.insert(0, text)
    app._on_password_typed()  # what <KeyRelease> does


def choose_mode(app: Any, mode: Mode) -> None:
    app.mode_selector.set(mode.label)
    app._set_mode(mode)


def wait_until_idle(app: Any, timeout: float = 30) -> None:
    """Run the real Tk main loop until the operation has finished.

    The worker thread reports back with after(), which Tkinter only accepts
    while the main thread is inside mainloop(), as it is in the real app;
    update() is not enough.
    """
    deadline = time.monotonic() + timeout
    timed_out = False

    def check() -> None:
        nonlocal timed_out
        if not app.busy:
            app.quit()
        elif time.monotonic() > deadline:
            timed_out = True
            app.cancel_event.set()
            app.quit()
        else:
            app.after(10, check)

    app.after(10, check)
    app.mainloop()
    assert not timed_out, "operation did not finish"
    app.update()


def click(app: Any) -> None:
    """Click the action button and wait until the operation has finished."""
    assert app.action_button.cget("state") == "normal", app.status_label.cget("text")
    app._on_action()
    wait_until_idle(app)


def status(app: Any) -> str:
    return str(app.status_label.cget("text"))


def visible(widget: Any) -> bool:
    return bool(widget.winfo_manager())


@pytest.fixture
def doc(tmp_path: Path) -> Path:
    f = tmp_path / "report.pdf"
    f.write_bytes(b"quarterly numbers" * 5000)
    return f


@pytest.fixture
def sealed(doc: Path) -> Path:
    enc = doc.with_name("report.pdf.seal")
    crypto.encrypt_file(doc, enc, PASSWORD)
    return enc


def test_widgets_follow_the_mode(app: Any) -> None:
    assert app.mode is Mode.ENCRYPT
    assert visible(app.confirm_entry) and visible(app.hide_name_check)
    assert not visible(app.new_password_entry) and not visible(app.new_keyfile_entry)

    choose_mode(app, Mode.DECRYPT)
    assert visible(app.output_entry) and not visible(app.confirm_entry)
    assert app.output_label.cget("text") == "Save to"

    choose_mode(app, Mode.VERIFY)
    assert not visible(app.output_entry) and not visible(app.confirm_entry)
    assert app.action_button.cget("text") == "Verify"

    choose_mode(app, Mode.REKEY)
    assert not visible(app.output_entry)
    assert visible(app.new_password_entry) and visible(app.confirm_entry)
    assert visible(app.new_keyfile_entry)
    assert not visible(app.keep_keyfile_check)  # nothing selected that has a keyfile
    assert app.keyfile_label.cget("text") == "Current keyfile"
    assert app.action_button.cget("text") == "Change Password"


def test_encrypt_then_decrypt(app: Any, doc: Path, tmp_path: Path) -> None:
    app._select_input(doc)
    type_into(app, app.password_entry, PASSWORD)
    type_into(app, app.confirm_entry, PASSWORD)
    click(app)
    enc = tmp_path / "report.pdf.seal"
    assert crypto.is_seal_file(enc), status(app)
    assert "The original file was not deleted" in status(app)
    assert app.password_entry.get() == ""  # cleared after success

    app._select_input(enc)
    assert app.mode is Mode.DECRYPT
    type_into(app, app.password_entry, PASSWORD)
    click(app)
    restored = tmp_path / "report (1).pdf"  # never overwrites the original
    assert restored.read_bytes() == doc.read_bytes(), status(app)


def test_selecting_a_seal_file_keeps_verify_mode(app: Any, sealed: Path) -> None:
    choose_mode(app, Mode.VERIFY)
    app._select_input(sealed)
    assert app.mode is Mode.VERIFY


def test_verify(app: Any, sealed: Path, tmp_path: Path) -> None:
    choose_mode(app, Mode.VERIFY)
    app._select_input(sealed)
    before = sorted(tmp_path.iterdir())
    type_into(app, app.password_entry, "wrong password")
    click(app)
    assert "Wrong password" in status(app)
    type_into(app, app.password_entry, PASSWORD)
    click(app)
    assert status(app) == (
        'The password is correct and the file is intact. It contains the file "report.pdf".'
    )
    assert sorted(tmp_path.iterdir()) == before
    assert not visible(app.reveal_button)


def test_change_password(app: Any, sealed: Path) -> None:
    choose_mode(app, Mode.REKEY)
    app._select_input(sealed)
    assert app.mode is Mode.REKEY
    type_into(app, app.password_entry, PASSWORD)
    type_into(app, app.new_password_entry, NEW_PASSWORD)
    assert app.action_button.cget("state") == "disabled"  # not confirmed yet
    assert app.strength_label.cget("text").startswith("Strength:")  # rates the new one
    type_into(app, app.confirm_entry, NEW_PASSWORD)
    click(app)
    assert status(app).startswith("Password changed for report.pdf.seal."), status(app)
    assert crypto.verify_file(sealed, NEW_PASSWORD).name == "report.pdf"
    with pytest.raises(crypto.AuthenticationError):
        crypto.verify_file(sealed, PASSWORD)
    assert app.new_password_entry.get() == "" and app.confirm_entry.get() == ""


def test_change_password_mismatch_is_reported(app: Any, sealed: Path) -> None:
    choose_mode(app, Mode.REKEY)
    app._select_input(sealed)
    type_into(app, app.password_entry, PASSWORD)
    type_into(app, app.new_password_entry, NEW_PASSWORD)
    type_into(app, app.confirm_entry, NEW_PASSWORD + "x")
    app._on_action()
    assert status(app) == "The new passwords do not match."
    assert not app.busy


def test_change_password_keyfile_options(app: Any, doc: Path, tmp_path: Path) -> None:
    key = tmp_path / "key.jpg"
    key.write_bytes(b"jpeg bytes")
    enc = tmp_path / "k.seal"
    crypto.encrypt_file(doc, enc, PASSWORD, keyfile=key)

    choose_mode(app, Mode.REKEY)
    app.keyfile, _ = key, app.keyfile_var.set(str(key))
    app._select_input(enc)
    assert visible(app.keep_keyfile_check) and app.keep_keyfile_var.get()
    assert app.new_keyfile_button.cget("state") == "disabled"

    # Keep the keyfile (default).
    type_into(app, app.password_entry, PASSWORD)
    type_into(app, app.new_password_entry, NEW_PASSWORD)
    type_into(app, app.confirm_entry, NEW_PASSWORD)
    click(app)
    assert "It still needs the same keyfile." in status(app), status(app)
    assert crypto.read_info(enc).needs_keyfile

    # Untick "keep" and leave "New keyfile" empty: no keyfile any more.
    app.keep_keyfile_check.toggle()
    assert app.new_keyfile_button.cget("state") == "normal"
    type_into(app, app.password_entry, NEW_PASSWORD)
    type_into(app, app.new_password_entry, PASSWORD)
    type_into(app, app.confirm_entry, PASSWORD)
    click(app)
    assert "It no longer needs a keyfile." in status(app), status(app)
    assert not crypto.read_info(enc).needs_keyfile
    assert not visible(app.keep_keyfile_check)  # nothing to keep now
    assert crypto.verify_file(enc, PASSWORD).name == "report.pdf"


def test_encrypt_and_move_original_to_trash(
    app: Any, doc: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    moved: list[Path] = []
    monkeypatch.setattr(trash, "move_to_trash", moved.append)
    asked: list[str] = []

    def yes(title: str, *args: object, **kwargs: object) -> bool:
        asked.append(title)
        return True

    monkeypatch.setattr(app_module.messagebox, "askyesno", yes)
    app._select_input(doc)
    app.trash_check.select()
    type_into(app, app.password_entry, PASSWORD)
    type_into(app, app.confirm_entry, PASSWORD)
    click(app)
    assert asked == ["Move the original to the Trash?"]
    assert moved == [doc]
    assert "was moved to the Trash" in status(app), status(app)
    assert not app.trash_var.get()  # never stays ticked


def test_declining_the_trash_question_does_nothing(
    app: Any, doc: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(app_module.messagebox, "askyesno", lambda *a, **k: False)
    app._select_input(doc)
    app.trash_check.select()
    type_into(app, app.password_entry, PASSWORD)
    type_into(app, app.confirm_entry, PASSWORD)
    app._on_action()
    assert not app.busy
    assert not doc.with_name("report.pdf.seal").exists()


def test_cancel_during_verify(app: Any, tmp_path: Path) -> None:
    big = tmp_path / "big.bin"
    big.write_bytes(b"x" * (8 * 1024 * 1024))
    enc = tmp_path / "big.seal"
    crypto.encrypt_file(big, enc, PASSWORD)
    choose_mode(app, Mode.VERIFY)
    app._select_input(enc)
    type_into(app, app.password_entry, PASSWORD)
    app._on_action()
    app._request_cancel()  # before the first chunk
    wait_until_idle(app)
    assert status(app) == crypto.errors.CANCELLED_MESSAGE


def test_every_mode_fits_the_minimum_window(app: Any) -> None:
    for mode in Mode:
        choose_mode(app, mode)
        if mode is Mode.REKEY:
            app.input_needs_keyfile = True  # the tallest layout
            app._update_new_keyfile_state()
        app.reveal_button.grid()
        app._set_status("A status message long enough to wrap onto a second line of text.")
        app.update_idletasks()
        assert app.winfo_reqwidth() <= app_module.MIN_SIZE[0], mode
        assert app.winfo_reqheight() <= app_module.MIN_SIZE[1], mode


def test_decrypt_and_move_encrypted_file_to_trash(
    app: Any, sealed: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    moved: list[Path] = []
    monkeypatch.setattr(trash, "move_to_trash", moved.append)
    app._select_input(sealed)
    assert visible(app.trash_encrypted_check) and not visible(app.trash_check)
    assert not app.trash_encrypted_var.get()  # off by default
    app.trash_encrypted_check.select()
    type_into(app, app.password_entry, PASSWORD)
    click(app)  # no confirmation dialog for this one (the fixture fails on dialogs)
    assert moved == [sealed]
    assert "The encrypted file was moved to the Trash." in status(app), status(app)
    assert (tmp_path / "report (1).pdf").exists()
    assert not app.trash_encrypted_var.get()


def test_wrong_password_never_trashes(
    app: Any, sealed: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    moved: list[Path] = []
    monkeypatch.setattr(trash, "move_to_trash", moved.append)
    app._select_input(sealed)
    app.trash_encrypted_check.select()
    type_into(app, app.password_entry, "wrong password")
    click(app)
    assert "Wrong password" in status(app)
    assert moved == []
