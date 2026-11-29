"""Seal desktop UI (CustomTkinter).

All crypto work happens in seal.crypto on a background thread. Tkinter is not
thread-safe, so the worker never touches widgets: it hands results back to the
main thread with self.after(0, ...), and only the main thread updates the UI.
"""

from __future__ import annotations

import contextlib
import sys
import threading
import tkinter as tk
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import Enum
from importlib import resources
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Literal, ParamSpec

import customtkinter as ctk
from tkinterdnd2 import COPY, DND_FILES, TkinterDnD

from seal import crypto, settings, strength, trash
from seal._typing import assert_never
from seal.gui.logic import (
    Mode,
    decrypt_destination,
    describe_kept,
    describe_rekeyed,
    describe_result,
    describe_verified,
    initial_file_from_argv,
    mode_for_file,
    needs_keyfile,
    new_keyfile_for_rekey,
    pick_dropped_path,
    suggest_output,
    trash_confirmation,
    validate_job,
)
from seal.platform import return_freed_memory, reveal_in_file_manager, reveal_label, trash_name

P = ParamSpec("P")

WidgetState = Literal["normal", "disabled"]
PAD_X = 24  # horizontal margin of every section

MIN_SIZE = (570, 660)  # fits every mode, including Change Password with a keyfile
DEFAULT_SIZE = (580, 680)
# CustomTkinter polls forever in the background: whether the system switched
# between light and dark mode (every 30 ms by default) and whether the screen
# scaling changed (every 100 ms). Once a second is plenty for both, and cuts
# the app's idle CPU use about sevenfold.
BACKGROUND_CHECK_MS = 1000

ERROR_COLOR = ("#c0392b", "#ff6b6b")
SUCCESS_COLOR = ("#1e8449", "#58d68d")
STRENGTH_COLORS = {
    strength.WEAK: ERROR_COLOR,
    strength.FAIR: ("#b9770e", "#f5b041"),
    strength.STRONG: SUCCESS_COLOR,
}


class Status(Enum):
    """How the status line is shown."""

    NORMAL = "normal"  # information, or cancelled
    SUCCESS = "success"
    ERROR = "error"


@dataclass(frozen=True)
class Outcome:
    """What a finished operation reports to the main thread."""

    succeeded: bool  # False: it failed or was cancelled, and nothing changed
    message: str
    status: Status
    path: Path | None = None  # what "Show in Finder" reveals, if anything

    @classmethod
    def success(cls, message: str, path: Path | None, status: Status = Status.SUCCESS) -> Outcome:
        return cls(True, message, status, path)

    @classmethod
    def failure(cls, message: str, status: Status = Status.ERROR) -> Outcome:
        return cls(False, message, status)


@dataclass(frozen=True)
class Job:
    """Everything the worker needs, read from the widgets on the main thread."""

    mode: Mode
    in_path: Path
    out_path: Path
    password: str
    keyfile: Path | None
    new_password: str = ""  # Change Password
    new_keyfile: Path | None = None  # Change Password: keyfile afterwards (None: none)
    trash_input: bool = False  # the original (Encrypt) or the .seal file (Decrypt)


class SealApp(ctk.CTk, TkinterDnD.DnDWrapper):
    # DnDWrapper adds drop_target_register/dnd_bind to the window itself
    # (tkinterdnd2 only adds them to child widgets automatically).

    def __init__(self, initial_file: Path | None = None) -> None:
        super().__init__()
        self.title("Seal")
        self.prefs = settings.load()
        self.minsize(*MIN_SIZE)
        width, height = self.prefs.size(MIN_SIZE) or DEFAULT_SIZE
        self.geometry(f"{width}x{height}")

        self.mode = Mode.ENCRYPT
        self.busy = False
        self.closing = False
        self.passwords_visible = False
        self.progress_determinate = False
        self.worker: threading.Thread | None = None
        self.cancel_event = threading.Event()
        self.last_output: Path | None = None
        self.keyfile: Path | None = None
        self.new_keyfile: Path | None = None  # Change Password
        self.input_needs_keyfile = False
        # Output path the user already confirmed in the native "Save as" dialog,
        # so we don't ask a second time about overwriting it.
        self.dialog_confirmed_output: Path | None = None

        self.input_var = tk.StringVar()
        self.output_var = tk.StringVar()
        self.keyfile_var = tk.StringVar()
        self.new_keyfile_var = tk.StringVar()
        self.keep_keyfile_var = tk.BooleanVar(value=True)
        self.hide_name_var = tk.BooleanVar(value=self.prefs.hide_name)
        # Deliberately not remembered: moving files away should never happen
        # because of a choice made in an earlier session.
        self.trash_var = tk.BooleanVar(value=False)
        self.trash_encrypted_var = tk.BooleanVar(value=False)
        for var in (self.input_var, self.output_var):
            var.trace_add("write", lambda *_: self._update_action_state())

        self._build_ui()
        self._set_mode(Mode.ENCRYPT)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._set_window_icon()
        if self._enable_drag_and_drop():
            self.drop_hint.grid()
        if sys.platform == "darwin":
            # Double-clicking a .seal file (or "Open With" in Finder) sends an
            # Apple Event instead of a command-line argument.
            self.createcommand("::tk::mac::OpenDocument", self._on_open_document)
        if initial_file is not None:
            self._select_input(initial_file)

    # ------------------------------------------------------------------ UI --

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(self, text="Seal", font=ctk.CTkFont(size=28, weight="bold")).grid(
            row=0, column=0, pady=(20, 0), padx=PAD_X
        )
        ctk.CTkLabel(self, text="Secure File Encryption", text_color="gray").grid(
            row=1, column=0, pady=(0, 12), padx=PAD_X
        )

        self.mode_selector = ctk.CTkSegmentedButton(
            self,
            values=[m.label for m in Mode],
            command=lambda label: self._set_mode(Mode.from_label(label)),
        )
        self.mode_selector.set(Mode.ENCRYPT.label)
        self.mode_selector.grid(row=2, column=0, pady=(0, 12), sticky="ew", padx=PAD_X)

        # File pickers ------------------------------------------------------
        files = ctk.CTkFrame(self, fg_color="transparent")
        files.grid(row=3, column=0, sticky="ew", padx=PAD_X)
        files.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(files, text="Input").grid(row=0, column=0, sticky="w", padx=(0, 8))
        self.input_entry = ctk.CTkEntry(files, textvariable=self.input_var, state="readonly")
        self.input_entry.grid(row=0, column=1, sticky="ew", pady=4)
        self.browse_button = ctk.CTkButton(
            files, text="File…", width=70, command=self._browse_input
        )
        self.browse_button.grid(row=0, column=2, padx=(8, 0))
        self.folder_button = ctk.CTkButton(
            files, text="Folder…", width=70, command=self._browse_folder
        )
        self.folder_button.grid(row=0, column=3, padx=(6, 0))

        self.output_label = ctk.CTkLabel(files, text="Save as")
        self.output_label.grid(row=1, column=0, sticky="w", padx=(0, 8))
        self.output_entry = ctk.CTkEntry(files, textvariable=self.output_var, state="readonly")
        self.output_entry.grid(row=1, column=1, sticky="ew", pady=4)
        self.change_button = ctk.CTkButton(
            files, text="Change…", width=146, command=self._choose_output
        )
        self.change_button.grid(row=1, column=2, columnspan=2, padx=(8, 0))

        self.drop_hint = ctk.CTkLabel(
            files,
            text="Tip: you can also drop a file or folder onto this window.",
            text_color="gray",
            font=ctk.CTkFont(size=12),
        )
        self.drop_hint.grid(row=2, column=1, sticky="w")
        self.drop_hint.grid_remove()  # shown only if drag and drop is available

        # Options -----------------------------------------------------------
        options = ctk.CTkFrame(self, fg_color="transparent")
        options.grid(row=4, column=0, sticky="ew", pady=(4, 0), padx=PAD_X)
        options.grid_columnconfigure(1, weight=1)

        self.keyfile_label = ctk.CTkLabel(options, text="Keyfile")
        self.keyfile_label.grid(row=0, column=0, sticky="w", padx=(0, 8))
        self.keyfile_entry = ctk.CTkEntry(options, textvariable=self.keyfile_var, state="readonly")
        self.keyfile_entry.grid(row=0, column=1, sticky="ew", pady=4)
        self.keyfile_button = ctk.CTkButton(
            options, text="Choose…", width=70, command=self._choose_keyfile
        )
        self.keyfile_button.grid(row=0, column=2, padx=(8, 0))
        self.keyfile_clear_button = ctk.CTkButton(
            options,
            text="Clear",
            width=70,
            fg_color="transparent",
            border_width=1,
            text_color=("gray10", "gray90"),
            command=self._clear_keyfile,
        )
        self.keyfile_clear_button.grid(row=0, column=3, padx=(6, 0))
        self.keyfile_hint = ctk.CTkLabel(
            options,
            text="Optional: a file needed in addition to the password. "
            "Keep a copy: without it nothing can be decrypted.",
            text_color="gray",
            font=ctk.CTkFont(size=12),
            wraplength=420,
            justify="left",
        )
        self.keyfile_hint.grid(row=1, column=1, columnspan=3, sticky="w")

        self.hide_name_check = ctk.CTkCheckBox(
            options,
            text="Hide the file name (save under a random name)",
            variable=self.hide_name_var,
            command=self._on_hide_name_toggled,
        )
        self.hide_name_check.grid(row=2, column=0, columnspan=4, sticky="w", pady=(6, 0))
        self.trash_check = ctk.CTkCheckBox(
            options,
            text=f"Move the original to the {trash_name()} after encrypting",
            variable=self.trash_var,
        )
        self.trash_check.grid(row=3, column=0, columnspan=4, sticky="w", pady=(6, 0))
        # Same row: only one of the two is ever shown.
        self.trash_encrypted_check = ctk.CTkCheckBox(
            options,
            text=f"Move the encrypted file to the {trash_name()} after decrypting",
            variable=self.trash_encrypted_var,
        )
        self.trash_encrypted_check.grid(row=3, column=0, columnspan=4, sticky="w", pady=(6, 0))

        # Change Password: what the file needs afterwards.
        self.keep_keyfile_check = ctk.CTkCheckBox(
            options,
            text="Keep the current keyfile",
            variable=self.keep_keyfile_var,
            command=self._update_new_keyfile_state,
        )
        self.keep_keyfile_check.grid(row=4, column=0, columnspan=4, sticky="w", pady=(6, 0))
        self.new_keyfile_label = ctk.CTkLabel(options, text="New keyfile")
        self.new_keyfile_label.grid(row=5, column=0, sticky="w", padx=(0, 8))
        self.new_keyfile_entry = ctk.CTkEntry(
            options, textvariable=self.new_keyfile_var, state="readonly"
        )
        self.new_keyfile_entry.grid(row=5, column=1, sticky="ew", pady=4)
        self.new_keyfile_button = ctk.CTkButton(
            options, text="Choose…", width=70, command=self._choose_new_keyfile
        )
        self.new_keyfile_button.grid(row=5, column=2, padx=(8, 0))
        self.new_keyfile_clear_button = ctk.CTkButton(
            options,
            text="Clear",
            width=70,
            fg_color="transparent",
            border_width=1,
            text_color=("gray10", "gray90"),
            command=self._clear_new_keyfile,
        )
        self.new_keyfile_clear_button.grid(row=5, column=3, padx=(6, 0))
        self.new_keyfile_hint = ctk.CTkLabel(
            options,
            text="Optional. Leave empty if the file should need only the password.",
            text_color="gray",
            font=ctk.CTkFont(size=12),
            wraplength=420,
            justify="left",
        )
        self.new_keyfile_hint.grid(row=6, column=1, columnspan=3, sticky="w")

        # Passwords ---------------------------------------------------------
        pw = ctk.CTkFrame(self, fg_color="transparent")
        pw.grid(row=5, column=0, sticky="ew", pady=(8, 0), padx=PAD_X)
        pw.grid_columnconfigure(0, weight=1)

        # No textvariable on these: CTkEntry disables placeholders when one is
        # set. Instead, re-check state on every key release.
        self.password_entry = ctk.CTkEntry(pw, show="•", placeholder_text="Password")
        self.password_entry.grid(row=0, column=0, sticky="ew", pady=4)
        self.toggle_button = ctk.CTkButton(
            pw,
            text="Show",
            width=60,
            fg_color="transparent",
            border_width=1,
            text_color=("gray10", "gray90"),
            command=self._toggle_password_visibility,
        )
        self.toggle_button.grid(row=0, column=1, padx=(8, 0))

        self.new_password_entry = ctk.CTkEntry(pw, show="•", placeholder_text="New password")
        self.new_password_entry.grid(row=1, column=0, sticky="ew", pady=4)
        self.confirm_entry = ctk.CTkEntry(pw, show="•", placeholder_text="Confirm password")
        self.confirm_entry.grid(row=2, column=0, sticky="ew", pady=4)

        self.strength_label = ctk.CTkLabel(pw, text="", font=ctk.CTkFont(size=12, weight="bold"))
        self.strength_label.grid(row=3, column=0, columnspan=2, sticky="w")
        self.hint_label = ctk.CTkLabel(
            pw,
            text="A passphrase of several words is best. "
            f"Under {strength.RECOMMENDED_LENGTH} characters is easy to guess.",
            text_color="gray",
            font=ctk.CTkFont(size=12),
        )
        self.hint_label.grid(row=4, column=0, columnspan=2, sticky="w")

        for entry in (self.password_entry, self.new_password_entry, self.confirm_entry):
            entry.bind("<KeyRelease>", lambda _e: self._on_password_typed())
            entry.bind("<Return>", lambda _e: self._on_action())

        # Action ------------------------------------------------------------
        self.action_button = ctk.CTkButton(
            self,
            text=Mode.ENCRYPT.label,
            height=38,
            font=ctk.CTkFont(size=15, weight="bold"),
            command=self._on_action,
        )
        self.action_button.grid(row=6, column=0, sticky="ew", pady=(14, 8), padx=PAD_X)

        self.progress = ctk.CTkProgressBar(self, mode="determinate")
        self.progress.set(0)
        self.progress.grid(row=7, column=0, sticky="ew", padx=PAD_X)
        self.progress.grid_remove()

        self.status_label = ctk.CTkLabel(self, text="", wraplength=440, justify="center")
        self.status_label.grid(row=8, column=0, sticky="ew", pady=(8, 4), padx=PAD_X)
        self.default_text_color = self.status_label.cget("text_color")

        self.reveal_button = ctk.CTkButton(
            self,
            text=reveal_label(),
            width=140,
            fg_color="transparent",
            border_width=1,
            text_color=("gray10", "gray90"),
            command=self._reveal_output,
        )
        self.reveal_button.grid(row=9, column=0, pady=(0, 16))
        self.reveal_button.grid_remove()

    # -------------------------------------------------------------- state --

    def _set_mode(self, mode: Mode) -> None:
        self.mode = mode
        self._set_status("")
        self._hide_reveal()
        encrypting = mode is Mode.ENCRYPT
        rekey = mode is Mode.REKEY
        # Encrypt writes one .seal file; decrypt restores into a folder, under
        # the name stored inside the file. Verify writes nothing and Change
        # Password replaces the file itself, so they have no output row.
        self.output_label.configure(text="Save as" if encrypting else "Save to")
        self._show(mode.has_output, self.output_label, self.output_entry, self.change_button)
        self._show(encrypting, self.keyfile_hint, self.hide_name_check, self.trash_check)
        self._show(mode is Mode.DECRYPT, self.trash_encrypted_check)
        self._show(mode.sets_new_password, self.confirm_entry, self.strength_label, self.hint_label)
        self._show(rekey, self.new_password_entry)
        self.keyfile_label.configure(text="Current keyfile" if rekey else "Keyfile")
        self.password_entry.configure(placeholder_text="Current password" if rekey else "Password")
        self.confirm_entry.configure(
            placeholder_text="Confirm new password" if rekey else "Confirm password"
        )
        if not mode.sets_new_password:
            self._clear(self.confirm_entry)
        if not rekey:
            self._clear(self.new_password_entry)
        self._update_new_keyfile_state()
        self._suggest_output()
        self._update_strength()
        self._update_action_state()

    @staticmethod
    def _show(visible: bool, *widgets: tk.Widget) -> None:
        for widget in widgets:
            if visible:
                widget.grid()
            else:
                widget.grid_remove()

    def _update_new_keyfile_state(self) -> None:
        """Change Password: "Keep the current keyfile" only for files that have
        one; while it is ticked, the "New keyfile" row is unused."""
        rekey = self.mode is Mode.REKEY
        self._show(rekey and self.input_needs_keyfile, self.keep_keyfile_check)
        self._show(
            rekey,
            self.new_keyfile_label,
            self.new_keyfile_entry,
            self.new_keyfile_button,
            self.new_keyfile_clear_button,
            self.new_keyfile_hint,
        )
        keeping = self.input_needs_keyfile and self.keep_keyfile_var.get()
        state: WidgetState = "disabled" if keeping or self.busy else "normal"
        for widget in (self.new_keyfile_button, self.new_keyfile_clear_button):
            widget.configure(state=state)

    # ------------------------------------------- window setup / OS hooks --

    def _set_window_icon(self) -> None:
        # On macOS the Dock icon comes from the app bundle (packaging/); this
        # covers running from source and the Windows/Linux title bar.
        assets = resources.files("seal") / "assets"
        try:
            if sys.platform == "win32":
                # iconbitmap also stops CustomTkinter replacing the icon with its own.
                with resources.as_file(assets / "icon.ico") as ico:
                    self.iconbitmap(str(ico))
            else:
                with resources.as_file(assets / "icon.png") as png:
                    self._icon_image = tk.PhotoImage(file=str(png))  # keep a reference
                self.iconphoto(True, self._icon_image)
        except (OSError, tk.TclError):
            pass  # a missing icon is cosmetic; never fail startup over it

    def _enable_drag_and_drop(self) -> bool:
        """Accept files dropped anywhere on the window, if tkdnd can load."""
        try:
            TkinterDnD.require(self)
            self.drop_target_register(DND_FILES)
            self.dnd_bind("<<Drop>>", self._on_drop)
        except (RuntimeError, tk.TclError):
            return False  # e.g. no tkdnd build for this platform: Browse still works
        return True

    def _on_drop(self, event: TkinterDnD.DnDEvent) -> str:
        # tkdnd sends a Tcl list: paths with spaces arrive wrapped in {braces}.
        self._open_paths(self.tk.splitlist(event.data) if event.data else ())
        return COPY

    def _on_open_document(self, *paths: str) -> None:
        self._open_paths(paths)

    def _open_paths(self, paths: Sequence[str]) -> None:
        """Handle files from drag and drop or the OS ("Open With", double-click)."""
        if self.busy:
            self._set_status(
                "Seal is busy. Wait for the current operation to finish.", Status.ERROR
            )
            return
        path, message = pick_dropped_path(paths)
        if path is not None:
            self._select_input(path)
        elif message is not None:
            self._set_status(message, Status.ERROR)

    # ---------------------------------------------------------- selection --

    def _select_input(self, path: Path) -> None:
        """Select a file or folder and switch to the mode that fits it."""
        self.input_var.set(str(path))
        self.trash_var.set(False)  # a new input needs a new, explicit choice
        self.trash_encrypted_var.set(False)
        self.keep_keyfile_var.set(True)
        self.input_needs_keyfile = needs_keyfile(path)
        detected = mode_for_file(path, self.mode)
        switched = detected is not self.mode
        if switched:
            self.mode_selector.set(detected.label)  # does not fire the command
        self._set_mode(detected)  # also suggests the output path
        notes = []
        if switched and detected is Mode.DECRYPT:
            notes.append("Seal file detected: switched to Decrypt.")
        elif switched:
            notes.append("Not a Seal file: switched to Encrypt.")
        if detected.needs_seal_file and self.input_needs_keyfile and self.keyfile is None:
            notes.append("This file needs its keyfile.")
        if notes:
            self._set_status(" ".join(notes))

    def _suggest_output(self) -> None:
        if self.input_var.get():
            in_path = Path(self.input_var.get())
            self._set_output(suggest_output(in_path, self.mode, self.hide_name_var.get()))

    def _on_hide_name_toggled(self) -> None:
        self.prefs.hide_name = self.hide_name_var.get()
        self._suggest_output()

    def _set_output(self, path: Path, confirmed_by_dialog: bool = False) -> None:
        self.output_var.set(str(path))
        self.dialog_confirmed_output = path if confirmed_by_dialog else None

    def _update_action_state(self) -> None:
        if self.busy:
            # While busy the action button is the Cancel button.
            cancelling = self.cancel_event.is_set()
            self.action_button.configure(
                text="Cancelling…" if cancelling else "Cancel",
                state="disabled" if cancelling else "normal",
            )
            return
        mode = self.mode
        ready = bool(
            self.input_var.get()
            and (self.output_var.get() or not mode.has_output)
            and self.password_entry.get()
            and (mode is not Mode.REKEY or self.new_password_entry.get())
            and (self.confirm_entry.get() or not mode.sets_new_password)
        )
        self.action_button.configure(text=self.mode.label, state="normal" if ready else "disabled")

    def _on_password_typed(self) -> None:
        self._update_strength()
        self._update_action_state()

    def _update_strength(self) -> None:
        # Rate the password being set: the new one when changing passwords.
        entry = self.new_password_entry if self.mode is Mode.REKEY else self.password_entry
        password = entry.get()
        if not self.mode.sets_new_password or not password:
            self.strength_label.configure(text="")
            return
        result = strength.estimate(password)
        text = f"Strength: {result.label}"
        if result.short:
            text += f" (only {len(password)} characters)"
        self.strength_label.configure(text=text, text_color=STRENGTH_COLORS[result.label])

    def _toggle_password_visibility(self, visible: bool | None = None) -> None:
        self.passwords_visible = (not self.passwords_visible) if visible is None else visible
        # CTkEntry.configure(show=...) is placeholder-aware: the placeholder
        # stays readable and the setting applies once the user types.
        show = "" if self.passwords_visible else "•"
        for entry in (self.password_entry, self.new_password_entry, self.confirm_entry):
            entry.configure(show=show)
        self.toggle_button.configure(text="Hide" if self.passwords_visible else "Show")

    @staticmethod
    def _clear(entry: ctk.CTkEntry) -> None:
        entry.delete(0, "end")

    def _set_status(self, text: str, status: Status = Status.NORMAL) -> None:
        match status:
            case Status.NORMAL:
                color = self.default_text_color
            case Status.SUCCESS:
                color = SUCCESS_COLOR
            case Status.ERROR:
                color = ERROR_COLOR
            case _:
                assert_never(status)
        self.status_label.configure(text=text, text_color=color)

    def _hide_reveal(self) -> None:
        self.last_output = None
        self.reveal_button.grid_remove()

    def _set_busy(self, busy: bool) -> None:
        """Lock every input while a worker runs, so state can't change under it."""
        self.busy = busy
        state: WidgetState = "disabled" if busy else "normal"
        for widget in (
            self.mode_selector,
            self.browse_button,
            self.folder_button,
            self.change_button,
            self.keyfile_button,
            self.keyfile_clear_button,
            self.hide_name_check,
            self.trash_check,
            self.trash_encrypted_check,
            self.keep_keyfile_check,
            self.password_entry,
            self.new_password_entry,
            self.confirm_entry,
            self.toggle_button,
        ):
            widget.configure(state=state)
        self._update_new_keyfile_state()  # its buttons also depend on "keep"
        if busy:
            # Key derivation reports nothing, so show an indeterminate bar
            # until the first progress callback arrives.
            self.progress_determinate = False
            self.progress.configure(mode="indeterminate")
            self.progress.grid()
            self.progress.start()
        else:
            self.progress.stop()
            self.progress.grid_remove()
        self._update_action_state()

    # ------------------------------------------------------------ dialogs --

    def _start_folder(self) -> str:
        """Where file dialogs open: next to the current input, else the folder
        remembered from last time, else the home folder."""
        current = self.input_var.get()
        if current and Path(current).parent.is_dir():
            return str(Path(current).parent)
        return str(self.prefs.last_folder_path() or Path.home())

    def _remember_folder(self, folder: Path) -> None:
        self.prefs.last_folder = str(folder)

    def _browse_input(self) -> None:
        path = filedialog.askopenfilename(
            parent=self,
            title="Choose a file to encrypt or decrypt",
            initialdir=self._start_folder(),
        )
        if path:
            self._remember_folder(Path(path).parent)
            self._select_input(Path(path))

    def _browse_folder(self) -> None:
        path = filedialog.askdirectory(
            parent=self,
            title="Choose a folder to encrypt",
            initialdir=self._start_folder(),
            mustexist=True,
        )
        if path:
            self._remember_folder(Path(path).parent)
            self._select_input(Path(path))

    def _choose_output(self) -> None:
        current = Path(self.output_var.get()) if self.output_var.get() else None
        if self.mode is Mode.DECRYPT:
            folder = filedialog.askdirectory(
                parent=self,
                title="Save the decrypted file in",
                initialdir=str(current) if current else str(Path.home()),
                mustexist=True,
            )
            if folder:
                self._set_output(Path(folder))
            return
        path = filedialog.asksaveasfilename(
            parent=self,
            title="Save as",
            initialdir=str(current.parent) if current else str(Path.home()),
            initialfile=current.name if current else "",
        )
        if path:
            # Native save dialogs already ask before choosing an existing file.
            self._set_output(Path(path), confirmed_by_dialog=True)

    def _choose_keyfile(self) -> None:
        path = filedialog.askopenfilename(parent=self, title="Choose the keyfile")
        if path:
            self.keyfile = Path(path)
            self.keyfile_var.set(str(self.keyfile))

    def _choose_new_keyfile(self) -> None:
        path = filedialog.askopenfilename(parent=self, title="Choose the new keyfile")
        if path:
            self.new_keyfile = Path(path)
            self.new_keyfile_var.set(str(self.new_keyfile))

    def _clear_new_keyfile(self) -> None:
        self.new_keyfile = None
        self.new_keyfile_var.set("")

    def _clear_keyfile(self) -> None:
        self.keyfile = None
        self.keyfile_var.set("")

    def _reveal_output(self) -> None:
        if self.last_output is None:
            return
        try:
            reveal_in_file_manager(self.last_output)
        except OSError:
            self._set_status("Could not open the file manager.", Status.ERROR)

    # ------------------------------------------------------------- action --

    def _validate(self) -> Job | None:
        """Validate on the main thread (dialogs must run here). Returns the
        job, or None after telling the user what is wrong."""
        mode = self.mode
        in_path = Path(self.input_var.get())
        out_path = Path(self.output_var.get()) if mode.has_output else in_path
        password = self.password_entry.get()
        new_password = self.new_password_entry.get() if mode is Mode.REKEY else ""
        new_keyfile = new_keyfile_for_rekey(
            self.input_needs_keyfile, self.keep_keyfile_var.get(), self.keyfile, self.new_keyfile
        )

        error = validate_job(
            mode,
            in_path,
            out_path,
            password,
            self.confirm_entry.get(),
            self.keyfile,
            new_password=new_password,
            new_keyfile=new_keyfile,
        )
        if error is not None:
            self._set_status(error, Status.ERROR)
            return None

        if (
            mode is Mode.ENCRYPT
            and in_path.is_file()
            and crypto.is_seal_file(in_path)
            and not messagebox.askyesno(
                "Already encrypted",
                "This file already appears to be encrypted with Seal. Encrypt it again?",
                parent=self,
            )
        ):
            return None

        # Decrypting never overwrites (it numbers the name instead), so only
        # encrypting can need this question.
        if (
            mode is Mode.ENCRYPT
            and out_path.exists()
            and out_path != self.dialog_confirmed_output
            and not messagebox.askyesno(
                "Replace file?",
                f'"{out_path.name}" already exists. Replace it?\n\n'
                "If the operation fails or is cancelled, the existing file is left unchanged.",
                parent=self,
            )
        ):
            return None

        trash_original = mode is Mode.ENCRYPT and self.trash_var.get()
        if trash_original and not messagebox.askyesno(
            f"Move the original to the {trash_name()}?",
            trash_confirmation(in_path),
            icon="warning",
            parent=self,
        ):
            return None
        return Job(
            mode,
            in_path,
            out_path,
            password,
            self.keyfile,
            new_password=new_password,
            new_keyfile=new_keyfile if mode is Mode.REKEY else None,
            trash_input=trash_original or (mode is Mode.DECRYPT and self.trash_encrypted_var.get()),
        )

    def _on_action(self) -> None:
        if self.busy:
            self._request_cancel()
            return
        if self.action_button.cget("state") == "disabled":
            return
        job = self._validate()
        if job is None:
            return
        self._hide_reveal()
        self._set_status("Deriving key…" if job.mode is Mode.ENCRYPT else "Checking password…")
        self.cancel_event = threading.Event()
        self._set_busy(True)
        self.worker = threading.Thread(
            target=self._worker,
            args=(job, self.cancel_event),
            daemon=True,
        )
        self.worker.start()

    def _request_cancel(self) -> None:
        if not self.busy or self.cancel_event.is_set():
            return
        # The worker checks this flag before each chunk; crypto then deletes
        # its temp file, so nothing partial is left on disk.
        self.cancel_event.set()
        self._set_status("Cancelling…")
        self._update_action_state()

    def _worker(self, job: Job, cancel: threading.Event) -> None:
        """Runs off the main thread. Must not touch any widget directly."""
        last_reported = -1

        def progress(done: int, total: int) -> None:
            nonlocal last_reported
            # Throttle: only schedule a UI update when the whole percentage
            # changes, so multi-GB files don't flood the Tk event queue.
            percent = 100 if total == 0 else done * 100 // total
            if percent != last_reported:
                last_reported = percent
                self._schedule(self._on_progress, percent / 100)

        try:
            match job.mode:
                case Mode.ENCRYPT:
                    outcome = self._encrypt(job, progress, cancel)
                case Mode.DECRYPT:
                    outcome = self._decrypt(job, progress, cancel)
                case Mode.VERIFY:
                    outcome = self._verify(job, progress, cancel)
                case Mode.REKEY:
                    outcome = self._rekey(job, progress, cancel)
                case _:
                    assert_never(job.mode)
        except crypto.CancelledError as exc:
            outcome = Outcome.failure(str(exc), Status.NORMAL)
        except crypto.SealError as exc:
            outcome = Outcome.failure(str(exc))
        except Exception as exc:  # unexpected: show the type, never the password
            outcome = Outcome.failure(f"Unexpected error ({type(exc).__name__}).")
        self._schedule(self._on_done, outcome)

    # The four operations, on the worker thread. Each returns what to report;
    # expected failures are raised as crypto.SealError and handled above.

    def _verify(
        self, job: Job, progress: crypto.ProgressCallback, cancel: threading.Event
    ) -> Outcome:
        meta = crypto.verify_file(
            job.in_path, job.password, keyfile=job.keyfile, progress=progress, cancel=cancel
        )
        return Outcome.success(describe_verified(meta), path=None)

    def _rekey(
        self, job: Job, progress: crypto.ProgressCallback, cancel: threading.Event
    ) -> Outcome:
        had_keyfile = crypto.read_info(job.in_path).needs_keyfile
        result = crypto.rekey_file(
            job.in_path,
            job.in_path,
            job.password,
            job.new_password,
            keyfile=job.keyfile,
            new_keyfile=job.new_keyfile,
            progress=progress,
            cancel=cancel,
        )
        kept = job.new_keyfile is not None and job.new_keyfile == job.keyfile
        message = describe_rekeyed(result, had_keyfile, job.new_keyfile, kept)
        return Outcome.success(message, result.path)

    def _decrypt(
        self, job: Job, progress: crypto.ProgressCallback, cancel: threading.Event
    ) -> Outcome:
        """Decrypt, then (if asked) move the .seal file to the Trash."""
        before = trash.snapshot(job.in_path) if job.trash_input else None
        # out_path is a folder; the name comes from inside the file and is
        # numbered rather than overwriting anything.
        result = crypto.decrypt_file(
            job.in_path,
            lambda meta: decrypt_destination(job.out_path, meta),
            job.password,
            keyfile=job.keyfile,
            progress=progress,
            cancel=cancel,
        )
        if before is None:
            return Outcome.success(describe_result(job.mode, result), result.path)
        try:
            trash.trash_encrypted(job.in_path, before, result.path)
        except trash.NotMoved as exc:
            # The decryption itself worked; only the Trash step didn't.
            return Outcome.success(
                describe_kept(job.mode, result, str(exc)), result.path, Status.NORMAL
            )
        return Outcome.success(describe_result(job.mode, result, trashed=True), result.path)

    def _encrypt(
        self, job: Job, progress: crypto.ProgressCallback, cancel: threading.Event
    ) -> Outcome:
        """Encrypt, then (if asked) check the result and trash the original."""
        before = trash.snapshot(job.in_path) if job.trash_input else None
        result = crypto.encrypt_file(
            job.in_path,
            job.out_path,
            job.password,
            keyfile=job.keyfile,
            progress=progress,
            cancel=cancel,
        )
        status = Status.SUCCESS
        if before is None:
            message = describe_result(job.mode, result)
        else:
            self._schedule(self._set_status, "Checking the encrypted file…")
            try:
                trash.trash_original(
                    job.in_path,
                    result.path,
                    job.password,
                    before,
                    keyfile=job.keyfile,
                    progress=progress,
                    cancel=cancel,
                )
                message = describe_result(job.mode, result, trashed=True)
            except trash.NotMoved as exc:
                # The encryption itself worked; only the Trash step didn't.
                message, status = describe_kept(job.mode, result, str(exc)), Status.NORMAL
        if job.keyfile is not None:
            message += " Keep the keyfile safe: it's needed to decrypt."
        return Outcome.success(message, result.path, status)

    def _schedule(self, callback: Callable[P, object], *args: P.args, **kwargs: P.kwargs) -> None:
        """Run callback(*args, **kwargs) on the main thread, soon. Safe to call
        from the worker; ignored if the window is closing. The arguments are
        type-checked against callback's signature."""
        if self.closing:
            return
        with contextlib.suppress(RuntimeError, tk.TclError):
            self.after(0, lambda: callback(*args, **kwargs))

    def _on_progress(self, fraction: float) -> None:
        if not self.busy or self.cancel_event.is_set():
            return
        if not self.progress_determinate:
            self.progress_determinate = True
            self.progress.stop()
            self.progress.configure(mode="determinate")
            self._set_status(self.mode.working_status)
        self.progress.set(fraction)

    def _on_done(self, outcome: Outcome) -> None:
        self._set_busy(False)
        if not outcome.succeeded:
            self._set_status(outcome.message, outcome.status)
            return
        out_path = outcome.path
        self._clear(self.password_entry)
        self._clear(self.new_password_entry)
        self._clear(self.confirm_entry)
        self._toggle_password_visibility(False)
        self._update_strength()
        self._update_action_state()
        self.dialog_confirmed_output = None
        self.trash_var.set(False)
        self.trash_encrypted_var.set(False)
        if self.mode is Mode.REKEY and out_path is not None:
            # The keyfile requirement may have changed.
            self.input_needs_keyfile = needs_keyfile(out_path)
            self.keep_keyfile_var.set(True)
            self._clear_new_keyfile()
            self._update_new_keyfile_state()
        self._set_status(outcome.message, outcome.status)
        self.last_output = out_path
        if out_path is not None:
            self.reveal_button.grid()

    # -------------------------------------------------------------- close --

    def _on_close(self) -> None:
        if self.closing:
            return
        if self.busy:
            if not messagebox.askyesno(
                "Quit Seal?",
                "An operation is still running. Cancel it and quit?\n\n"
                "No partial file will be left behind.",
                parent=self,
            ):
                return
            self.closing = True
            self.cancel_event.set()
            self._set_status("Cancelling…")
            self._update_action_state()
            self._destroy_when_worker_done()
            return
        self.closing = True
        self._save_prefs()
        self.destroy()

    def _save_prefs(self) -> None:
        with contextlib.suppress(tk.TclError):
            self.prefs.window_size = f"{self.winfo_width()}x{self.winfo_height()}"
        settings.save(self.prefs)

    def _destroy_when_worker_done(self) -> None:
        # Wait for the worker to delete its temp file before exiting; a killed
        # daemon thread would leave partial (unverified) plaintext on disk.
        if self.worker is not None and self.worker.is_alive():
            self.after(50, self._destroy_when_worker_done)
            return
        self._save_prefs()
        self.destroy()


def main(argv: list[str] | None = None) -> None:
    return_freed_memory()  # for `seal-gui`; `seal` has done it already
    ctk.AppearanceModeTracker.update_loop_interval = BACKGROUND_CHECK_MS
    ctk.ScalingTracker.update_loop_interval = BACKGROUND_CHECK_MS
    ctk.set_appearance_mode("system")
    ctk.set_default_color_theme("blue")
    initial = initial_file_from_argv(sys.argv[1:] if argv is None else argv)
    SealApp(initial_file=initial).mainloop()
