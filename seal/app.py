"""Seal desktop UI (CustomTkinter).

All crypto work happens in seal.crypto on a background thread. Tkinter is not
thread-safe, so the worker never touches widgets: it hands results back to the
main thread with self.after(0, ...), and only the main thread updates the UI.
"""

from __future__ import annotations

import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

from seal import crypto, strength
from seal.logic import (
    DECRYPT,
    ENCRYPT,
    initial_file_from_argv,
    mode_for_file,
    reveal_in_file_manager,
    reveal_label,
    suggest_output,
)

ERROR_COLOR = ("#c0392b", "#ff6b6b")
SUCCESS_COLOR = ("#1e8449", "#58d68d")
STRENGTH_COLORS = {
    strength.TOO_SHORT: "gray",
    strength.WEAK: ERROR_COLOR,
    strength.FAIR: ("#b9770e", "#f5b041"),
    strength.STRONG: SUCCESS_COLOR,
}


class SealApp(ctk.CTk):
    def __init__(self, initial_file: Path | None = None) -> None:
        super().__init__()
        self.title("Seal")
        self.minsize(480, 460)
        self.geometry("520x520")

        self.mode = ENCRYPT
        self.busy = False
        self.closing = False
        self.passwords_visible = False
        self.progress_determinate = False
        self.worker: threading.Thread | None = None
        self.cancel_event = threading.Event()
        self.last_output: Path | None = None
        # Output path the user already confirmed in the native "Save as" dialog,
        # so we don't ask a second time about overwriting it.
        self.dialog_confirmed_output: Path | None = None

        self.input_var = tk.StringVar()
        self.output_var = tk.StringVar()
        for var in (self.input_var, self.output_var):
            var.trace_add("write", lambda *_: self._update_action_state())

        self._build_ui()
        self._on_mode_change(ENCRYPT)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        if initial_file is not None:
            self._select_input(initial_file)

    # ------------------------------------------------------------------ UI --

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        pad = {"padx": 24}

        ctk.CTkLabel(self, text="Seal", font=ctk.CTkFont(size=28, weight="bold")).grid(
            row=0, column=0, pady=(20, 0), **pad
        )
        ctk.CTkLabel(self, text="Secure File Encryption", text_color="gray").grid(
            row=1, column=0, pady=(0, 12), **pad
        )

        self.mode_selector = ctk.CTkSegmentedButton(
            self, values=[ENCRYPT, DECRYPT], command=self._on_mode_change
        )
        self.mode_selector.set(ENCRYPT)
        self.mode_selector.grid(row=2, column=0, pady=(0, 12), sticky="ew", **pad)

        # File pickers ------------------------------------------------------
        files = ctk.CTkFrame(self, fg_color="transparent")
        files.grid(row=3, column=0, sticky="ew", **pad)
        files.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(files, text="File").grid(row=0, column=0, sticky="w", padx=(0, 8))
        self.input_entry = ctk.CTkEntry(files, textvariable=self.input_var, state="readonly")
        self.input_entry.grid(row=0, column=1, sticky="ew", pady=4)
        self.browse_button = ctk.CTkButton(files, text="Browse…", width=90, command=self._browse_input)
        self.browse_button.grid(row=0, column=2, padx=(8, 0))

        ctk.CTkLabel(files, text="Save as").grid(row=1, column=0, sticky="w", padx=(0, 8))
        self.output_entry = ctk.CTkEntry(files, textvariable=self.output_var, state="readonly")
        self.output_entry.grid(row=1, column=1, sticky="ew", pady=4)
        self.change_button = ctk.CTkButton(files, text="Change…", width=90, command=self._choose_output)
        self.change_button.grid(row=1, column=2, padx=(8, 0))

        # Passwords ---------------------------------------------------------
        pw = ctk.CTkFrame(self, fg_color="transparent")
        pw.grid(row=4, column=0, sticky="ew", pady=(8, 0), **pad)
        pw.grid_columnconfigure(0, weight=1)

        # No textvariable on these: CTkEntry disables placeholders when one is
        # set. Instead, re-check state on every key release.
        self.password_entry = ctk.CTkEntry(pw, show="•", placeholder_text="Password")
        self.password_entry.grid(row=0, column=0, sticky="ew", pady=4)
        self.toggle_button = ctk.CTkButton(
            pw, text="Show", width=60, fg_color="transparent", border_width=1,
            text_color=("gray10", "gray90"), command=self._toggle_password_visibility,
        )
        self.toggle_button.grid(row=0, column=1, padx=(8, 0))

        self.confirm_entry = ctk.CTkEntry(pw, show="•", placeholder_text="Confirm password")
        self.confirm_entry.grid(row=1, column=0, sticky="ew", pady=4)

        self.strength_label = ctk.CTkLabel(pw, text="", font=ctk.CTkFont(size=12, weight="bold"))
        self.strength_label.grid(row=2, column=0, columnspan=2, sticky="w")
        self.hint_label = ctk.CTkLabel(
            pw,
            text=f"At least {crypto.MIN_PASSWORD_LENGTH} characters. "
            "A passphrase of several words is best.",
            text_color="gray",
            font=ctk.CTkFont(size=12),
        )
        self.hint_label.grid(row=3, column=0, columnspan=2, sticky="w")

        for entry in (self.password_entry, self.confirm_entry):
            entry.bind("<KeyRelease>", lambda _e: self._on_password_typed())
            entry.bind("<Return>", lambda _e: self._on_action())

        # Action ------------------------------------------------------------
        self.action_button = ctk.CTkButton(
            self, text=ENCRYPT, height=38, font=ctk.CTkFont(size=15, weight="bold"),
            command=self._on_action,
        )
        self.action_button.grid(row=5, column=0, sticky="ew", pady=(14, 8), **pad)

        self.progress = ctk.CTkProgressBar(self, mode="determinate")
        self.progress.set(0)
        self.progress.grid(row=6, column=0, sticky="ew", **pad)
        self.progress.grid_remove()

        self.status_label = ctk.CTkLabel(self, text="", wraplength=440, justify="center")
        self.status_label.grid(row=7, column=0, sticky="ew", pady=(8, 4), **pad)
        self.default_text_color = self.status_label.cget("text_color")

        self.reveal_button = ctk.CTkButton(
            self, text=reveal_label(), width=140, fg_color="transparent", border_width=1,
            text_color=("gray10", "gray90"), command=self._reveal_output,
        )
        self.reveal_button.grid(row=8, column=0, pady=(0, 16))
        self.reveal_button.grid_remove()

    # -------------------------------------------------------------- state --

    def _on_mode_change(self, mode: str) -> None:
        self.mode = mode
        self._set_status("")
        self._hide_reveal()
        if mode == ENCRYPT:
            self.confirm_entry.grid()
            self.strength_label.grid()
            self.hint_label.grid()
        else:
            self.confirm_entry.grid_remove()
            self.strength_label.grid_remove()
            self.hint_label.grid_remove()
            self._clear(self.confirm_entry)
        if self.input_var.get():
            self._set_output(suggest_output(Path(self.input_var.get()), mode))
        self._update_strength()
        self._update_action_state()

    def _select_input(self, path: Path) -> None:
        """Select a file and switch to the mode that fits its content."""
        self.input_var.set(str(path))
        detected = mode_for_file(path)
        switched = detected != self.mode
        if switched:
            self.mode_selector.set(detected)
        self._on_mode_change(detected)  # also suggests the output path
        if switched and detected == DECRYPT:
            self._set_status("Seal file detected: switched to Decrypt.")
        elif switched:
            self._set_status("Not a Seal file: switched to Encrypt.")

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
        ready = bool(
            self.input_var.get()
            and self.output_var.get()
            and self.password_entry.get()
            and (self.mode == DECRYPT or self.confirm_entry.get())
        )
        self.action_button.configure(text=self.mode, state="normal" if ready else "disabled")

    def _on_password_typed(self) -> None:
        self._update_strength()
        self._update_action_state()

    def _update_strength(self) -> None:
        password = self.password_entry.get()
        if self.mode != ENCRYPT or not password:
            self.strength_label.configure(text="")
            return
        result = strength.estimate(password)
        text = (
            f"Too short ({len(password)}/{crypto.MIN_PASSWORD_LENGTH})"
            if result.label == strength.TOO_SHORT
            else f"Strength: {result.label}"
        )
        self.strength_label.configure(text=text, text_color=STRENGTH_COLORS[result.label])

    def _toggle_password_visibility(self, visible: bool | None = None) -> None:
        self.passwords_visible = (not self.passwords_visible) if visible is None else visible
        # CTkEntry.configure(show=...) is placeholder-aware: the placeholder
        # stays readable and the setting applies once the user types.
        show = "" if self.passwords_visible else "•"
        for entry in (self.password_entry, self.confirm_entry):
            entry.configure(show=show)
        self.toggle_button.configure(text="Hide" if self.passwords_visible else "Show")

    @staticmethod
    def _clear(entry: ctk.CTkEntry) -> None:
        entry.delete(0, "end")

    def _set_status(self, text: str, kind: str = "normal") -> None:
        color = {"error": ERROR_COLOR, "success": SUCCESS_COLOR}.get(kind, self.default_text_color)
        self.status_label.configure(text=text, text_color=color)

    def _hide_reveal(self) -> None:
        self.last_output = None
        self.reveal_button.grid_remove()

    def _set_busy(self, busy: bool) -> None:
        """Lock every input while a worker runs, so state can't change under it."""
        self.busy = busy
        state = "disabled" if busy else "normal"
        for widget in (
            self.mode_selector, self.browse_button, self.change_button,
            self.password_entry, self.confirm_entry, self.toggle_button,
        ):
            widget.configure(state=state)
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

    def _browse_input(self) -> None:
        current = self.input_var.get()
        path = filedialog.askopenfilename(
            parent=self,
            title="Choose a file to encrypt or decrypt",
            initialdir=str(Path(current).parent) if current else str(Path.home()),
        )
        if path:
            self._select_input(Path(path))

    def _choose_output(self) -> None:
        current = Path(self.output_var.get()) if self.output_var.get() else None
        path = filedialog.asksaveasfilename(
            parent=self,
            title="Save as",
            initialdir=str(current.parent) if current else str(Path.home()),
            initialfile=current.name if current else "",
        )
        if path:
            # Native save dialogs already ask before choosing an existing file.
            self._set_output(Path(path), confirmed_by_dialog=True)

    def _reveal_output(self) -> None:
        if self.last_output is None:
            return
        try:
            reveal_in_file_manager(self.last_output)
        except OSError:
            self._set_status("Could not open the file manager.", "error")

    # ------------------------------------------------------------- action --

    def _validate(self) -> tuple[Path, Path, str] | None:
        """Validate on the main thread (dialogs must run here). Returns the
        job arguments, or None after telling the user what is wrong."""
        in_path = Path(self.input_var.get())
        out_path = Path(self.output_var.get())
        password = self.password_entry.get()

        def fail(message: str) -> None:
            self._set_status(message, "error")

        if not in_path.exists():
            return fail("The input file does not exist.")
        if not in_path.is_file():
            return fail("The input must be a file, not a folder.")
        if out_path.is_dir():
            return fail("The output path is a folder. Choose a file name.")
        if not out_path.parent.is_dir():
            return fail("The output folder does not exist.")
        if in_path.resolve() == out_path.resolve():
            return fail("The output file must be different from the input file.")

        if self.mode == ENCRYPT:
            if len(password) < crypto.MIN_PASSWORD_LENGTH:
                return fail(f"The password must be at least {crypto.MIN_PASSWORD_LENGTH} characters long.")
            if password != self.confirm_entry.get():
                return fail("The passwords do not match.")
            if crypto.is_seal_file(in_path) and not messagebox.askyesno(
                "Already encrypted",
                "This file already appears to be encrypted with Seal. Encrypt it again?",
                parent=self,
            ):
                return None
        elif not crypto.is_seal_file(in_path):
            return fail("This is not a Seal file.")

        if out_path.exists() and out_path != self.dialog_confirmed_output:
            if not messagebox.askyesno(
                "Replace file?",
                f'"{out_path.name}" already exists. Replace it?\n\n'
                "If the operation fails or is cancelled, the existing file is left unchanged.",
                parent=self,
            ):
                return None
        return in_path, out_path, password

    def _on_action(self) -> None:
        if self.busy:
            self._request_cancel()
            return
        if self.action_button.cget("state") == "disabled":
            return
        job = self._validate()
        if job is None:
            return
        in_path, out_path, password = job
        mode = self.mode
        self._hide_reveal()
        self._set_status("Deriving key…" if mode == ENCRYPT else "Checking password…")
        self.cancel_event = threading.Event()
        self._set_busy(True)
        self.worker = threading.Thread(
            target=self._worker,
            args=(mode, in_path, out_path, password, self.cancel_event),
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

    def _worker(
        self, mode: str, in_path: Path, out_path: Path, password: str, cancel: threading.Event
    ) -> None:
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
            if mode == ENCRYPT:
                crypto.encrypt_file(in_path, out_path, password, progress, cancel)
                message = f"Encrypted to {out_path.name}. The original file was not deleted."
            else:
                crypto.decrypt_file(in_path, out_path, password, progress, cancel)
                message = f"Decrypted to {out_path.name}."
            error = None
        except crypto.CancelledError as exc:
            error, message = "cancelled", str(exc)
        except crypto.SealError as exc:
            error, message = "seal", str(exc)
        except Exception as exc:  # unexpected: show the type, never the password
            error, message = "unexpected", f"Unexpected error ({type(exc).__name__})."
        self._schedule(self._on_done, error, message, out_path)

    def _schedule(self, callback, *args) -> None:  # type: ignore[no-untyped-def]
        """Hand work to the Tk main loop; ignore it if the window is closing."""
        if self.closing:
            return
        try:
            self.after(0, callback, *args)
        except (RuntimeError, tk.TclError):
            pass

    def _on_progress(self, fraction: float) -> None:
        if not self.busy or self.cancel_event.is_set():
            return
        if not self.progress_determinate:
            self.progress_determinate = True
            self.progress.stop()
            self.progress.configure(mode="determinate")
            self._set_status("Encrypting…" if self.mode == ENCRYPT else "Decrypting…")
        self.progress.set(fraction)

    def _on_done(self, error: str | None, message: str, out_path: Path) -> None:
        self._set_busy(False)
        if error is None:
            self._clear(self.password_entry)
            self._clear(self.confirm_entry)
            self._toggle_password_visibility(False)
            self._update_strength()
            self._update_action_state()
            self.dialog_confirmed_output = None
            self._set_status(message, "success")
            self.last_output = out_path
            self.reveal_button.grid()
        elif error == "cancelled":
            self._set_status(message)
        else:
            self._set_status(message, "error")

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
        self.destroy()

    def _destroy_when_worker_done(self) -> None:
        # Wait for the worker to delete its temp file before exiting; a killed
        # daemon thread would leave partial (unverified) plaintext on disk.
        if self.worker is not None and self.worker.is_alive():
            self.after(50, self._destroy_when_worker_done)
            return
        self.destroy()


def main(argv: list[str] | None = None) -> None:
    ctk.set_appearance_mode("system")
    ctk.set_default_color_theme("blue")
    initial = initial_file_from_argv(sys.argv[1:] if argv is None else argv)
    SealApp(initial_file=initial).mainloop()
