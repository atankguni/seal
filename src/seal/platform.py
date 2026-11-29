"""Operating-system integration: everything that differs between macOS,
Windows and Linux lives here, so the rest of the code stays portable."""

from __future__ import annotations

import contextlib
import os
import subprocess
import sys
from collections.abc import Callable, MutableMapping
from pathlib import Path
from typing import Any


def reveal_label() -> str:
    """Button text for revealing a file in the system file manager."""
    if sys.platform == "darwin":
        label = "Show in Finder"
    elif sys.platform == "win32":
        label = "Show in Explorer"
    else:
        label = "Open folder"
    return label


def reveal_in_file_manager(path: Path) -> None:
    """Open the system file manager with `path` selected (or its folder on Linux)."""
    if sys.platform == "darwin":
        subprocess.Popen(["open", "-R", str(path)])
    elif sys.platform == "win32":
        subprocess.Popen(["explorer", f"/select,{os.path.normpath(path)}"])
    else:
        subprocess.Popen(["xdg-open", str(path.parent)])


# --------------------------------------------------------------------------- #
# Memory
# --------------------------------------------------------------------------- #

# macOS's malloc keeps large freed blocks for reuse, so after the first
# operation the app would keep holding the 256 MiB Argon2id needs (about
# 270 MB instead of 15). With this setting the memory goes back to the system
# as soon as the key is derived, at no cost in speed. malloc reads it only
# when a process starts: the built Seal.app gets it from its Info.plist
# (LSEnvironment), and other launches relaunch themselves once with it.
MALLOC_SETTING = ("MallocLargeCache", "0")


def relaunch_command() -> list[str]:
    """The command line that started this process, to run it again."""
    if getattr(sys, "frozen", False):  # a PyInstaller bundle
        return [sys.executable, *sys.argv[1:]]
    # orig_argv keeps the interpreter's own options and `-m seal`.
    return [sys.executable, *sys.orig_argv[1:]]


def return_freed_memory(
    environ: MutableMapping[str, str] = os.environ,
    execv: Callable[[str, list[str]], object] = os.execv,
) -> None:
    """Make sure memory freed after an operation goes back to the system.

    On macOS, if this process didn't start with MALLOC_SETTING, restarts it
    with the setting (same command, same arguments) and doesn't return. Call
    it before opening the window, while nothing has happened yet. Does nothing
    elsewhere, or if the restart fails. Not for the command line, which exits
    after one operation anyway.
    """
    name, value = MALLOC_SETTING
    if sys.platform != "darwin" or environ.get(name) == value:
        return
    environ[name] = value  # also stops a second restart, whatever happens
    command = relaunch_command()
    # On failure, keep running: the app works, it just holds more memory.
    with contextlib.suppress(OSError):
        execv(command[0], command)


# --------------------------------------------------------------------------- #
# Trash
# --------------------------------------------------------------------------- #


class TrashError(Exception):
    """Moving to the Trash failed; the message is safe to show."""


def trash_name() -> str:
    return "Recycle Bin" if sys.platform == "win32" else "Trash"


def move_to_trash(path: Path) -> None:
    """Move a file or folder to the Trash (Recycle Bin on Windows).

    Not secure deletion: the data stays in the Trash until it is emptied, and
    even then may remain on disk, in backups or in synced copies.
    """
    if sys.platform == "darwin":
        _mac_trash(path)
    else:
        from send2trash import send2trash  # Windows and Linux only

        try:
            send2trash(str(path))
        except Exception as exc:  # send2trash raises OSError or its own TrashPermissionError
            raise TrashError(f"it couldn't be moved to the {trash_name()} ({exc})") from None


def _mac_trash(path: Path) -> None:
    # NSFileManager.trashItemAtURL is the supported way to trash on macOS (it
    # does what Finder does, including "Put Back"). Called through the
    # Objective-C runtime with ctypes, so Seal needs no PyObjC.
    import ctypes
    import ctypes.util

    objc_path = ctypes.util.find_library("objc")
    if objc_path is None:
        raise TrashError("the Trash isn't available")
    objc = ctypes.cdll.LoadLibrary(objc_path)
    ctypes.cdll.LoadLibrary("/System/Library/Frameworks/Foundation.framework/Foundation")
    objc.objc_getClass.restype = ctypes.c_void_p
    objc.objc_getClass.argtypes = [ctypes.c_char_p]
    objc.sel_registerName.restype = ctypes.c_void_p
    objc.sel_registerName.argtypes = [ctypes.c_char_p]
    objc.objc_autoreleasePoolPush.restype = ctypes.c_void_p
    objc.objc_autoreleasePoolPop.argtypes = [ctypes.c_void_p]

    # ctypes is untyped, so `Any` stays inside send(); the helpers below give
    # each call a typed result. Objective-C object pointers are ints (None for nil).
    Arg = tuple[type[ctypes.c_void_p] | type[ctypes.c_char_p], object]

    def send(
        restype: type[ctypes._SimpleCData[Any]], receiver: int | None, selector: str, *args: Arg
    ) -> object:
        # objc_msgSend must be called with the method's exact signature (arm64).
        proto = ctypes.CFUNCTYPE(restype, ctypes.c_void_p, ctypes.c_void_p, *(t for t, _ in args))
        fn = proto(("objc_msgSend", objc))
        result: object = fn(
            receiver, objc.sel_registerName(selector.encode()), *(v for _, v in args)
        )
        return result

    def send_object(receiver: int | None, selector: str, *args: Arg) -> int | None:
        result = send(ctypes.c_void_p, receiver, selector, *args)
        return result if isinstance(result, int) else None

    def send_bool(receiver: int | None, selector: str, *args: Arg) -> bool:
        return bool(send(ctypes.c_bool, receiver, selector, *args))

    def send_text(receiver: int | None, selector: str) -> bytes | None:
        result = send(ctypes.c_char_p, receiver, selector)
        return result if isinstance(result, bytes) else None

    def cls(name: str) -> int:
        return int(objc.objc_getClass(name.encode()))

    pool = objc.objc_autoreleasePoolPush()
    try:
        string = send_object(
            cls("NSString"),
            "stringWithUTF8String:",
            (ctypes.c_char_p, os.fsencode(path.absolute())),
        )
        url = send_object(cls("NSURL"), "fileURLWithPath:", (ctypes.c_void_p, string))
        manager = send_object(cls("NSFileManager"), "defaultManager")
        result, error = ctypes.c_void_p(), ctypes.c_void_p()
        ok = send_bool(
            manager,
            "trashItemAtURL:resultingItemURL:error:",
            (ctypes.c_void_p, url),
            (ctypes.c_void_p, ctypes.byref(result)),
            (ctypes.c_void_p, ctypes.byref(error)),
        )
        if not ok:
            reason = "unknown error"
            if error.value:
                text = send_object(error.value, "localizedDescription")
                raw = send_text(text, "UTF8String")
                if raw is not None:
                    reason = raw.decode("utf-8", "replace")
            raise TrashError(f"it couldn't be moved to the Trash ({reason})")
    finally:
        objc.objc_autoreleasePoolPop(pool)
