from __future__ import annotations

import sys

import pytest

from seal import platform

NAME, VALUE = platform.MALLOC_SETTING


class FakeExec:
    def __init__(self, error: OSError | None = None) -> None:
        self.calls: list[tuple[str, list[str]]] = []
        self.error = error

    def __call__(self, path: str, args: list[str]) -> None:
        self.calls.append((path, list(args)))
        if self.error is not None:
            raise self.error


def test_macos_restarts_once_with_the_setting(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    environ: dict[str, str] = {}
    execv = FakeExec()
    platform.return_freed_memory(environ, execv)
    assert environ[NAME] == VALUE
    assert execv.calls == [(sys.executable, platform.relaunch_command())]
    # The restarted process finds the setting and carries on.
    platform.return_freed_memory(environ, execv)
    assert len(execv.calls) == 1


def test_no_restart_elsewhere(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    environ: dict[str, str] = {}
    execv = FakeExec()
    platform.return_freed_memory(environ, execv)
    assert execv.calls == []
    assert environ == {}


def test_failed_restart_keeps_running(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    environ: dict[str, str] = {}
    platform.return_freed_memory(environ, FakeExec(OSError("no")))
    assert environ[NAME] == VALUE  # and no second attempt


def test_relaunch_command_repeats_this_one(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "orig_argv", ["python3", "-m", "seal", "report.pdf"])
    assert platform.relaunch_command() == [sys.executable, "-m", "seal", "report.pdf"]
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "argv", ["/Applications/Seal.app/Contents/MacOS/Seal", "a.seal"])
    assert platform.relaunch_command() == [sys.executable, "a.seal"]
