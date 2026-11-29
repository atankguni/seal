"""Typing helpers that Python 3.10's `typing` module lacks."""

from __future__ import annotations

from typing import NoReturn


def assert_never(value: NoReturn) -> NoReturn:
    """Mark a branch that can't be reached once every case is handled.

    After `match mode:` with a case for every Mode member, mypy knows `mode`
    can no longer have any value, so `assert_never(mode)` type-checks. Add a
    Mode member without a case for it and mypy reports an error here.
    (typing.assert_never from Python 3.11, for 3.10.)
    """
    raise AssertionError(f"Unhandled value: {value!r}")
