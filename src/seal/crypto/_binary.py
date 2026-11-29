"""Typed reading of fixed binary layouts (big-endian), for headers.

struct.unpack returns untyped values; reading field by field through this
class keeps every value typed and makes each field's size explicit where it
is read. The caller checks the length first (see Reader's docstring).
"""

from __future__ import annotations


class Reader:
    """Reads consecutive big-endian fields from `data`.

    Raises ValueError when reading past the end, but callers should check the
    length up front and report damage in their own words.
    """

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    def take(self, size: int) -> bytes:
        end = self._pos + size
        if end > len(self._data):
            raise ValueError("read past the end of the data")
        chunk = self._data[self._pos : end]
        self._pos = end
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")

    @property
    def remaining(self) -> int:
        return len(self._data) - self._pos
