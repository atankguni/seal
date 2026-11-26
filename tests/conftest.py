"""Shared test setup."""

from __future__ import annotations

import pytest

from seal.crypto import kdf


@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch: pytest.MonkeyPatch) -> None:
    """Cheapest allowed KDF settings for new files, so tests run fast.

    Decryption reads the settings from each file's header, so this changes
    nothing about how files are read.
    """
    monkeypatch.setattr(
        kdf, "DEFAULT_ARGON2", kdf.Argon2Params(memory_kib=8 * 1024, iterations=1, lanes=1)
    )
    monkeypatch.setattr(kdf, "DEFAULT_SCRYPT", kdf.ScryptParams(log2_n=14))
