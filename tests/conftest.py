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


@pytest.fixture(autouse=True)
def private_config_dir(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Never read or write the real preferences file."""
    monkeypatch.setenv("SEAL_CONFIG_DIR", str(tmp_path_factory.mktemp("config")))


@pytest.fixture(autouse=True)
def no_relaunch(monkeypatch: pytest.MonkeyPatch) -> None:
    """Opening the app on macOS may restart the process (platform.return_freed_memory);
    in tests that would restart pytest. Start as if the setting were already on."""
    from seal.platform import MALLOC_SETTING

    monkeypatch.setenv(*MALLOC_SETTING)
