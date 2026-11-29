from __future__ import annotations

import json
from pathlib import Path

import pytest

from seal import settings


def test_missing_or_broken_file_gives_defaults(tmp_path: Path) -> None:
    path = tmp_path / "settings.json"
    assert settings.load(path) == settings.Settings()
    for content in ("not json", "[1, 2]", '{"hide_name": "yes", "window_size": 5}'):
        path.write_text(content)
        assert settings.load(path) == settings.Settings()


def test_round_trip_and_unknown_keys(tmp_path: Path) -> None:
    path = tmp_path / "sub" / "settings.json"
    prefs = settings.Settings(hide_name=True, last_folder=str(tmp_path), window_size="600x700")
    settings.save(prefs, path)
    assert settings.load(path) == prefs
    data = json.loads(path.read_text())
    data["from_the_future"] = 1
    path.write_text(json.dumps(data))
    assert settings.load(path) == prefs
    assert not list(path.parent.glob(".settings-*"))


def test_save_failure_is_ignored(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x")
    settings.save(settings.Settings(), blocker / "settings.json")  # parent is a file


def test_window_size() -> None:
    assert settings.Settings(window_size="300x200").size((500, 600)) == (500, 600)
    assert settings.Settings(window_size="800x900").size((500, 600)) == (800, 900)
    for bad in ("", "800", "800x900+10+10", "-1x5", "big"):
        assert settings.Settings(window_size=bad).size((500, 600)) is None


def test_last_folder_must_exist(tmp_path: Path) -> None:
    assert settings.Settings(last_folder=str(tmp_path)).last_folder_path() == tmp_path
    assert settings.Settings(last_folder=str(tmp_path / "gone")).last_folder_path() is None
    assert settings.Settings().last_folder_path() is None


def test_config_dir_override(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("SEAL_CONFIG_DIR", str(tmp_path))
    assert settings.settings_path() == tmp_path / "settings.json"


def test_values_of_the_wrong_type_fall_back_to_defaults(tmp_path: Path) -> None:
    path = tmp_path / "settings.json"
    path.write_text('{"hide_name": "yes", "last_folder": 3, "window_size": "600x700"}')
    loaded = settings.load(path)
    assert loaded == settings.Settings(window_size="600x700")
