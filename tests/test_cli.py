from __future__ import annotations

import io
import sys
from pathlib import Path

import pytest

from seal import cli, crypto
from seal.crypto import stream

PASSWORD = "correct horse battery"


def run(monkeypatch: pytest.MonkeyPatch, args: list[str], stdin: str = "") -> int:
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    return cli.main(args)


@pytest.fixture
def doc(tmp_path: Path) -> Path:
    f = tmp_path / "doc.txt"
    f.write_bytes(b"top secret\n" * 1000)
    return f


def test_round_trip_with_default_names(
    monkeypatch: pytest.MonkeyPatch, doc: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(monkeypatch, ["encrypt", str(doc), "--password-stdin"], PASSWORD + "\n") == 0
    enc = doc.with_name("doc.txt.seal")
    assert crypto.is_seal_file(enc)
    assert "The original file was not deleted" in capsys.readouterr().err

    original = doc.read_bytes()
    doc.unlink()
    assert run(monkeypatch, ["decrypt", str(enc), "--password-stdin"], PASSWORD + "\n") == 0
    assert doc.read_bytes() == original


def test_custom_output_and_windows_line_ending(
    monkeypatch: pytest.MonkeyPatch, doc: Path, tmp_path: Path
) -> None:
    out = tmp_path / "custom.bin"
    args = ["encrypt", str(doc), "-o", str(out), "--password-stdin", "-q"]
    assert run(monkeypatch, args, PASSWORD + "\r\n") == 0
    dec = tmp_path / "back.txt"
    args = ["decrypt", str(out), "-o", str(dec), "--password-stdin", "-q"]
    assert run(monkeypatch, args, PASSWORD) == 0
    assert dec.read_bytes() == doc.read_bytes()


def test_wrong_password_exit_code(
    monkeypatch: pytest.MonkeyPatch, doc: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run(monkeypatch, ["encrypt", str(doc), "--password-stdin", "-q"], PASSWORD)
    enc = doc.with_name("doc.txt.seal")
    out = doc.with_name("out.txt")
    args = ["decrypt", str(enc), "-o", str(out), "--password-stdin"]
    assert run(monkeypatch, args, "wrong password!!") == cli.EXIT_AUTH_FAILED
    assert "Wrong password" in capsys.readouterr().err
    assert not out.exists()


def test_existing_output_needs_force(monkeypatch: pytest.MonkeyPatch, doc: Path) -> None:
    enc = doc.with_name("doc.txt.seal")
    enc.write_bytes(b"old")
    args = ["encrypt", str(doc), "--password-stdin", "-q"]
    assert run(monkeypatch, args, PASSWORD) == cli.EXIT_ERROR
    assert enc.read_bytes() == b"old"
    assert run(monkeypatch, [*args, "--force"], PASSWORD) == cli.EXIT_OK
    assert crypto.is_seal_file(enc)


def test_encrypting_a_seal_file_needs_force(monkeypatch: pytest.MonkeyPatch, doc: Path) -> None:
    run(monkeypatch, ["encrypt", str(doc), "--password-stdin", "-q"], PASSWORD)
    enc = doc.with_name("doc.txt.seal")
    args = ["encrypt", str(enc), "--password-stdin", "-q"]
    assert run(monkeypatch, args, PASSWORD) == cli.EXIT_ERROR
    assert run(monkeypatch, [*args, "--force"], PASSWORD) == cli.EXIT_OK


def test_short_password_warns_but_works(
    monkeypatch: pytest.MonkeyPatch, doc: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(monkeypatch, ["encrypt", str(doc), "--password-stdin"], "short") == cli.EXIT_OK
    assert "Warning: This password is short (5 characters)" in capsys.readouterr().err
    assert doc.with_name("doc.txt.seal").exists()


def test_empty_password_rejected(monkeypatch: pytest.MonkeyPatch, doc: Path) -> None:
    assert run(monkeypatch, ["encrypt", str(doc), "--password-stdin"], "\n") == cli.EXIT_ERROR
    assert not doc.with_name("doc.txt.seal").exists()


def test_weak_password_warns(
    monkeypatch: pytest.MonkeyPatch, doc: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(monkeypatch, ["encrypt", str(doc), "--password-stdin"], "Password2026!") == 0
    assert "weak" in capsys.readouterr().err


def test_decrypt_non_seal_file(
    monkeypatch: pytest.MonkeyPatch, doc: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(monkeypatch, ["decrypt", str(doc), "--password-stdin"], PASSWORD) == cli.EXIT_ERROR
    assert "not a Seal file" in capsys.readouterr().err


def test_missing_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    args = ["encrypt", str(tmp_path / "nope.txt"), "--password-stdin"]
    assert run(monkeypatch, args, PASSWORD) == cli.EXIT_ERROR


def test_no_terminal_without_password_stdin(
    monkeypatch: pytest.MonkeyPatch, doc: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert run(monkeypatch, ["encrypt", str(doc)]) == cli.EXIT_ERROR
    assert "--password-stdin" in capsys.readouterr().err


def test_bad_arguments_use_argparse_exit_code(monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(SystemExit) as exc:
        run(monkeypatch, ["encrypt"])
    assert exc.value.code == cli.EXIT_USAGE


def test_interrupt_leaves_nothing(
    monkeypatch: pytest.MonkeyPatch, doc: Path, tmp_path: Path
) -> None:
    def interrupted(*args: object, **kwargs: object) -> None:
        raise KeyboardInterrupt

    # Ctrl-C while chunks are being written, i.e. after the temp file exists.
    monkeypatch.setattr(stream.ChunkEncryptor, "_emit", interrupted)
    args = ["encrypt", str(doc), "--password-stdin", "-q"]
    assert run(monkeypatch, args, PASSWORD) == cli.EXIT_INTERRUPTED
    assert not doc.with_name("doc.txt.seal").exists()
    assert not list(tmp_path.glob(".seal-*.tmp"))


@pytest.mark.parametrize("argv", [[], ["some-file.txt"]])
def test_no_command_opens_the_app(monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> None:
    opened: list[list[str]] = []
    fake_gui = type(sys)("seal.gui.app")
    fake_gui.main = lambda args: opened.append(args)  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "seal.gui.app", fake_gui)
    assert cli.main(argv) == cli.EXIT_OK
    assert opened == [argv]


# ------------------------------------------------- folders, names, keyfiles --


def test_folder_round_trip(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    folder = tmp_path / "Project"
    (folder / "src").mkdir(parents=True)
    (folder / "src" / "main.py").write_text("print('hi')")
    (folder / "README").write_text("read me")
    assert run(monkeypatch, ["encrypt", str(folder), "--password-stdin", "-q"], PASSWORD) == 0
    out = tmp_path / "restored"
    args = ["decrypt", str(tmp_path / "Project.seal"), "-o", str(out), "--password-stdin", "-q"]
    assert run(monkeypatch, args, PASSWORD) == 0
    assert (out / "src" / "main.py").read_text() == "print('hi')"
    assert (out / "README").read_text() == "read me"


def test_existing_folder_output_is_refused_even_with_force(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    folder = tmp_path / "Project"
    folder.mkdir()
    run(monkeypatch, ["encrypt", str(folder), "--password-stdin", "-q"], PASSWORD)
    args = ["decrypt", str(tmp_path / "Project.seal"), "--password-stdin", "-q", "--force"]
    assert run(monkeypatch, args, PASSWORD) == cli.EXIT_ERROR  # Project/ still exists


def test_hide_name_restores_original_name(
    monkeypatch: pytest.MonkeyPatch, doc: Path, tmp_path: Path
) -> None:
    original = doc.read_bytes()
    assert (
        run(monkeypatch, ["encrypt", str(doc), "--hide-name", "--password-stdin", "-q"], PASSWORD)
        == 0
    )
    hidden = [p for p in tmp_path.glob("*.seal")]
    assert len(hidden) == 1 and "doc" not in hidden[0].name
    doc.unlink()
    assert run(monkeypatch, ["decrypt", str(hidden[0]), "--password-stdin", "-q"], PASSWORD) == 0
    assert doc.read_bytes() == original  # restored as doc.txt


def test_hide_name_and_output_conflict(monkeypatch: pytest.MonkeyPatch, doc: Path) -> None:
    args = ["encrypt", str(doc), "--hide-name", "-o", "x.seal", "--password-stdin"]
    assert run(monkeypatch, args, PASSWORD) == cli.EXIT_ERROR


def test_decrypt_refuses_to_overwrite_original_without_force(
    monkeypatch: pytest.MonkeyPatch, doc: Path
) -> None:
    run(monkeypatch, ["encrypt", str(doc), "--password-stdin", "-q"], PASSWORD)
    args = ["decrypt", str(doc.with_name("doc.txt.seal")), "--password-stdin", "-q"]
    assert run(monkeypatch, args, PASSWORD) == cli.EXIT_ERROR  # doc.txt still exists
    assert run(monkeypatch, [*args, "--force"], PASSWORD) == cli.EXIT_OK


def test_keyfile(
    monkeypatch: pytest.MonkeyPatch, doc: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    key = tmp_path / "key.png"
    key.write_bytes(b"\x89PNG not really")
    args = ["encrypt", str(doc), "--keyfile", str(key), "--password-stdin"]
    assert run(monkeypatch, args, PASSWORD) == 0
    assert "Keep the keyfile safe" in capsys.readouterr().err
    enc, out = str(doc.with_name("doc.txt.seal")), str(tmp_path / "out.txt")

    base = ["decrypt", enc, "-o", out, "--password-stdin", "-q"]
    assert run(monkeypatch, base, PASSWORD) == cli.EXIT_ERROR
    assert "--keyfile" in capsys.readouterr().err
    wrong = tmp_path / "wrong.png"
    wrong.write_bytes(b"other")
    assert run(monkeypatch, [*base, "-k", str(wrong)], PASSWORD) == cli.EXIT_AUTH_FAILED
    assert run(monkeypatch, [*base, "-k", str(key)], PASSWORD) == cli.EXIT_OK
    assert Path(out).read_bytes() == doc.read_bytes()


def test_v1_file_decrypts_with_cli(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fixture = Path(__file__).parent / "fixtures" / "v1-three-chunks.seal"
    out = tmp_path / "v1.bin"
    args = ["decrypt", str(fixture), "-o", str(out), "--password-stdin", "-q"]
    assert run(monkeypatch, args, "fixture password 1") == cli.EXIT_OK
    assert out.stat().st_size == 2 * 64 * 1024 + 1234


# --------------------------------------------------------- info, verify, rekey --


def _encrypted(monkeypatch: pytest.MonkeyPatch, doc: Path, *extra: str) -> Path:
    assert run(monkeypatch, ["encrypt", str(doc), "--password-stdin", "-q", *extra], PASSWORD) == 0
    return doc.with_name("doc.txt.seal")


def test_info(
    monkeypatch: pytest.MonkeyPatch, doc: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    enc = _encrypted(monkeypatch, doc)
    capsys.readouterr()
    assert run(monkeypatch, ["info", str(enc)]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "format version 2" in out and "Keyfile: not used" in out
    assert run(monkeypatch, ["info", str(doc)]) == cli.EXIT_ERROR  # not a Seal file


def test_verify(
    monkeypatch: pytest.MonkeyPatch, doc: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    enc = _encrypted(monkeypatch, doc)
    before = sorted(tmp_path.iterdir())
    assert run(monkeypatch, ["verify", str(enc), "--password-stdin"], PASSWORD) == cli.EXIT_OK
    assert 'OK: the password is correct and the file is intact (file "doc.txt")' in (
        capsys.readouterr().err
    )
    assert run(monkeypatch, ["verify", str(enc), "--password-stdin"], "nope") == (
        cli.EXIT_AUTH_FAILED
    )
    assert sorted(tmp_path.iterdir()) == before


def test_rekey_in_place(monkeypatch: pytest.MonkeyPatch, doc: Path) -> None:
    enc = _encrypted(monkeypatch, doc)
    new = "another long passphrase"
    args = ["rekey", str(enc), "--password-stdin", "-q"]
    assert run(monkeypatch, args, f"{PASSWORD}\n{new}\n") == cli.EXIT_OK
    verify = ["verify", str(enc), "--password-stdin", "-q"]
    assert run(monkeypatch, verify, PASSWORD) == cli.EXIT_AUTH_FAILED
    assert run(monkeypatch, verify, new) == cli.EXIT_OK


def test_rekey_wrong_password_and_empty_new_password(
    monkeypatch: pytest.MonkeyPatch, doc: Path
) -> None:
    enc = _encrypted(monkeypatch, doc)
    original = enc.read_bytes()
    args = ["rekey", str(enc), "--password-stdin", "-q"]
    assert run(monkeypatch, args, "wrong one!!\nanother long passphrase\n") == (
        cli.EXIT_AUTH_FAILED
    )
    assert run(monkeypatch, args, f"{PASSWORD}\n\n") == cli.EXIT_ERROR
    assert enc.read_bytes() == original


def test_rekey_output_needs_force(monkeypatch: pytest.MonkeyPatch, doc: Path) -> None:
    enc = _encrypted(monkeypatch, doc)
    target = doc.with_name("copy.seal")
    target.write_bytes(b"old")
    args = ["rekey", str(enc), "-o", str(target), "--password-stdin", "-q"]
    stdin = f"{PASSWORD}\nanother long passphrase\n"
    assert run(monkeypatch, args, stdin) == cli.EXIT_ERROR
    assert run(monkeypatch, [*args, "--force"], stdin) == cli.EXIT_OK
    assert crypto.is_seal_file(target)


def test_rekey_keyfile_kept_replaced_or_removed(
    monkeypatch: pytest.MonkeyPatch, doc: Path, tmp_path: Path
) -> None:
    key, key2 = tmp_path / "k1", tmp_path / "k2"
    key.write_bytes(b"first key")
    key2.write_bytes(b"second key")
    enc = _encrypted(monkeypatch, doc, "-k", str(key))
    stdin = f"{PASSWORD}\n{PASSWORD}\n"
    base = ["rekey", str(enc), "--password-stdin", "-q"]

    assert run(monkeypatch, base, stdin) == cli.EXIT_ERROR  # needs its keyfile
    assert run(monkeypatch, [*base, "-k", str(key)], stdin) == cli.EXIT_OK  # keeps it
    assert crypto.read_info(enc).needs_keyfile
    assert run(monkeypatch, [*base, "-k", str(key), "--new-keyfile", str(key2)], stdin) == 0
    verify = ["verify", str(enc), "--password-stdin", "-q", "-k"]
    assert run(monkeypatch, [*verify, str(key)], PASSWORD) == cli.EXIT_AUTH_FAILED
    assert run(monkeypatch, [*verify, str(key2)], PASSWORD) == cli.EXIT_OK
    assert run(monkeypatch, [*base, "-k", str(key2), "--remove-keyfile"], stdin) == 0
    assert not crypto.read_info(enc).needs_keyfile


def test_keyfile_inside_folder_refused(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    folder = tmp_path / "Project"
    folder.mkdir()
    (folder / "key").write_bytes(b"key")
    args = ["encrypt", str(folder), "-k", str(folder / "key"), "--password-stdin"]
    assert run(monkeypatch, args, PASSWORD) == cli.EXIT_ERROR
    assert "inside the folder" in capsys.readouterr().err
    assert not (tmp_path / "Project.seal").exists()


# ------------------------------------------------------------ --trash-original --


def test_trash_original(
    monkeypatch: pytest.MonkeyPatch, doc: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from seal import trash

    moved: list[Path] = []
    monkeypatch.setattr(trash, "move_to_trash", moved.append)
    args = ["encrypt", str(doc), "--trash-original", "--password-stdin"]
    assert run(monkeypatch, args, PASSWORD) == cli.EXIT_OK
    assert moved == [doc]
    assert "moved to the" in capsys.readouterr().err


def test_trash_original_kept_exit_code(
    monkeypatch: pytest.MonkeyPatch, doc: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from seal import platform, trash

    def fail(path: Path) -> None:
        raise platform.TrashError("it couldn't be moved to the Trash (test)")

    monkeypatch.setattr(trash, "move_to_trash", fail)
    args = ["encrypt", str(doc), "--trash-original", "--password-stdin"]
    assert run(monkeypatch, args, PASSWORD) == cli.EXIT_NOT_MOVED
    assert "but the original file was kept" in capsys.readouterr().err
    assert doc.exists() and crypto.is_seal_file(doc.with_name("doc.txt.seal"))


def test_trash_encrypted(
    monkeypatch: pytest.MonkeyPatch, doc: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from seal import trash

    enc = _encrypted(monkeypatch, doc)
    moved: list[Path] = []
    monkeypatch.setattr(trash, "move_to_trash", moved.append)
    out = tmp_path / "back.txt"
    args = ["decrypt", str(enc), "-o", str(out), "--trash-encrypted", "--password-stdin"]
    assert run(monkeypatch, args, PASSWORD) == cli.EXIT_OK
    assert moved == [enc] and out.read_bytes() == doc.read_bytes()
    assert "The encrypted file was moved to the" in capsys.readouterr().err


def test_trash_encrypted_not_on_failure(monkeypatch: pytest.MonkeyPatch, doc: Path) -> None:
    from seal import trash

    enc = _encrypted(monkeypatch, doc)
    moved: list[Path] = []
    monkeypatch.setattr(trash, "move_to_trash", moved.append)
    args = ["decrypt", str(enc), "-o", str(doc.with_name("x")), "--trash-encrypted"]
    assert run(monkeypatch, [*args, "--password-stdin"], "wrong!") == cli.EXIT_AUTH_FAILED
    assert moved == []


def test_trash_encrypted_kept_exit_code(
    monkeypatch: pytest.MonkeyPatch, doc: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from seal import platform, trash

    enc = _encrypted(monkeypatch, doc)

    def fail(path: Path) -> None:
        raise platform.TrashError("it couldn't be moved to the Trash (test)")

    monkeypatch.setattr(trash, "move_to_trash", fail)
    args = ["decrypt", str(enc), "-o", str(doc.with_name("y")), "--trash-encrypted"]
    assert run(monkeypatch, [*args, "--password-stdin"], PASSWORD) == cli.EXIT_NOT_MOVED
    assert "but the encrypted file was kept" in capsys.readouterr().err
    assert enc.exists()


def test_typed_args_reflect_the_command_line(tmp_path: Path) -> None:
    ns = cli._build_parser().parse_args(
        ["encrypt", str(tmp_path / "a.txt"), "--hide-name", "-k", str(tmp_path / "key")]
    )
    args = cli._typed_args(ns)
    assert args == cli.EncryptArgs(
        path=tmp_path / "a.txt", hide_name=True, keyfile=tmp_path / "key"
    )
    rekey = cli._typed_args(
        cli._build_parser().parse_args(["rekey", "f.seal", "--remove-keyfile", "-q"])
    )
    assert rekey == cli.RekeyArgs(path=Path("f.seal"), remove_keyfile=True, quiet=True)


def test_every_command_has_typed_args() -> None:
    for command in cli.COMMANDS:
        args = cli._typed_args(cli._build_parser().parse_args([command, "x.seal"]))
        assert args.path == Path("x.seal")


def test_macos_process_serial_number_is_ignored(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    sealed = tmp_path / "not-sealed.txt"
    sealed.write_text("plain")
    assert cli.main(["-psn_0_12345", "info", str(sealed)]) == cli.EXIT_ERROR
    assert "not a Seal file" in capsys.readouterr().err
