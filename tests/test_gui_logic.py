from __future__ import annotations

from pathlib import Path

import pytest

from seal import crypto
from seal.gui.logic import (
    ONE_AT_A_TIME,
    Mode,
    decrypt_destination,
    describe_result,
    initial_file_from_argv,
    mode_for_file,
    needs_keyfile,
    pick_dropped_path,
    suggest_output,
    validate_job,
)

PASSWORD = "a long passphrase"


def test_mode_labels_round_trip() -> None:
    assert [m.label for m in Mode] == ["Encrypt", "Decrypt", "Verify", "Change Password"]
    for mode in Mode:
        assert Mode.from_label(mode.label) is mode


@pytest.fixture
def plain_file(tmp_path: Path) -> Path:
    f = tmp_path / "doc.txt"
    f.write_text("hello")
    return f


@pytest.fixture
def seal_file(tmp_path: Path, plain_file: Path) -> Path:
    enc = tmp_path / "doc.txt.seal"
    crypto.encrypt_file(plain_file, enc, PASSWORD)
    return enc


@pytest.fixture
def keyfile(tmp_path: Path) -> Path:
    k = tmp_path / "key.bin"
    k.write_bytes(b"some key material")
    return k


# ------------------------------------------------------------------- outputs --


def test_suggest_output_encrypt(tmp_path: Path) -> None:
    assert suggest_output(tmp_path / "report.pdf", Mode.ENCRYPT) == tmp_path / "report.pdf.seal"
    assert suggest_output(tmp_path / "Photos", Mode.ENCRYPT) == tmp_path / "Photos.seal"


def test_suggest_output_hidden_name(tmp_path: Path) -> None:
    out = suggest_output(tmp_path / "report.pdf", Mode.ENCRYPT, hide_name=True)
    assert out.parent == tmp_path
    assert out.suffix == ".seal" and "report" not in out.name and len(out.stem) == 10


def test_suggest_output_decrypt_is_the_folder(tmp_path: Path) -> None:
    assert suggest_output(tmp_path / "x.seal", Mode.DECRYPT) == tmp_path


def test_decrypt_destination_never_overwrites(tmp_path: Path) -> None:
    meta = crypto.Metadata(crypto.Kind.FILE, "report.pdf")
    assert decrypt_destination(tmp_path, meta) == tmp_path / "report.pdf"
    (tmp_path / "report.pdf").write_text("existing")
    (tmp_path / "report (1).pdf").write_text("existing")
    assert decrypt_destination(tmp_path, meta) == tmp_path / "report (2).pdf"
    (tmp_path / "Photos").mkdir()
    folder = crypto.Metadata(crypto.Kind.FOLDER, "Photos")
    assert decrypt_destination(tmp_path, folder) == tmp_path / "Photos (1)"


# ---------------------------------------------------------- mode and keyfile --


def test_mode_for_file_uses_content_not_extension(tmp_path: Path) -> None:
    plain = tmp_path / "looks-encrypted.seal"
    plain.write_bytes(b"just text")
    src = tmp_path / "doc.txt"
    src.write_bytes(b"hello")
    enc = tmp_path / "renamed.txt"
    crypto.encrypt_file(src, enc, PASSWORD)
    assert mode_for_file(plain) is Mode.ENCRYPT
    assert mode_for_file(enc) is Mode.DECRYPT
    assert mode_for_file(tmp_path) is Mode.ENCRYPT  # folders are always encrypted


def test_needs_keyfile(tmp_path: Path, plain_file: Path, seal_file: Path, keyfile: Path) -> None:
    with_key = tmp_path / "k.seal"
    crypto.encrypt_file(plain_file, with_key, PASSWORD, keyfile=keyfile)
    assert needs_keyfile(with_key)
    assert not needs_keyfile(seal_file)
    assert not needs_keyfile(plain_file)


def test_initial_file_from_argv(tmp_path: Path) -> None:
    f = tmp_path / "a.txt"
    f.write_text("x")
    assert initial_file_from_argv([]) is None
    assert initial_file_from_argv(["-psn_0_12345", str(f)]) == f.resolve()
    assert initial_file_from_argv([str(tmp_path / "missing.txt")]) is None
    assert initial_file_from_argv([str(tmp_path)]) == tmp_path.resolve()


# -------------------------------------------------------------------- drops --


def test_pick_dropped_file_or_folder(plain_file: Path, tmp_path: Path) -> None:
    assert pick_dropped_path([str(plain_file)]) == (plain_file, None)
    assert pick_dropped_path([str(tmp_path)]) == (tmp_path, None)
    assert pick_dropped_path([]) == (None, None)


def test_pick_dropped_rejects_several(plain_file: Path, tmp_path: Path) -> None:
    assert pick_dropped_path([str(plain_file), str(tmp_path)]) == (None, ONE_AT_A_TIME)


def test_pick_dropped_missing(tmp_path: Path) -> None:
    path, message = pick_dropped_path([str(tmp_path / "gone.txt")])
    assert path is None and message is not None


# ------------------------------------------------------------- validate_job --


def test_valid_encrypt_job(plain_file: Path) -> None:
    out = plain_file.with_name("doc.txt.seal")
    assert validate_job(Mode.ENCRYPT, plain_file, out, PASSWORD, PASSWORD) is None


def test_valid_folder_encrypt_job(tmp_path: Path) -> None:
    folder = tmp_path / "Photos"
    folder.mkdir()
    assert validate_job(Mode.ENCRYPT, folder, tmp_path / "Photos.seal", PASSWORD, PASSWORD) is None


def test_valid_decrypt_job(seal_file: Path, tmp_path: Path) -> None:
    assert validate_job(Mode.DECRYPT, seal_file, tmp_path, PASSWORD, "") is None


def test_decrypt_output_must_be_a_folder(seal_file: Path, tmp_path: Path) -> None:
    error = validate_job(Mode.DECRYPT, seal_file, tmp_path / "missing", PASSWORD, "")
    assert error is not None and "folder" in error


@pytest.mark.parametrize(
    ("password", "confirmation", "message"),
    [
        ("", "", "enter a password"),
        (PASSWORD, PASSWORD + "x", "do not match"),
    ],
)
def test_encrypt_password_errors(
    plain_file: Path, password: str, confirmation: str, message: str
) -> None:
    out = plain_file.with_suffix(".seal")
    error = validate_job(Mode.ENCRYPT, plain_file, out, password, confirmation)
    assert error is not None and message in error


def test_decrypt_needs_password(seal_file: Path, tmp_path: Path) -> None:
    assert validate_job(Mode.DECRYPT, seal_file, tmp_path, "", "") == "Please enter the password."


def test_decrypt_rejects_non_seal_file(plain_file: Path, tmp_path: Path) -> None:
    error = validate_job(Mode.DECRYPT, plain_file, tmp_path, PASSWORD, "")
    assert error == "This is not a Seal file."


def test_decrypt_asks_for_missing_keyfile(tmp_path: Path, plain_file: Path, keyfile: Path) -> None:
    enc = tmp_path / "k.seal"
    crypto.encrypt_file(plain_file, enc, PASSWORD, keyfile=keyfile)
    error = validate_job(Mode.DECRYPT, enc, tmp_path, PASSWORD, "")
    assert error is not None and "keyfile" in error
    assert validate_job(Mode.DECRYPT, enc, tmp_path, PASSWORD, "", keyfile) is None


def test_missing_keyfile_reported(plain_file: Path, tmp_path: Path) -> None:
    out = plain_file.with_suffix(".seal")
    error = validate_job(
        Mode.ENCRYPT, plain_file, out, PASSWORD, PASSWORD, tmp_path / "missing.key"
    )
    assert error == "The keyfile does not exist."


@pytest.mark.parametrize(
    ("case", "message"),
    [
        ("missing_input", "does not exist"),
        ("output_is_folder", "is a folder"),
        ("same_file", "must be different"),
        ("missing_output_folder", "folder does not exist"),
        ("inside_folder", "outside the folder"),
    ],
)
def test_encrypt_path_errors(tmp_path: Path, plain_file: Path, case: str, message: str) -> None:
    folder = tmp_path / "Photos"
    folder.mkdir()
    in_path, out_path = {
        "missing_input": (tmp_path / "nope.txt", tmp_path / "nope.txt.seal"),
        "output_is_folder": (plain_file, folder),
        "same_file": (plain_file, plain_file),
        "missing_output_folder": (plain_file, tmp_path / "missing" / "x.seal"),
        "inside_folder": (folder, folder / "Photos.seal"),
    }[case]
    error = validate_job(Mode.ENCRYPT, in_path, out_path, PASSWORD, PASSWORD)
    assert error is not None and message in error


# ----------------------------------------------------------- describe_result --


def test_describe_results(tmp_path: Path) -> None:
    file_result = crypto.Result(tmp_path / "a.seal", crypto.Kind.FILE)
    folder_result = crypto.Result(tmp_path / "Photos.seal", crypto.Kind.FOLDER, skipped=2)
    assert describe_result(Mode.ENCRYPT, file_result) == (
        "Encrypted to a.seal. The original file was not deleted."
    )
    assert describe_result(Mode.ENCRYPT, folder_result) == (
        "Encrypted to Photos.seal. The original folder was not deleted. "
        "2 items were skipped (links or special files)."
    )
    restored = crypto.Result(tmp_path / "Photos", crypto.Kind.FOLDER)
    assert describe_result(Mode.DECRYPT, restored) == "Decrypted folder Photos."


def test_keyfile_inside_folder_reported(tmp_path: Path) -> None:
    folder = tmp_path / "Photos"
    folder.mkdir()
    key = folder / "key.jpg"
    key.write_bytes(b"jpeg")
    error = validate_job(Mode.ENCRYPT, folder, tmp_path / "Photos.seal", PASSWORD, PASSWORD, key)
    assert error is not None and "inside the folder" in error


def test_weak_password_is_not_blocked(plain_file: Path) -> None:
    out = plain_file.with_suffix(".seal")
    assert validate_job(Mode.ENCRYPT, plain_file, out, "abc", "abc") is None


def test_trash_messages(tmp_path: Path, plain_file: Path) -> None:
    from seal.gui.logic import describe_kept, trash_confirmation

    result = crypto.Result(tmp_path / "doc.txt.seal", crypto.Kind.FILE)
    assert describe_result(Mode.ENCRYPT, result, trashed=True).endswith(
        "The original file was moved to the Trash."
    ) or describe_result(Mode.ENCRYPT, result, trashed=True).endswith("Recycle Bin.")
    assert describe_kept(Mode.ENCRYPT, result, "it changed") == (
        "Encrypted to doc.txt.seal, but the original file was kept: it changed."
    )
    restored = crypto.Result(tmp_path / "Photos", crypto.Kind.FOLDER)
    assert describe_kept(Mode.DECRYPT, restored, "no Trash") == (
        "Decrypted folder to Photos, but the encrypted file was kept: no Trash."
    )
    assert describe_result(Mode.DECRYPT, restored, trashed=True).startswith(
        "Decrypted folder Photos. The encrypted file was moved to the "
    )
    text = trash_confirmation(plain_file)
    assert '"doc.txt"' in text and "remember the password" in text


# ------------------------------------------------- verify / change password --


def test_mode_properties() -> None:
    assert [m for m in Mode if m.has_output] == [Mode.ENCRYPT, Mode.DECRYPT]
    assert [m for m in Mode if m.sets_new_password] == [Mode.ENCRYPT, Mode.REKEY]
    assert not Mode.ENCRYPT.needs_seal_file and Mode.VERIFY.needs_seal_file


def test_seal_file_keeps_verify_and_rekey_modes(seal_file: Path, plain_file: Path) -> None:
    assert mode_for_file(seal_file, Mode.ENCRYPT) is Mode.DECRYPT
    assert mode_for_file(seal_file, Mode.VERIFY) is Mode.VERIFY
    assert mode_for_file(seal_file, Mode.REKEY) is Mode.REKEY
    assert mode_for_file(plain_file, Mode.REKEY) is Mode.ENCRYPT


def test_validate_verify(seal_file: Path, plain_file: Path) -> None:
    assert validate_job(Mode.VERIFY, seal_file, seal_file, PASSWORD, "") is None
    assert validate_job(Mode.VERIFY, seal_file, seal_file, "", "") == "Please enter the password."
    assert validate_job(Mode.VERIFY, plain_file, plain_file, PASSWORD, "") == (
        "This is not a Seal file."
    )


@pytest.mark.parametrize(
    ("current", "new", "confirm", "message"),
    [
        (PASSWORD, "new password 1", "new password 1", None),
        ("", "new password 1", "new password 1", "current password"),
        (PASSWORD, "", "", "new password"),
        (PASSWORD, "new password 1", "new password 2", "do not match"),
        (PASSWORD, "abc", "abc", None),  # weak is allowed
    ],
)
def test_validate_rekey(
    seal_file: Path, current: str, new: str, confirm: str, message: str | None
) -> None:
    error = validate_job(Mode.REKEY, seal_file, seal_file, current, confirm, new_password=new)
    if message is None:
        assert error is None
    else:
        assert error is not None and message in error


def test_validate_rekey_keyfiles(seal_file: Path, tmp_path: Path) -> None:
    def check(new_keyfile: Path) -> str | None:
        return validate_job(
            Mode.REKEY,
            seal_file,
            seal_file,
            PASSWORD,
            "n",
            new_password="n",
            new_keyfile=new_keyfile,
        )

    assert check(tmp_path / "missing.key") == "The keyfile does not exist."
    assert check(seal_file) == "The keyfile can't be the encrypted file itself."


def test_new_keyfile_for_rekey(tmp_path: Path) -> None:
    from seal.gui.logic import new_keyfile_for_rekey

    current, chosen = tmp_path / "old", tmp_path / "new"
    assert new_keyfile_for_rekey(True, True, current, chosen) == current
    assert new_keyfile_for_rekey(True, False, current, chosen) == chosen
    assert new_keyfile_for_rekey(True, False, current, None) is None
    assert new_keyfile_for_rekey(False, True, None, chosen) == chosen  # "keep" n/a
    assert new_keyfile_for_rekey(False, True, None, None) is None


def test_verify_and_rekey_messages(tmp_path: Path) -> None:
    from seal.gui.logic import describe_rekeyed, describe_verified

    assert describe_verified(crypto.Metadata(crypto.Kind.FOLDER, "Photos")) == (
        'The password is correct and the file is intact. It contains the folder "Photos".'
    )
    result = crypto.Result(tmp_path / "a.seal", crypto.Kind.FILE)
    base = "Password changed for a.seal. The old password no longer opens it."
    key = tmp_path / "k"
    assert describe_rekeyed(result, False, None, False) == base
    assert describe_rekeyed(result, True, None, False) == base + " It no longer needs a keyfile."
    assert describe_rekeyed(result, True, key, True) == base + " It still needs the same keyfile."
    assert describe_rekeyed(result, False, key, False).endswith(
        "It now needs the new keyfile: keep it safe."
    )
