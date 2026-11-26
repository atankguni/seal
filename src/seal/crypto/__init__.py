"""Seal's encryption: the .seal file format and operations on it.

No UI imports anywhere in this package, so it can be tested and reused
(GUI, command line) on its own.

    errors.py   exceptions with user-safe messages
    kdf.py      password (+ keyfile) -> key: Argon2id, scrypt
    format.py   headers (v1, v2) and the v2 metadata block
    stream.py   chunked AES-256-GCM streams, atomic output
    archive.py  folders as streamed tar archives
    api.py      the public operations below
"""

from seal.crypto.api import (
    MIN_PASSWORD_LENGTH,
    FileInfo,
    OutputChooser,
    ProgressCallback,
    Result,
    check_decrypt_input,
    check_encrypt_paths,
    check_keyfile,
    check_new_password,
    decrypt_file,
    encrypt_file,
    is_seal_file,
    read_info,
    rekey_file,
    verify_file,
)
from seal.crypto.errors import (
    AuthenticationError,
    CancelledError,
    InvalidHeaderError,
    KeyfileError,
    NotASealFileError,
    SealError,
    UnsupportedVersionError,
    WeakPasswordError,
)
from seal.crypto.format import Kind, Metadata

__all__ = [
    "MIN_PASSWORD_LENGTH",
    "AuthenticationError",
    "CancelledError",
    "FileInfo",
    "InvalidHeaderError",
    "KeyfileError",
    "Kind",
    "Metadata",
    "NotASealFileError",
    "OutputChooser",
    "ProgressCallback",
    "Result",
    "SealError",
    "UnsupportedVersionError",
    "WeakPasswordError",
    "check_decrypt_input",
    "check_encrypt_paths",
    "check_keyfile",
    "check_new_password",
    "decrypt_file",
    "encrypt_file",
    "is_seal_file",
    "read_info",
    "rekey_file",
    "verify_file",
]
