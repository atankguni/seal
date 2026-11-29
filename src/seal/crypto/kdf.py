"""Turning a password (and optional keyfile) into a 256-bit key.

Two key derivation functions (KDFs) are supported:

* Argon2id (kdf_id 2): the default for new files when the installed
  `cryptography` supports it.
* scrypt (kdf_id 1): used by every version 1 file, and as the fallback for new
  files when Argon2id isn't available.

Parameters are stored in each file's header, so defaults can change without
breaking old files. Parameters read from a file are untrusted and validated
before use, so a crafted file can't make Seal allocate gigabytes of memory.
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import struct
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InternalError, UnsupportedAlgorithm
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from seal.crypto._binary import Reader
from seal.crypto.errors import InvalidHeaderError, KeyfileError, SealError

KEY_SIZE = 32  # AES-256
PARAMS_SIZE = 8  # bytes reserved for KDF parameters in a v2 header

KDF_SCRYPT = 1
KDF_ARGON2ID = 2

# Limits for parameters read from files.
MAX_KDF_MEMORY = 1024 * 1024 * 1024  # 1 GiB
SCRYPT_LOG2_N_RANGE = (14, 20)
SCRYPT_R_RANGE = (1, 16)
SCRYPT_P_RANGE = (1, 4)
ARGON2_MEMORY_KIB_RANGE = (8 * 1024, MAX_KDF_MEMORY // 1024)  # 8 MiB .. 1 GiB
ARGON2_ITERATIONS_RANGE = (1, 10)
ARGON2_LANES_RANGE = (1, 16)


@dataclass(frozen=True)
class ScryptParams:
    log2_n: int = 17  # N = 131072 -> ~128 MiB with r = 8
    r: int = 8
    p: int = 1

    kdf_id = KDF_SCRYPT
    name = "scrypt"

    def pack(self) -> bytes:
        return struct.pack(">BBB5x", self.log2_n, self.r, self.p)

    @property
    def memory_mib(self) -> int:
        return 128 * (1 << self.log2_n) * self.r // (1024 * 1024)

    def describe(self) -> str:
        return f"N=2^{self.log2_n}, r={self.r}, p={self.p} ({self.memory_mib} MiB)"


@dataclass(frozen=True)
class Argon2Params:
    memory_kib: int = 256 * 1024  # 256 MiB
    iterations: int = 3
    lanes: int = 4

    kdf_id = KDF_ARGON2ID
    name = "Argon2id"

    def pack(self) -> bytes:
        return struct.pack(">IBB2x", self.memory_kib, self.iterations, self.lanes)

    @property
    def memory_mib(self) -> int:
        return self.memory_kib // 1024

    def describe(self) -> str:
        return f"{self.memory_mib} MiB, {self.iterations} iterations, {self.lanes} lanes"


KdfParams = ScryptParams | Argon2Params

# Defaults for new files. Tests replace these with cheaper values.
DEFAULT_ARGON2 = Argon2Params()
DEFAULT_SCRYPT = ScryptParams()


@functools.cache
def argon2_available() -> bool:
    """Argon2id needs cryptography >= 44 built against OpenSSL >= 3.2."""
    try:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

        Argon2id(salt=b"\0" * 16, length=32, iterations=1, lanes=1, memory_cost=8).derive(b"")
    except (ImportError, UnsupportedAlgorithm):
        return False
    return True


def default_params() -> KdfParams:
    return DEFAULT_ARGON2 if argon2_available() else DEFAULT_SCRYPT


def _in_range(value: int, bounds: tuple[int, int]) -> bool:
    return bounds[0] <= value <= bounds[1]


def validate_scrypt(params: ScryptParams) -> ScryptParams:
    if not (
        _in_range(params.log2_n, SCRYPT_LOG2_N_RANGE)
        and _in_range(params.r, SCRYPT_R_RANGE)
        and _in_range(params.p, SCRYPT_P_RANGE)
        and 128 * (1 << params.log2_n) * params.r <= MAX_KDF_MEMORY
    ):
        raise InvalidHeaderError("The file is damaged: invalid key derivation settings.")
    return params


def validate_argon2(params: Argon2Params) -> Argon2Params:
    if not (
        _in_range(params.memory_kib, ARGON2_MEMORY_KIB_RANGE)
        and _in_range(params.iterations, ARGON2_ITERATIONS_RANGE)
        and _in_range(params.lanes, ARGON2_LANES_RANGE)
    ):
        raise InvalidHeaderError("The file is damaged: invalid key derivation settings.")
    return params


def unpack_params(kdf_id: int, raw: bytes) -> KdfParams:
    """Parse and validate the 8-byte parameter field of a v2 header."""
    if kdf_id == KDF_SCRYPT:
        fields = Reader(raw)
        log2_n, r, p, pad = fields.u8(), fields.u8(), fields.u8(), fields.take(5)
        if pad != bytes(5):
            raise InvalidHeaderError("The file is damaged: invalid key derivation settings.")
        return validate_scrypt(ScryptParams(log2_n, r, p))
    if kdf_id == KDF_ARGON2ID:
        fields = Reader(raw)
        memory_kib, iterations, lanes, pad = fields.u32(), fields.u8(), fields.u8(), fields.take(2)
        if pad != bytes(2):
            raise InvalidHeaderError("The file is damaged: invalid key derivation settings.")
        if not argon2_available():
            raise InvalidHeaderError(
                "This file uses Argon2id, which this installation doesn't support. "
                "Update the `cryptography` package."
            )
        return validate_argon2(Argon2Params(memory_kib, iterations, lanes))
    raise InvalidHeaderError("The file is damaged: unknown key derivation method.")


def normalize_password(password: str) -> str:
    # NFC: "é" typed as one code point (common on Windows/Linux) or as "e" +
    # combining accent (common on macOS) must derive the same key.
    return unicodedata.normalize("NFC", password)


def keyfile_secret(path: Path) -> bytes:
    """SHA-256 of the keyfile's contents (streamed, so any size works)."""
    digest = hashlib.sha256()
    size = 0
    try:
        with open(path, "rb") as f:
            while block := f.read(1024 * 1024):
                digest.update(block)
                size += len(block)
    except OSError:
        raise KeyfileError("The keyfile can't be read.") from None
    if size == 0:
        raise KeyfileError("The keyfile is empty. Choose a file with some content.")
    return digest.digest()


def derive_key(
    password: str, params: KdfParams, salt: bytes, keyfile: bytes | None = None
) -> bytes:
    """Derive the file key. `keyfile` is the output of keyfile_secret().

    With a keyfile, the KDF input is HMAC-SHA256(keyfile_secret, password):
    both are needed, and each guess still costs a full KDF run.
    """
    secret = normalize_password(password).encode("utf-8")
    if keyfile is not None:
        secret = hmac.new(keyfile, secret, hashlib.sha256).digest()

    try:
        if isinstance(params, Argon2Params):
            from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

            return Argon2id(
                salt=salt,
                length=KEY_SIZE,
                iterations=params.iterations,
                lanes=params.lanes,
                memory_cost=params.memory_kib,
            ).derive(secret)
        return Scrypt(
            salt=salt, length=KEY_SIZE, n=1 << params.log2_n, r=params.r, p=params.p
        ).derive(secret)
    except (MemoryError, InternalError):
        # The KDF's memory allocation failed (OpenSSL reports it as an internal error).
        raise SealError(
            f"Not enough free memory: this needs about {params.memory_mib} MiB. "
            "Close some apps and try again."
        ) from None
