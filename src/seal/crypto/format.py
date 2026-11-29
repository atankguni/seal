"""The .seal file format: headers (v1 and v2) and the v2 metadata block.

Version 2 layout (all integers big-endian):

    header (42 bytes, authenticated as associated data on every chunk)
        magic          4   b"SEAL"
        version        1   2
        flags          1   bit 0: a keyfile is required
        kdf_id         1   1 = scrypt, 2 = Argon2id
        kdf_params     8   per KDF, zero-padded (see kdf.py)
        salt          16   random per file
        nonce_prefix   7   random per file
        chunk_size     4   plaintext bytes per content chunk
    metadata chunk         1024 bytes of plaintext + 16-byte tag, chunk index 0
    content chunks         chunk index 1.., the last one flagged final

The metadata block holds the original name and whether the content is a single
file or a folder (tar archive). It has a fixed size so the encrypted file
doesn't reveal how long the original name was.

Version 1 (read-only now) has a 36-byte header with scrypt parameters, no
metadata block, and content chunks starting at index 0.
"""

from __future__ import annotations

import json
import re
import secrets
import struct
import sys
from dataclasses import dataclass
from enum import Enum
from typing import BinaryIO

from seal.crypto import kdf
from seal.crypto._binary import Reader
from seal.crypto.errors import InvalidHeaderError, NotASealFileError, UnsupportedVersionError

MAGIC = b"SEAL"
VERSION_1 = 1
VERSION_2 = 2
CURRENT_VERSION = VERSION_2

V1_HEADER_FORMAT = ">4sBBBBB16s7sI"
V1_HEADER_SIZE = struct.calcsize(V1_HEADER_FORMAT)  # 36
V2_HEADER_FORMAT = ">4sBBB8s16s7sI"
V2_HEADER_SIZE = struct.calcsize(V2_HEADER_FORMAT)  # 42

FLAG_KEYFILE = 0x01
KNOWN_FLAGS = FLAG_KEYFILE

SALT_SIZE = 16
NONCE_PREFIX_SIZE = 7
TAG_SIZE = 16
CHUNK_SIZE = 64 * 1024
MIN_CHUNK_SIZE, MAX_CHUNK_SIZE = 1024, 16 * 1024 * 1024

METADATA_SIZE = 1024  # fixed plaintext size of the metadata block
MAX_NAME_BYTES = 255  # common filesystem limit for one path component


class Kind(Enum):
    FILE = "file"
    FOLDER = "folder"


@dataclass(frozen=True)
class Header:
    version: int
    flags: int
    kdf: kdf.KdfParams
    salt: bytes
    nonce_prefix: bytes
    chunk_size: int
    raw: bytes  # exact bytes from/for the file; used as associated data

    @property
    def needs_keyfile(self) -> bool:
        return bool(self.flags & FLAG_KEYFILE)

    @property
    def size(self) -> int:
        return len(self.raw)

    @property
    def first_content_index(self) -> int:
        # v2 spends chunk index 0 on the metadata block.
        return 0 if self.version == VERSION_1 else 1


@dataclass(frozen=True)
class Metadata:
    kind: Kind
    name: str


# --------------------------------------------------------------------------- #
# Headers
# --------------------------------------------------------------------------- #


def new_header(params: kdf.KdfParams, needs_keyfile: bool) -> Header:
    """A fresh v2 header: new random salt and nonce prefix for every file."""
    flags = FLAG_KEYFILE if needs_keyfile else 0
    salt = secrets.token_bytes(SALT_SIZE)
    nonce_prefix = secrets.token_bytes(NONCE_PREFIX_SIZE)
    raw = struct.pack(
        V2_HEADER_FORMAT,
        MAGIC,
        VERSION_2,
        flags,
        params.kdf_id,
        params.pack(),
        salt,
        nonce_prefix,
        CHUNK_SIZE,
    )
    return Header(VERSION_2, flags, params, salt, nonce_prefix, CHUNK_SIZE, raw)


def read_header(f: BinaryIO) -> Header:
    """Read and validate an untrusted header. Runs before any expensive work."""
    start = f.read(len(MAGIC) + 1)
    if len(start) < len(MAGIC) or start[: len(MAGIC)] != MAGIC:
        raise NotASealFileError("This is not a Seal file.")
    if len(start) < len(MAGIC) + 1:
        raise InvalidHeaderError("The file is damaged: its header is incomplete.")

    version = start[len(MAGIC)]
    if version == VERSION_1:
        raw = start + f.read(V1_HEADER_SIZE - len(start))
        if len(raw) < V1_HEADER_SIZE:
            raise InvalidHeaderError("The file is damaged: its header is incomplete.")
        fields = Reader(raw)
        fields.take(len(MAGIC) + 1)  # magic, version: checked above
        kdf_id, log2_n, r, p = fields.u8(), fields.u8(), fields.u8(), fields.u8()
        salt, prefix, chunk_size = fields.take(16), fields.take(7), fields.u32()
        if kdf_id != kdf.KDF_SCRYPT:
            raise InvalidHeaderError("The file is damaged: unknown key derivation method.")
        params: kdf.KdfParams = kdf.validate_scrypt(kdf.ScryptParams(log2_n, r, p))
        flags = 0
    elif version == VERSION_2:
        raw = start + f.read(V2_HEADER_SIZE - len(start))
        if len(raw) < V2_HEADER_SIZE:
            raise InvalidHeaderError("The file is damaged: its header is incomplete.")
        fields = Reader(raw)
        fields.take(len(MAGIC) + 1)  # magic, version: checked above
        flags, kdf_id, packed = fields.u8(), fields.u8(), fields.take(kdf.PARAMS_SIZE)
        salt, prefix, chunk_size = fields.take(16), fields.take(7), fields.u32()
        if flags & ~KNOWN_FLAGS:
            raise UnsupportedVersionError("This file uses features from a newer version of Seal.")
        params = kdf.unpack_params(kdf_id, packed)
    else:
        raise UnsupportedVersionError("This file was made by a newer version of Seal.")

    if not MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE:
        raise InvalidHeaderError("The file is damaged: invalid chunk size.")
    return Header(version, flags, params, salt, prefix, chunk_size, raw)


# --------------------------------------------------------------------------- #
# Metadata block
# --------------------------------------------------------------------------- #


def safe_name(name: str) -> str | None:
    """Return `name` if it is a single, harmless path component, else None.

    The name comes from inside an encrypted file, so it is only as trustworthy
    as whoever made that file. Never let it point outside the output folder.
    """
    if not name or name in (".", "..") or len(name.encode("utf-8")) > MAX_NAME_BYTES:
        return None
    if any(c in "/\\" or ord(c) < 32 for c in name):
        return None
    if sys.platform == "win32":
        # Legal on macOS/Linux but not on Windows: keep the name, swap the characters.
        name = re.sub(r'[:*?"<>|]', "_", name).rstrip(" .")
        if not name:
            return None
    return name


def pack_metadata(meta: Metadata) -> bytes:
    body = json.dumps(
        {"kind": meta.kind.value, "name": meta.name}, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    if len(body) > METADATA_SIZE - 2:
        raise ValueError("metadata too large")
    # 2-byte length, the JSON, then zero padding to a fixed size.
    return struct.pack(">H", len(body)) + body + bytes(METADATA_SIZE - 2 - len(body))


def unpack_metadata(block: bytes, fallback_name: str) -> Metadata:
    """Parse an (already authenticated) metadata block.

    Unsafe or unreadable names are replaced by `fallback_name` rather than
    failing: the content itself is intact and worth recovering.
    """
    if len(block) != METADATA_SIZE:
        raise InvalidHeaderError("The file is damaged: invalid metadata.")
    length = Reader(block).u16()
    if length > METADATA_SIZE - 2:
        raise InvalidHeaderError("The file is damaged: invalid metadata.")
    try:
        fields = _json_object(block[2 : 2 + length].decode("utf-8"))
        kind_value = fields.get("kind")
        if not isinstance(kind_value, str):
            raise ValueError("kind")
        kind = Kind(kind_value)
    except ValueError:  # also UnicodeDecodeError and json.JSONDecodeError
        raise InvalidHeaderError("The file is damaged: invalid metadata.") from None
    name = fields.get("name")
    clean = safe_name(name) if isinstance(name, str) else None
    return Metadata(kind, clean or fallback_name)


def _json_object(text: str) -> dict[str, object]:
    """Parse a JSON object. Values are `object`: check each one's type before use."""
    parsed: object = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError("not a JSON object")
    return {str(key): value for key, value in parsed.items()}
