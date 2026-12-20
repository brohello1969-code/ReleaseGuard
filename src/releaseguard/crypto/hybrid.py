"""Hybrid encryption for private builds.

How a file is encrypted for one or more recipients:

1. A fresh random 256-bit **content key** encrypts the file with **AES-256-GCM**.
   The file is processed in 64 KiB chunks (the "STREAM" construction), so huge
   builds never need to fit in memory. Each chunk's nonce holds a counter and a
   "last chunk" flag, so chunks cannot be reordered, dropped or cut off the end.
2. For each recipient, a fresh **ephemeral X25519** key pair is made. ECDH between
   the ephemeral private key and the recipient's public key gives a shared secret,
   and **HKDF-SHA256** turns it into a one-time *wrapping key*. The content key is
   encrypted (wrapped) under it with AES-256-GCM.
3. The header (recipient entries, chunk size, nonce prefix) is authenticated: its
   SHA-256 is part of every chunk's associated data.

Only someone holding a recipient's X25519 private key can unwrap the content key.
Encryption gives *confidentiality*, not *authenticity*: anyone can encrypt to a
public key. Authenticity comes from signing the encrypted file's manifest with
``scs sign`` / ``scs cosign``.

File layout::

    b"RGENC1\\n" | header length (4 bytes, big-endian) | header JSON | chunk | chunk | ...
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import struct
from collections.abc import Sequence
from typing import Any, BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from releaseguard.crypto.keys import public_key_to_raw

__all__ = ["MAGIC", "CHUNK_SIZE", "DecryptionError", "key_id", "encrypt_stream", "decrypt_stream"]

MAGIC = b"RGENC1\n"
FORMAT_VERSION = 1
CHUNK_SIZE = 64 * 1024
TAG_BYTES = 16
NONCE_PREFIX_BYTES = 7  # + 4-byte counter + 1-byte last flag = 12-byte GCM nonce
MAX_HEADER_BYTES = 1024 * 1024
MAX_CHUNK_SIZE = 16 * 1024 * 1024
WRAP_INFO = b"releaseguard/hybrid/v1/wrap"


class DecryptionError(Exception):
    """Not a recipient, wrong key, or the file was corrupted or tampered with."""


def key_id(public_key: X25519PublicKey) -> str:
    """Short fingerprint (first 8 bytes of SHA-256, hex) naming a recipient key."""
    return hashlib.sha256(public_key_to_raw(public_key)).hexdigest()[:16]


def _wrap_key(shared: bytes, epk: bytes, rpk: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=epk + rpk, info=WRAP_INFO).derive(shared)


def _chunk_nonce(prefix: bytes, counter: int, last: bool) -> bytes:
    if counter >= 2**32:
        raise ValueError("file too large for this chunk size")
    return prefix + struct.pack(">I", counter) + (b"\x01" if last else b"\x00")


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(value: Any) -> bytes:
    if not isinstance(value, str):
        raise DecryptionError("malformed header")
    try:
        return base64.b64decode(value, validate=True)
    except ValueError as exc:
        raise DecryptionError("malformed header") from exc


def encrypt_stream(
    src: BinaryIO,
    dst: BinaryIO,
    recipients: Sequence[X25519PublicKey],
    chunk_size: int = CHUNK_SIZE,
) -> None:
    """Encrypt everything in ``src`` to ``dst`` for each of ``recipients``."""
    if not recipients:
        raise ValueError("at least one recipient is needed")
    if not 1 <= chunk_size <= MAX_CHUNK_SIZE:
        raise ValueError("bad chunk size")

    content_key = AESGCM.generate_key(bit_length=256)
    entries = []
    for rpk in recipients:
        eph = X25519PrivateKey.generate()
        epk_raw, rpk_raw = public_key_to_raw(eph.public_key()), public_key_to_raw(rpk)
        wrap_nonce = secrets.token_bytes(12)
        wrapped = AESGCM(_wrap_key(eph.exchange(rpk), epk_raw, rpk_raw)).encrypt(
            wrap_nonce, content_key, WRAP_INFO + epk_raw + rpk_raw
        )
        entries.append(
            {
                "kid": key_id(rpk),
                "epk": _b64(epk_raw),
                "nonce": _b64(wrap_nonce),
                "wrapped_key": _b64(wrapped),
            }
        )
    prefix = secrets.token_bytes(NONCE_PREFIX_BYTES)
    header = json.dumps(
        {
            "version": FORMAT_VERSION,
            "cipher": "aes-256-gcm",
            "kdf": "x25519-hkdf-sha256",
            "chunk_size": chunk_size,
            "nonce_prefix": _b64(prefix),
            "recipients": entries,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")
    aad = hashlib.sha256(MAGIC + header).digest()

    dst.write(MAGIC + struct.pack(">I", len(header)) + header)
    aead = AESGCM(content_key)
    counter = 0
    chunk = src.read(chunk_size)
    while True:
        nxt = src.read(chunk_size)
        last = not nxt
        dst.write(aead.encrypt(_chunk_nonce(prefix, counter, last), chunk, aad))
        if last:
            return
        chunk, counter = nxt, counter + 1


def _read_exact(src: BinaryIO, n: int) -> bytes:
    data = src.read(n)
    if len(data) != n:
        raise DecryptionError("file is truncated")
    return data


def decrypt_stream(src: BinaryIO, dst: BinaryIO, private_key: X25519PrivateKey) -> None:
    """Decrypt ``src`` into ``dst``.

    Plaintext is written chunk by chunk as each chunk is authenticated. If this
    raises, whatever reached ``dst`` must be thrown away (the CLI writes to a
    temporary file and only renames it on success).
    """
    if src.read(len(MAGIC)) != MAGIC:
        raise DecryptionError("not a ReleaseGuard encrypted file")
    (header_len,) = struct.unpack(">I", _read_exact(src, 4))
    if header_len > MAX_HEADER_BYTES:
        raise DecryptionError("header too large")
    header_raw = _read_exact(src, header_len)
    try:
        header = json.loads(header_raw)
        chunk_size = header["chunk_size"]
        prefix = _unb64(header["nonce_prefix"])
        entries = header["recipients"]
        ok = (
            header["version"] == FORMAT_VERSION
            and isinstance(chunk_size, int)
            and 1 <= chunk_size <= MAX_CHUNK_SIZE
            and len(prefix) == NONCE_PREFIX_BYTES
            and isinstance(entries, list)
        )
    except (ValueError, KeyError, TypeError) as exc:
        raise DecryptionError("malformed header") from exc
    if not ok:
        raise DecryptionError("unsupported or malformed header")

    # Find our entry and unwrap the content key.
    rpk_raw = public_key_to_raw(private_key.public_key())
    my_kid = key_id(private_key.public_key())
    content_key = None
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("kid") != my_kid:
            continue
        epk_raw = _unb64(entry.get("epk"))
        try:
            shared = private_key.exchange(X25519PublicKey.from_public_bytes(epk_raw))
            content_key = AESGCM(_wrap_key(shared, epk_raw, rpk_raw)).decrypt(
                _unb64(entry.get("nonce")),
                _unb64(entry.get("wrapped_key")),
                WRAP_INFO + epk_raw + rpk_raw,
            )
            break
        except (InvalidTag, ValueError):
            continue
    if content_key is None:
        raise DecryptionError("this key is not a recipient of the file (or the file was altered)")

    aad = hashlib.sha256(MAGIC + header_raw).digest()
    aead = AESGCM(content_key)
    block = chunk_size + TAG_BYTES
    counter = 0
    chunk = src.read(block)
    if len(chunk) < TAG_BYTES:
        raise DecryptionError("file is truncated")
    while True:
        nxt = src.read(block)
        last = not nxt
        try:
            dst.write(aead.decrypt(_chunk_nonce(prefix, counter, last), chunk, aad))
        except InvalidTag as exc:
            raise DecryptionError("file was corrupted, truncated or tampered with") from exc
        if last:
            return
        if len(chunk) != block:
            raise DecryptionError("file was corrupted, truncated or tampered with")
        chunk, counter = nxt, counter + 1
