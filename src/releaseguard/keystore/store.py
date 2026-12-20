"""Encrypted private key storage.

A private key is never written to disk in plaintext. To save it:

1. A random 16-byte salt is generated, and **Argon2id** turns the passphrase and
   salt into a 32-byte key. Argon2id is slow and memory-hard on purpose, so
   guessing passphrases offline is expensive.
2. The raw private key is encrypted with **AES-256-GCM** under that key, with a
   random 12-byte nonce.
3. The file header (format version, key type, KDF settings, salt, nonce) is passed
   to GCM as *associated data*. It stays readable but is authenticated, so
   changing any byte of the header or the ciphertext makes decryption fail.

A wrong passphrase and a tampered file both fail the GCM tag check. GCM cannot tell
the two apart, so both raise :class:`KeystoreDecryptionError`.

File format (JSON, binary fields are base64)::

    {
      "format": "releaseguard-keystore", "version": 1,
      "key_type": "ed25519",
      "kdf": {"name": "argon2id", "time_cost": 3, "memory_cost": 65536,
              "parallelism": 4, "salt": "..."},
      "cipher": {"name": "aes-256-gcm", "nonce": "..."},
      "ciphertext": "..."
    }
"""

from __future__ import annotations

import base64
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from releaseguard.crypto import keys

__all__ = [
    "Argon2Params",
    "DEFAULT_PARAMS",
    "KeystoreError",
    "KeystoreFormatError",
    "KeystoreDecryptionError",
    "encrypt_private_key",
    "decrypt_private_key",
    "save_private_key",
    "load_private_key",
]

FORMAT_NAME = "releaseguard-keystore"
FORMAT_VERSION = 1
SALT_BYTES = 16
NONCE_BYTES = 12
KEY_BYTES = 32  # AES-256

# Upper limits checked before running Argon2, so a crafted file cannot make the
# loader allocate gigabytes of memory or spin for minutes.
MAX_MEMORY_COST_KIB = 1024 * 1024  # 1 GiB
MAX_TIME_COST = 20
MAX_PARALLELISM = 16


class KeystoreError(Exception):
    """Base class for keystore errors."""


class KeystoreFormatError(KeystoreError):
    """The file is not a valid keystore (bad JSON, missing field, unknown version)."""


class KeystoreDecryptionError(KeystoreError):
    """Wrong passphrase, or the keystore has been tampered with."""


@dataclass(frozen=True)
class Argon2Params:
    """Argon2id cost settings. ``memory_cost`` is in KiB."""

    time_cost: int = 3
    memory_cost: int = 64 * 1024
    parallelism: int = 4

    def validate(self) -> None:
        if not 1 <= self.time_cost <= MAX_TIME_COST:
            raise KeystoreFormatError("argon2 time_cost out of range")
        if not 1 <= self.parallelism <= MAX_PARALLELISM:
            raise KeystoreFormatError("argon2 parallelism out of range")
        if not 8 * self.parallelism <= self.memory_cost <= MAX_MEMORY_COST_KIB:
            raise KeystoreFormatError("argon2 memory_cost out of range")


#: RFC 9106 "second recommended option": t=3, 64 MiB, p=4.
DEFAULT_PARAMS = Argon2Params()


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(text: Any) -> bytes:
    if not isinstance(text, str):
        raise KeystoreFormatError("expected a base64 string")
    try:
        return base64.b64decode(text, validate=True)
    except ValueError as exc:
        raise KeystoreFormatError("invalid base64") from exc


def _derive_key(passphrase: str | bytes, salt: bytes, params: Argon2Params) -> bytes:
    secret = passphrase.encode("utf-8") if isinstance(passphrase, str) else passphrase
    if not secret:
        raise ValueError("passphrase must not be empty")
    return hash_secret_raw(
        secret=secret,
        salt=salt,
        time_cost=params.time_cost,
        memory_cost=params.memory_cost,
        parallelism=params.parallelism,
        hash_len=KEY_BYTES,
        type=Type.ID,
    )


def _header_aad(header: dict[str, Any]) -> bytes:
    """Canonical bytes of the header, used as GCM associated data."""
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")


def encrypt_private_key(
    private_key: keys.PrivateKey,
    passphrase: str | bytes,
    params: Argon2Params = DEFAULT_PARAMS,
) -> bytes:
    """Encrypt a private key with a passphrase. Returns the keystore file contents."""
    params.validate()
    salt = secrets.token_bytes(SALT_BYTES)
    nonce = secrets.token_bytes(NONCE_BYTES)
    header = {
        "format": FORMAT_NAME,
        "version": FORMAT_VERSION,
        "key_type": keys.key_type(private_key),
        "kdf": {
            "name": "argon2id",
            "time_cost": params.time_cost,
            "memory_cost": params.memory_cost,
            "parallelism": params.parallelism,
            "salt": _b64e(salt),
        },
        "cipher": {"name": "aes-256-gcm", "nonce": _b64e(nonce)},
    }
    key = _derive_key(passphrase, salt, params)
    ciphertext = AESGCM(key).encrypt(
        nonce, keys.private_key_to_raw(private_key), _header_aad(header)
    )
    document = {**header, "ciphertext": _b64e(ciphertext)}
    return json.dumps(document, indent=2).encode("utf-8") + b"\n"


def _parse(blob: bytes) -> tuple[dict[str, Any], Argon2Params, bytes, bytes, bytes]:
    try:
        document = json.loads(blob)
    except (ValueError, UnicodeDecodeError) as exc:
        raise KeystoreFormatError("keystore is not valid JSON") from exc
    if not isinstance(document, dict):
        raise KeystoreFormatError("keystore must be a JSON object")
    try:
        ciphertext = _b64d(document.pop("ciphertext"))
        header = document
        if header["format"] != FORMAT_NAME or header["version"] != FORMAT_VERSION:
            raise KeystoreFormatError("unsupported keystore format or version")
        if header["key_type"] not in (keys.KEY_TYPE_ED25519, keys.KEY_TYPE_X25519):
            raise KeystoreFormatError("unknown key type")
        kdf, cipher = header["kdf"], header["cipher"]
        if kdf["name"] != "argon2id" or cipher["name"] != "aes-256-gcm":
            raise KeystoreFormatError("unsupported KDF or cipher")
        params = Argon2Params(
            time_cost=int(kdf["time_cost"]),
            memory_cost=int(kdf["memory_cost"]),
            parallelism=int(kdf["parallelism"]),
        )
        salt = _b64d(kdf["salt"])
        nonce = _b64d(cipher["nonce"])
    except (KeyError, TypeError, ValueError) as exc:
        raise KeystoreFormatError("keystore is missing or has invalid fields") from exc
    params.validate()
    if len(salt) != SALT_BYTES or len(nonce) != NONCE_BYTES:
        raise KeystoreFormatError("bad salt or nonce length")
    return header, params, salt, nonce, ciphertext


def decrypt_private_key(blob: bytes, passphrase: str | bytes) -> keys.PrivateKey:
    """Decrypt keystore contents made by :func:`encrypt_private_key`.

    Raises :class:`KeystoreDecryptionError` on a wrong passphrase or any tampering,
    and :class:`KeystoreFormatError` if the file is not a keystore at all.
    """
    header, params, salt, nonce, ciphertext = _parse(blob)
    key = _derive_key(passphrase, salt, params)
    try:
        raw = AESGCM(key).decrypt(nonce, ciphertext, _header_aad(header))
    except InvalidTag as exc:
        raise KeystoreDecryptionError(
            "could not decrypt keystore: wrong passphrase or file was modified"
        ) from exc
    return keys.load_private_key_raw(header["key_type"], raw)


def save_private_key(
    path: str | Path,
    private_key: keys.PrivateKey,
    passphrase: str | bytes,
    params: Argon2Params = DEFAULT_PARAMS,
) -> None:
    """Encrypt a private key and write it to ``path`` (owner read/write only).

    Refuses to overwrite an existing file.
    """
    blob = encrypt_private_key(private_key, passphrase, params)
    fd = os.open(Path(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(blob)


def load_private_key(path: str | Path, passphrase: str | bytes) -> keys.PrivateKey:
    """Read and decrypt a keystore file."""
    return decrypt_private_key(Path(path).read_bytes(), passphrase)
