"""Key pairs for ReleaseGuard.

Two kinds of key pair are used:

* **Ed25519** signing keys. Publishers and approvers sign release manifests with them.
* **X25519** encryption keys, used for key agreement (ECDH) when data has to be
  encrypted for one recipient.

All functions are thin wrappers around the ``cryptography`` library, so the
actual maths is done by a well-reviewed implementation.
"""

from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

__all__ = [
    "Ed25519PrivateKey",
    "Ed25519PublicKey",
    "X25519PrivateKey",
    "X25519PublicKey",
    "generate_signing_key",
    "generate_encryption_key",
    "sign",
    "verify",
    "public_key_to_pem",
    "load_public_key_pem",
    "public_key_to_raw",
    "private_key_to_raw",
    "load_private_key_raw",
]

PrivateKey = Ed25519PrivateKey | X25519PrivateKey
PublicKey = Ed25519PublicKey | X25519PublicKey

#: Names used in key files so the right loader is chosen.
KEY_TYPE_ED25519 = "ed25519"
KEY_TYPE_X25519 = "x25519"


def generate_signing_key() -> Ed25519PrivateKey:
    """Create a new random Ed25519 signing key."""
    return Ed25519PrivateKey.generate()


def generate_encryption_key() -> X25519PrivateKey:
    """Create a new random X25519 key-agreement key."""
    return X25519PrivateKey.generate()


def sign(private_key: Ed25519PrivateKey, data: bytes) -> bytes:
    """Return a 64-byte Ed25519 signature over ``data``."""
    return private_key.sign(data)


def verify(public_key: Ed25519PublicKey, signature: bytes, data: bytes) -> bool:
    """Return ``True`` if ``signature`` is valid for ``data``, otherwise ``False``."""
    try:
        public_key.verify(signature, data)
    except InvalidSignature:
        return False
    return True


def key_type(key: PrivateKey | PublicKey) -> str:
    """Return ``"ed25519"`` or ``"x25519"`` for a key object."""
    if isinstance(key, Ed25519PrivateKey | Ed25519PublicKey):
        return KEY_TYPE_ED25519
    if isinstance(key, X25519PrivateKey | X25519PublicKey):
        return KEY_TYPE_X25519
    raise TypeError(f"unsupported key type: {type(key).__name__}")


def public_key_to_pem(public_key: PublicKey) -> bytes:
    """Encode a public key as PEM (SubjectPublicKeyInfo)."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_public_key_pem(data: bytes) -> PublicKey:
    """Load an Ed25519 or X25519 public key from PEM."""
    key = serialization.load_pem_public_key(data)
    if not isinstance(key, Ed25519PublicKey | X25519PublicKey):
        raise ValueError("PEM does not contain an Ed25519 or X25519 public key")
    return key


def public_key_to_raw(public_key: PublicKey) -> bytes:
    """Return the 32 raw bytes of a public key."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def private_key_to_raw(private_key: PrivateKey) -> bytes:
    """Return the 32 raw secret bytes of a private key.

    Only the keystore should call this, and only to encrypt the result straight away.
    """
    return private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def load_private_key_raw(kind: str, raw: bytes) -> PrivateKey:
    """Rebuild a private key from its 32 raw bytes and its type name."""
    if kind == KEY_TYPE_ED25519:
        return Ed25519PrivateKey.from_private_bytes(raw)
    if kind == KEY_TYPE_X25519:
        return X25519PrivateKey.from_private_bytes(raw)
    raise ValueError(f"unknown key type: {kind!r}")
