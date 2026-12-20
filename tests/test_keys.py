"""Tests for Ed25519 / X25519 key pairs."""

import pytest

from releaseguard.crypto import keys


def test_sign_and_verify() -> None:
    priv = keys.generate_signing_key()
    sig = keys.sign(priv, b"release 1.2.3")
    assert len(sig) == 64
    assert keys.verify(priv.public_key(), sig, b"release 1.2.3")


def test_verify_rejects_changed_message() -> None:
    priv = keys.generate_signing_key()
    sig = keys.sign(priv, b"release 1.2.3")
    assert not keys.verify(priv.public_key(), sig, b"release 1.2.4")


def test_verify_rejects_other_key() -> None:
    sig = keys.sign(keys.generate_signing_key(), b"data")
    assert not keys.verify(keys.generate_signing_key().public_key(), sig, b"data")


def test_verify_rejects_flipped_signature_bit() -> None:
    priv = keys.generate_signing_key()
    sig = bytearray(keys.sign(priv, b"data"))
    sig[0] ^= 0x01
    assert not keys.verify(priv.public_key(), bytes(sig), b"data")


def test_x25519_key_agreement() -> None:
    alice, bob = keys.generate_encryption_key(), keys.generate_encryption_key()
    shared_a = alice.exchange(bob.public_key())
    shared_b = bob.exchange(alice.public_key())
    assert shared_a == shared_b
    assert len(shared_a) == 32


@pytest.mark.parametrize("factory", [keys.generate_signing_key, keys.generate_encryption_key])
def test_public_key_pem_round_trip(factory) -> None:
    pub = factory().public_key()
    loaded = keys.load_public_key_pem(keys.public_key_to_pem(pub))
    assert keys.public_key_to_raw(loaded) == keys.public_key_to_raw(pub)


@pytest.mark.parametrize("factory", [keys.generate_signing_key, keys.generate_encryption_key])
def test_private_key_raw_round_trip(factory) -> None:
    priv = factory()
    raw = keys.private_key_to_raw(priv)
    assert len(raw) == 32
    again = keys.load_private_key_raw(keys.key_type(priv), raw)
    assert keys.private_key_to_raw(again) == raw


def test_unknown_key_type_rejected() -> None:
    with pytest.raises(ValueError):
        keys.load_private_key_raw("rsa", b"\x00" * 32)
