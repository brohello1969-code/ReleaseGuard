"""Tests for the encrypted keystore."""

import base64
import json
import os
import stat

import pytest

from releaseguard import keystore
from releaseguard.crypto import keys

# Cheap Argon2 settings so the tests run fast. Real keystores use DEFAULT_PARAMS.
FAST = keystore.Argon2Params(time_cost=1, memory_cost=1024, parallelism=1)
PASS = "correct horse battery staple"


def _raw(priv) -> bytes:
    return keys.private_key_to_raw(priv)


@pytest.fixture
def signing_key():
    return keys.generate_signing_key()


@pytest.fixture
def blob(signing_key) -> bytes:
    return keystore.encrypt_private_key(signing_key, PASS, FAST)


def test_round_trip(signing_key, blob) -> None:
    loaded = keystore.decrypt_private_key(blob, PASS)
    assert isinstance(loaded, keys.Ed25519PrivateKey)
    assert _raw(loaded) == _raw(signing_key)


def test_round_trip_x25519() -> None:
    priv = keys.generate_encryption_key()
    loaded = keystore.decrypt_private_key(keystore.encrypt_private_key(priv, PASS, FAST), PASS)
    assert isinstance(loaded, keys.X25519PrivateKey)
    assert _raw(loaded) == _raw(priv)


def test_default_params_round_trip(signing_key) -> None:
    blob = keystore.encrypt_private_key(signing_key, PASS)
    header = json.loads(blob)
    assert header["kdf"]["name"] == "argon2id"
    assert header["kdf"]["memory_cost"] == 64 * 1024
    assert _raw(keystore.decrypt_private_key(blob, PASS)) == _raw(signing_key)


def test_private_key_not_stored_in_plaintext(signing_key, blob) -> None:
    raw = _raw(signing_key)
    assert raw not in blob
    assert base64.b64encode(raw) not in blob
    assert raw.hex().encode() not in blob


def test_same_key_encrypts_differently_each_time(signing_key, blob) -> None:
    again = keystore.encrypt_private_key(signing_key, PASS, FAST)
    assert json.loads(again)["kdf"]["salt"] != json.loads(blob)["kdf"]["salt"]
    assert json.loads(again)["ciphertext"] != json.loads(blob)["ciphertext"]


def test_wrong_passphrase_fails(blob) -> None:
    with pytest.raises(keystore.KeystoreDecryptionError):
        keystore.decrypt_private_key(blob, "wrong passphrase")


def test_empty_passphrase_rejected(signing_key) -> None:
    with pytest.raises(ValueError):
        keystore.encrypt_private_key(signing_key, "", FAST)


def _flip_b64(value: str) -> str:
    data = bytearray(base64.b64decode(value))
    data[0] ^= 0x01
    return base64.b64encode(bytes(data)).decode()


@pytest.mark.parametrize(
    "tamper",
    [
        pytest.param(lambda d: d.update(ciphertext=_flip_b64(d["ciphertext"])), id="ciphertext"),
        pytest.param(
            lambda d: d["cipher"].update(nonce=_flip_b64(d["cipher"]["nonce"])), id="nonce"
        ),
        pytest.param(lambda d: d["kdf"].update(salt=_flip_b64(d["kdf"]["salt"])), id="salt"),
        pytest.param(lambda d: d["kdf"].update(time_cost=2), id="kdf-params"),
        pytest.param(lambda d: d.update(key_type="x25519"), id="key-type"),
    ],
)
def test_tampered_keystore_fails(blob, tamper) -> None:
    document = json.loads(blob)
    tamper(document)
    with pytest.raises(keystore.KeystoreDecryptionError):
        keystore.decrypt_private_key(json.dumps(document).encode(), PASS)


def test_truncated_ciphertext_fails(blob) -> None:
    document = json.loads(blob)
    ct = base64.b64decode(document["ciphertext"])
    document["ciphertext"] = base64.b64encode(ct[:-1]).decode()
    with pytest.raises(keystore.KeystoreDecryptionError):
        keystore.decrypt_private_key(json.dumps(document).encode(), PASS)


@pytest.mark.parametrize(
    "bad",
    [
        b"not json",
        b"[]",
        b"{}",
        pytest.param(None, id="unknown-version"),
        pytest.param("huge-memory", id="huge-memory"),
    ],
)
def test_malformed_keystore_rejected(blob, bad) -> None:
    if bad is None:
        document = json.loads(blob)
        document["version"] = 99
        bad = json.dumps(document).encode()
    elif bad == "huge-memory":
        document = json.loads(blob)
        document["kdf"]["memory_cost"] = 1 << 40
        bad = json.dumps(document).encode()
    with pytest.raises(keystore.KeystoreFormatError):
        keystore.decrypt_private_key(bad, PASS)


def test_save_and_load_file(tmp_path, signing_key) -> None:
    path = tmp_path / "alice.key"
    keystore.save_private_key(path, signing_key, PASS, FAST)
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert _raw(keystore.load_private_key(path, PASS)) == _raw(signing_key)
    with pytest.raises(keystore.KeystoreDecryptionError):
        keystore.load_private_key(path, "nope")


def test_save_refuses_to_overwrite(tmp_path, signing_key) -> None:
    path = tmp_path / "alice.key"
    keystore.save_private_key(path, signing_key, PASS, FAST)
    with pytest.raises(FileExistsError):
        keystore.save_private_key(path, signing_key, PASS, FAST)
