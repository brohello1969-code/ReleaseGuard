"""Tests for hybrid (X25519 + HKDF + AES-256-GCM) encryption."""

import io
import json
import struct

import pytest

from releaseguard.crypto import hybrid, keys


def enc(data: bytes, recipients, chunk_size=hybrid.CHUNK_SIZE) -> bytes:
    out = io.BytesIO()
    hybrid.encrypt_stream(io.BytesIO(data), out, [r.public_key() for r in recipients], chunk_size)
    return out.getvalue()


def dec(blob: bytes, key) -> bytes:
    out = io.BytesIO()
    hybrid.decrypt_stream(io.BytesIO(blob), out, key)
    return out.getvalue()


@pytest.fixture
def bob():
    return keys.generate_encryption_key()


@pytest.mark.parametrize("size", [0, 1, 99, 100, 101, 1000, 100_000])
def test_round_trip_sizes(bob, size) -> None:
    data = bytes(i % 251 for i in range(size))
    assert dec(enc(data, [bob], chunk_size=100), bob) == data


def test_default_chunk_size_round_trip(bob) -> None:
    data = b"x" * (hybrid.CHUNK_SIZE * 2 + 5)
    assert dec(enc(data, [bob]), bob) == data


def test_ciphertext_hides_plaintext(bob) -> None:
    data = b"SECRET BUILD " * 100
    blob = enc(data, [bob])
    assert b"SECRET" not in blob
    assert enc(data, [bob]) != blob  # fresh key and nonces every time


def test_multiple_recipients(bob) -> None:
    carol, mallory = keys.generate_encryption_key(), keys.generate_encryption_key()
    blob = enc(b"private build", [bob, carol])
    assert dec(blob, bob) == b"private build"
    assert dec(blob, carol) == b"private build"
    with pytest.raises(hybrid.DecryptionError, match="not a recipient"):
        dec(blob, mallory)


def _split(blob: bytes):
    n = len(hybrid.MAGIC)
    (hlen,) = struct.unpack(">I", blob[n : n + 4])
    return blob[: n + 4], blob[n + 4 : n + 4 + hlen], blob[n + 4 + hlen :]


def _join(_start, header, body) -> bytes:
    return hybrid.MAGIC + struct.pack(">I", len(header)) + header + body


def test_flipped_ciphertext_bit_detected(bob) -> None:
    blob = bytearray(enc(b"A" * 1000, [bob], chunk_size=100))
    blob[-50] ^= 0x01
    with pytest.raises(hybrid.DecryptionError, match="tampered"):
        dec(bytes(blob), bob)


def test_truncation_at_chunk_boundary_detected(bob) -> None:
    blob = enc(b"A" * 1000, [bob], chunk_size=100)  # 10 full chunks + empty final one
    start, header, body = _split(blob)
    for cut in (116, 116 * 5, len(body) - 16):
        with pytest.raises(hybrid.DecryptionError):
            dec(start + header + body[:cut], bob)


def test_reordered_chunks_detected(bob) -> None:
    blob = enc(bytes(range(200)), [bob], chunk_size=100)
    start, header, body = _split(blob)
    swapped = body[116:232] + body[:116] + body[232:]
    with pytest.raises(hybrid.DecryptionError):
        dec(start + header + swapped, bob)


def test_header_change_detected(bob) -> None:
    carol = keys.generate_encryption_key()
    blob = enc(b"data", [bob, carol])
    _, header, body = _split(blob)
    doc = json.loads(header)
    doc["recipients"] = doc["recipients"][:1]  # drop Carol: header changes
    new_header = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()
    with pytest.raises(hybrid.DecryptionError, match="tampered"):
        dec(_join(None, new_header, body), bob)


def test_wrapped_key_tamper_detected(bob) -> None:
    _, header, body = _split(enc(b"data", [bob]))
    doc = json.loads(header)
    doc["recipients"][0]["epk"] = doc["recipients"][0]["epk"][::-1]
    new_header = json.dumps(doc).encode()
    with pytest.raises(hybrid.DecryptionError):
        dec(_join(None, new_header, body), bob)


@pytest.mark.parametrize("blob", [b"", b"hello world", hybrid.MAGIC + b"\xff\xff\xff\xff"])
def test_garbage_rejected(bob, blob) -> None:
    with pytest.raises(hybrid.DecryptionError):
        dec(blob, bob)


def test_no_recipients_rejected() -> None:
    with pytest.raises(ValueError):
        hybrid.encrypt_stream(io.BytesIO(b"x"), io.BytesIO(), [])
