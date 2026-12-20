"""Tests for streamed SHA-256."""

import hashlib
import io

import pytest

from releaseguard.crypto import hashing

EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_known_vectors() -> None:
    assert hashing.sha256_bytes(b"") == EMPTY
    assert hashing.sha256_bytes(b"abc") == ABC


def test_stream_matches_one_shot_for_any_chunk_size() -> None:
    data = bytes(range(256)) * 5000  # 1.28 MB, not a multiple of the chunk size
    expected = hashlib.sha256(data).hexdigest()
    for size in (1, 7, 4096, hashing.CHUNK_SIZE, len(data) + 1):
        assert hashing.sha256_stream(io.BytesIO(data), chunk_size=size) == expected


def test_file(tmp_path) -> None:
    path = tmp_path / "app.zip"
    path.write_bytes(b"abc")
    assert hashing.sha256_file(path) == ABC
    path.write_bytes(b"")
    assert hashing.sha256_file(path) == EMPTY


def test_one_changed_byte_changes_hash(tmp_path) -> None:
    path = tmp_path / "app.zip"
    path.write_bytes(b"A" * 10_000)
    before = hashing.sha256_file(path)
    path.write_bytes(b"A" * 9_999 + b"B")
    assert hashing.sha256_file(path) != before


def test_bad_chunk_size() -> None:
    with pytest.raises(ValueError):
        hashing.sha256_stream(io.BytesIO(b"x"), chunk_size=0)


def test_digests_equal() -> None:
    assert hashing.digests_equal(ABC, ABC.upper())
    assert not hashing.digests_equal(ABC, EMPTY)
