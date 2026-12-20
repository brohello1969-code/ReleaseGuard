"""Streamed SHA-256 hashing.

Files are read in fixed-size chunks, so a multi-gigabyte release never has to fit
in memory.
"""

from __future__ import annotations

import hashlib
import hmac
from pathlib import Path
from typing import BinaryIO

__all__ = ["CHUNK_SIZE", "sha256_bytes", "sha256_stream", "sha256_file", "digests_equal"]

#: Bytes read per step (1 MiB).
CHUNK_SIZE = 1024 * 1024


def sha256_bytes(data: bytes) -> str:
    """Return the hex SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def sha256_stream(stream: BinaryIO, chunk_size: int = CHUNK_SIZE) -> str:
    """Return the hex SHA-256 digest of everything left in a binary stream."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    digest = hashlib.sha256()
    while chunk := stream.read(chunk_size):
        digest.update(chunk)
    return digest.hexdigest()


def sha256_file(path: str | Path, chunk_size: int = CHUNK_SIZE) -> str:
    """Return the hex SHA-256 digest of a file, read in chunks."""
    with Path(path).open("rb") as f:
        return sha256_stream(f, chunk_size)


def digests_equal(a: str, b: str) -> bool:
    """Compare two hex digests in constant time (case-insensitive)."""
    return hmac.compare_digest(a.lower().encode(), b.lower().encode())
