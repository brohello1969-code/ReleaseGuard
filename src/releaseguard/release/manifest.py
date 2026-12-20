"""Release manifests.

A manifest describes exactly one release artifact::

    {
      "schema": 1,
      "name": "demo-app",
      "version": "1.2.0",
      "artifact": "demo-app-1.2.0.zip",
      "size": 48213,
      "sha256": "9f86d0...",
      "created": "2026-12-20T10:00:00Z",
      "expires": "2027-01-19T10:00:00Z"
    }

Signatures cover the manifest's *canonical* bytes (JSON with sorted keys and no
spaces), not the file on disk, so reformatting the file doesn't break a signature
but changing any value does. Parsing is strict: unknown or missing fields and wrong
types are rejected, so nothing unsigned can sneak in next to signed data.
"""

from __future__ import annotations

import datetime as dt
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from releaseguard.crypto.hashing import digests_equal, sha256_file

__all__ = [
    "SCHEMA_VERSION",
    "DEFAULT_VALIDITY",
    "ManifestError",
    "Manifest",
    "parse_version",
    "create_manifest",
    "check_artifact",
]

SCHEMA_VERSION = 1
DEFAULT_VALIDITY = dt.timedelta(days=30)

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_VERSION_RE = re.compile(r"^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_FIELDS = {"schema", "name", "version", "artifact", "size", "sha256", "created", "expires"}


class ManifestError(Exception):
    """The manifest is malformed, or the artifact does not match it."""


def parse_version(version: str) -> tuple[int, int, int]:
    """Parse ``MAJOR.MINOR.PATCH`` into a tuple that compares correctly (1.10.0 > 1.9.0)."""
    m = _VERSION_RE.match(version) if isinstance(version, str) else None
    if not m:
        raise ManifestError(f"version must look like 1.2.3, got {version!r}")
    return int(m[1]), int(m[2]), int(m[3])


def _fmt_time(t: dt.datetime) -> str:
    return t.astimezone(dt.UTC).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_time(value: Any, field: str) -> dt.datetime:
    if not isinstance(value, str):
        raise ManifestError(f"{field} must be a string")
    try:
        t = dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ManifestError(f"{field} must look like 2026-12-20T10:00:00Z") from exc
    return t.replace(tzinfo=dt.UTC)


@dataclass(frozen=True)
class Manifest:
    name: str
    version: str
    artifact: str
    size: int
    sha256: str
    created: dt.datetime
    expires: dt.datetime

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not _NAME_RE.match(self.name):
            raise ManifestError("name may only use letters, digits, '.', '_' and '-'")
        parse_version(self.version)
        # A bare file name only: the server and client must never follow a path.
        if not isinstance(self.artifact, str) or not _NAME_RE.match(self.artifact):
            raise ManifestError("artifact must be a plain file name")
        if isinstance(self.size, bool) or not isinstance(self.size, int) or self.size < 0:
            raise ManifestError("size must be a non-negative integer")
        if not isinstance(self.sha256, str) or not _SHA256_RE.match(self.sha256):
            raise ManifestError("sha256 must be 64 lowercase hex characters")
        if self.expires <= self.created:
            raise ManifestError("expires must be after created")

    @property
    def version_tuple(self) -> tuple[int, int, int]:
        return parse_version(self.version)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA_VERSION,
            "name": self.name,
            "version": self.version,
            "artifact": self.artifact,
            "size": self.size,
            "sha256": self.sha256,
            "created": _fmt_time(self.created),
            "expires": _fmt_time(self.expires),
        }

    def canonical_bytes(self) -> bytes:
        """The exact bytes that get signed."""
        return json.dumps(
            self.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")

    def to_json(self) -> bytes:
        """Human-friendly file contents."""
        return json.dumps(self.to_dict(), indent=2).encode("utf-8") + b"\n"

    @classmethod
    def from_dict(cls, data: Any) -> Manifest:
        if not isinstance(data, dict):
            raise ManifestError("manifest must be a JSON object")
        if set(data) != _FIELDS:
            missing, extra = _FIELDS - set(data), set(data) - _FIELDS
            raise ManifestError(
                f"bad manifest fields (missing {missing or '{}'}, extra {extra or '{}'})"
            )
        if data["schema"] != SCHEMA_VERSION:
            raise ManifestError("unsupported manifest schema")
        return cls(
            name=data["name"],
            version=data["version"],
            artifact=data["artifact"],
            size=data["size"],
            sha256=data["sha256"],
            created=_parse_time(data["created"], "created"),
            expires=_parse_time(data["expires"], "expires"),
        )

    @classmethod
    def from_json(cls, blob: bytes) -> Manifest:
        try:
            data = json.loads(blob)
        except (ValueError, UnicodeDecodeError) as exc:
            raise ManifestError("manifest is not valid JSON") from exc
        return cls.from_dict(data)


def create_manifest(
    artifact_path: str | Path,
    name: str,
    version: str,
    validity: dt.timedelta = DEFAULT_VALIDITY,
    now: dt.datetime | None = None,
) -> Manifest:
    """Hash an artifact and build its manifest."""
    path = Path(artifact_path)
    created = (now or dt.datetime.now(dt.UTC)).replace(microsecond=0)
    return Manifest(
        name=name,
        version=version,
        artifact=path.name,
        size=path.stat().st_size,
        sha256=sha256_file(path),
        created=created,
        expires=created + validity,
    )


def check_artifact(manifest: Manifest, artifact_path: str | Path) -> None:
    """Raise :class:`ManifestError` unless the file's size and SHA-256 match the manifest."""
    path = Path(artifact_path)
    if path.stat().st_size != manifest.size:
        raise ManifestError("artifact size does not match the manifest")
    if not digests_equal(sha256_file(path), manifest.sha256):
        raise ManifestError("artifact SHA-256 does not match the manifest")
