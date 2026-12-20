"""Server settings."""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


@dataclass
class Settings:
    #: Where the SQLite database and uploaded artifacts live.
    data_dir: Path
    #: The pinned Root CA certificate. The publish gate trusts nothing else.
    trusted_root: x509.Certificate
    #: Secret for signing login tokens (HS256). At least 32 random bytes.
    jwt_secret: bytes
    #: Signs every audit log entry, so the log can't be edited without detection.
    audit_key: Ed25519PrivateKey
    token_lifetime: dt.timedelta = dt.timedelta(hours=1)
    #: Largest artifact the server accepts.
    max_upload_bytes: int = 512 * 1024 * 1024
    #: Lets tests pin the clock.
    clock: object = field(default=None)

    def __post_init__(self) -> None:
        if len(self.jwt_secret) < 32:
            raise ValueError("jwt_secret must be at least 32 bytes")
        self.data_dir = Path(self.data_dir)

    def now(self) -> dt.datetime:
        if callable(self.clock):
            return self.clock()
        return dt.datetime.now(dt.UTC)

    @property
    def db_url(self) -> str:
        return f"sqlite:///{self.data_dir / 'releaseguard.db'}"

    @property
    def artifact_dir(self) -> Path:
        return self.data_dir / "artifacts"
