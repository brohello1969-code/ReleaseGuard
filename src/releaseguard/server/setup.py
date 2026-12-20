"""Build :class:`Settings` from a data folder (used by ``scs server``)."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from releaseguard import keystore, pki
from releaseguard.crypto import keys
from releaseguard.server.config import Settings


def _secret_file(path: Path) -> bytes:
    """Read a random secret, creating it (owner-only) the first time."""
    if not path.exists():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(secrets.token_bytes(32))
    data = path.read_bytes()
    if len(data) < 32:
        raise ValueError(f"{path} is too short")
    return data


def open_settings(data_dir: Path, root_cert: Path, passphrase: str) -> Settings:
    """Load (or create on first run) the server's JWT secret and audit signing key."""
    data_dir.mkdir(parents=True, exist_ok=True)
    audit_path = data_dir / "audit.key"
    if audit_path.exists():
        audit_key = keystore.load_private_key(audit_path, passphrase)
        if not isinstance(audit_key, keys.Ed25519PrivateKey):
            raise ValueError("audit.key is not an Ed25519 key")
    else:
        audit_key = keys.generate_signing_key()
        keystore.save_private_key(audit_path, audit_key, passphrase)
        (data_dir / "audit.key.pub.pem").write_bytes(keys.public_key_to_pem(audit_key.public_key()))
    return Settings(
        data_dir=data_dir,
        trusted_root=pki.load_certificate_pem(root_cert.read_bytes()),
        jwt_secret=_secret_file(data_dir / "jwt.secret"),
        audit_key=audit_key,
    )
