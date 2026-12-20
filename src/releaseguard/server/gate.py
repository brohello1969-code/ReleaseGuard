"""The publish gate and CRL handling, independent of HTTP.

A release is stored only if **all** of these pass:

1. The manifest parses strictly and names the uploaded file.
2. The uploaded file's size and SHA-256 match the manifest.
3. There is a valid publisher signature and a valid approver signature from two
   different people, each chaining to the pinned Root, unrevoked per the server's
   current CRLs, and the manifest has not expired.
4. The version is new and higher than every version already published under that
   name (no overwrites, no downgrades).
"""

from __future__ import annotations

import hashlib
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from sqlalchemy import select
from sqlalchemy.orm import Session

from releaseguard import pki
from releaseguard.crypto.hashing import digests_equal
from releaseguard.release import (
    Manifest,
    ManifestError,
    ReleaseVerificationError,
    SignatureBundle,
    verify_release,
)
from releaseguard.server.config import Settings
from releaseguard.server.db import Release, StoredCRL, version_key


class GateRejected(Exception):
    """The release (or CRL) was refused. The message says why."""


def current_crls(session: Session) -> list[x509.CertificateRevocationList]:
    return [pki.load_crl_pem(row.pem) for row in session.scalars(select(StoredCRL))]


@dataclass
class _Upload:
    path: Path
    size: int
    sha256: str


def _save_upload(src: BinaryIO, folder: Path, limit: int) -> _Upload:
    """Stream the upload to a temp file, hashing as it goes."""
    folder.mkdir(parents=True, exist_ok=True)
    digest, size = hashlib.sha256(), 0
    with tempfile.NamedTemporaryFile(dir=folder, delete=False, prefix=".upload-") as tmp:
        while chunk := src.read(1024 * 1024):
            size += len(chunk)
            if size > limit:
                tmp.close()
                Path(tmp.name).unlink(missing_ok=True)
                raise GateRejected("artifact is too large")
            digest.update(chunk)
            tmp.write(chunk)
    return _Upload(Path(tmp.name), size, digest.hexdigest())


def publish(
    session: Session,
    settings: Settings,
    artifact_name: str,
    artifact_stream: BinaryIO,
    manifest_json: bytes,
    signatures_json: bytes,
    uploaded_by: int,
) -> Release:
    """Run every gate check; store the release only if all pass."""
    try:
        manifest = Manifest.from_json(manifest_json)
        bundle = SignatureBundle.from_json(signatures_json)
    except (ManifestError, ReleaseVerificationError) as exc:
        raise GateRejected(str(exc)) from exc
    if artifact_name != manifest.artifact:
        raise GateRejected("uploaded file name does not match the manifest")

    upload = _save_upload(artifact_stream, settings.artifact_dir, settings.max_upload_bytes)
    try:
        if upload.size != manifest.size:
            raise GateRejected("artifact size does not match the manifest")
        if not digests_equal(upload.sha256, manifest.sha256):
            raise GateRejected("artifact SHA-256 does not match the manifest")
        try:
            result = verify_release(
                manifest, bundle, settings.trusted_root, current_crls(session), now=settings.now()
            )
        except ReleaseVerificationError as exc:
            raise GateRejected(str(exc)) from exc

        key = version_key(manifest.version_tuple)
        latest = session.scalars(
            select(Release)
            .where(Release.name == manifest.name)
            .order_by(Release.version_key.desc())
            .limit(1)
        ).first()
        if latest is not None and key <= latest.version_key:
            raise GateRejected(
                f"version {manifest.version} is not newer than published {latest.version}"
            )

        dest_dir = settings.artifact_dir / manifest.name / manifest.version
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / manifest.artifact
        if dest.exists():
            raise GateRejected("an artifact is already stored for this version")
        shutil.move(upload.path, dest)
    finally:
        upload.path.unlink(missing_ok=True)

    release = Release(
        name=manifest.name,
        version=manifest.version,
        version_key=key,
        artifact=manifest.artifact,
        sha256=manifest.sha256,
        size=manifest.size,
        manifest_json=manifest.to_json(),
        signatures_json=bundle.to_json(),
        publisher=result.signers[pki.Role.PUBLISHER].common_name,
        approver=result.signers[pki.Role.APPROVER].common_name,
        uploaded_by=uploaded_by,
        published_at=settings.now(),
    )
    session.add(release)
    session.flush()
    return release


def artifact_path(settings: Settings, release: Release) -> Path:
    return settings.artifact_dir / release.name / release.version / release.artifact


def update_crl(
    session: Session, settings: Settings, crl_pem: bytes, issuer_cert_pem: bytes
) -> StoredCRL:
    """Accept a new CRL if it is signed by the Root or an Intermediate the Root issued.

    The CRL number must go up, so an old CRL (from before a revocation) can never
    replace a newer one.
    """
    try:
        crl = pki.load_crl_pem(crl_pem)
        issuer = pki.load_certificate_pem(issuer_cert_pem)
    except ValueError as exc:
        raise GateRejected("could not parse the CRL or issuer certificate") from exc
    root = settings.trusted_root
    if issuer != root:
        try:
            issuer.verify_directly_issued_by(root)
        except (ValueError, TypeError, InvalidSignature) as exc:
            raise GateRejected("issuer certificate was not issued by the pinned Root") from exc
    if crl.issuer != issuer.subject or not crl.is_signature_valid(issuer.public_key()):
        raise GateRejected("CRL is not signed by that issuer")
    try:
        number = crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound as exc:
        raise GateRejected("CRL has no CRL number") from exc

    name = crl.issuer.rfc4514_string()
    row = session.scalars(select(StoredCRL).where(StoredCRL.issuer == name)).first()
    if row is not None and number <= row.crl_number:
        raise GateRejected(f"CRL number {number} is not newer than stored {row.crl_number}")
    if row is None:
        row = StoredCRL(issuer=name)
        session.add(row)
    row.crl_number = number
    row.pem = crl_pem
    row.issuer_cert_pem = issuer_cert_pem
    row.updated_at = settings.now()
    session.flush()
    return row
