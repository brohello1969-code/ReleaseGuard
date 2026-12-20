"""Publisher and approver signatures on a manifest (two-person rule).

A release needs **two** signatures from **two different people**:

* the *publisher* (``scs sign``) who built it, and
* the *approver* (``scs cosign``) who reviewed it.

Each signature is an Ed25519 signature over::

    b"releaseguard/manifest/v1" 0x00 <role> 0x00 <canonical manifest bytes>

Putting the role inside the signed bytes means a publisher signature can never be
passed off as an approver signature, even by someone holding both roles' files.
Each signature entry also carries the signer's certificate and the Intermediate CA
certificate, so a verifier only needs the pinned Root and the CRLs.

The signatures file (JSON)::

    {"signatures": [
      {"role": "publisher", "signature": "<base64>",
       "certificate": "<PEM>", "chain": ["<PEM of the Intermediate>"]},
      {"role": "approver", ...}
    ]}
"""

from __future__ import annotations

import base64
import datetime as dt
import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from releaseguard.crypto import keys
from releaseguard.pki import (
    ChainVerificationError,
    Role,
    VerifiedChain,
    certificate_to_pem,
    get_role,
    load_certificate_pem,
    verify_chain,
)
from releaseguard.release.manifest import Manifest

__all__ = [
    "SIGNING_CONTEXT",
    "ReleaseVerificationError",
    "SignatureEntry",
    "SignatureBundle",
    "VerifiedRelease",
    "signing_message",
    "sign_manifest",
    "verify_signatures",
    "verify_release",
]

SIGNING_CONTEXT = b"releaseguard/manifest/v1"
CLOCK_SKEW = dt.timedelta(minutes=5)


class ReleaseVerificationError(Exception):
    """The release must not be trusted."""


def signing_message(manifest: Manifest, role: Role) -> bytes:
    """The bytes a signer of ``role`` signs for ``manifest``."""
    return b"\x00".join([SIGNING_CONTEXT, role.value.encode("ascii"), manifest.canonical_bytes()])


@dataclass(frozen=True)
class SignatureEntry:
    role: Role
    signature: bytes
    certificate: x509.Certificate
    chain: tuple[x509.Certificate, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role.value,
            "signature": base64.b64encode(self.signature).decode("ascii"),
            "certificate": certificate_to_pem(self.certificate).decode("ascii"),
            "chain": [certificate_to_pem(c).decode("ascii") for c in self.chain],
        }

    @classmethod
    def from_dict(cls, data: Any) -> SignatureEntry:
        try:
            return cls(
                role=Role(data["role"]),
                signature=base64.b64decode(data["signature"], validate=True),
                certificate=load_certificate_pem(data["certificate"].encode("ascii")),
                chain=tuple(load_certificate_pem(p.encode("ascii")) for p in data["chain"]),
            )
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise ReleaseVerificationError("malformed signature entry") from exc


@dataclass
class SignatureBundle:
    entries: list[SignatureEntry] = field(default_factory=list)

    def roles(self) -> set[Role]:
        return {e.role for e in self.entries}

    def add(self, entry: SignatureEntry) -> None:
        if entry.role in self.roles():
            raise ReleaseVerificationError(f"release already has a {entry.role.value} signature")
        self.entries.append(entry)

    def to_json(self) -> bytes:
        doc = {"signatures": [e.to_dict() for e in self.entries]}
        return json.dumps(doc, indent=2).encode("utf-8") + b"\n"

    @classmethod
    def from_json(cls, blob: bytes) -> SignatureBundle:
        try:
            doc = json.loads(blob)
            items = doc["signatures"]
            if not isinstance(items, list):
                raise TypeError
        except (ValueError, KeyError, TypeError, UnicodeDecodeError) as exc:
            raise ReleaseVerificationError("signatures file is malformed") from exc
        return cls([SignatureEntry.from_dict(i) for i in items])


def sign_manifest(
    manifest: Manifest,
    private_key: Ed25519PrivateKey,
    certificate: x509.Certificate,
    role: Role,
    chain: Sequence[x509.Certificate] = (),
) -> SignatureEntry:
    """Sign ``manifest`` in ``role``.

    Refuses if the key does not belong to the certificate, or the certificate is for
    a different role, so a signer finds mistakes before a verifier does.
    """
    if keys.public_key_to_raw(certificate.public_key()) != keys.public_key_to_raw(
        private_key.public_key()
    ):
        raise ValueError("private key does not match the certificate")
    if get_role(certificate) is not role:
        raise ValueError(f"certificate is not a {role.value} certificate")
    signature = keys.sign(private_key, signing_message(manifest, role))
    return SignatureEntry(
        role=role, signature=signature, certificate=certificate, chain=tuple(chain)
    )


@dataclass(frozen=True)
class VerifiedRelease:
    manifest: Manifest
    signers: dict[Role, VerifiedChain]


def _key_bytes(cert: x509.Certificate) -> bytes:
    return keys.public_key_to_raw(cert.public_key())  # type: ignore[arg-type]


def verify_signatures(
    manifest: Manifest,
    bundle: SignatureBundle,
    trusted_root: x509.Certificate,
    crls: Iterable[x509.CertificateRevocationList],
    required_roles: Sequence[Role] = (Role.PUBLISHER, Role.APPROVER),
    now: dt.datetime | None = None,
) -> dict[Role, VerifiedChain]:
    """Check one valid signature per required role, each from a different person.

    For each role: the certificate chain must verify (pinned root, dates, CRL,
    role) and the signature must be valid for this exact manifest.
    """
    crls = list(crls)
    result: dict[Role, VerifiedChain] = {}
    for role in required_roles:
        entries = [e for e in bundle.entries if e.role is role]
        if not entries:
            raise ReleaseVerificationError(f"missing {role.value} signature")
        if len(entries) > 1:
            raise ReleaseVerificationError(f"more than one {role.value} signature")
        entry = entries[0]
        try:
            chain = verify_chain(
                entry.certificate, entry.chain, trusted_root, crls, required_role=role, now=now
            )
        except ChainVerificationError as exc:
            raise ReleaseVerificationError(f"{role.value} certificate rejected: {exc}") from exc
        public_key = entry.certificate.public_key()
        if not isinstance(public_key, Ed25519PublicKey) or not keys.verify(
            public_key, entry.signature, signing_message(manifest, role)
        ):
            raise ReleaseVerificationError(f"{role.value} signature is not valid for this manifest")
        result[role] = chain

    # Two-person rule: the approver must be someone other than the publisher.
    signers = list(result.values())
    for i, a in enumerate(signers):
        for b in signers[i + 1 :]:
            if _key_bytes(a.leaf) == _key_bytes(b.leaf) or a.common_name == b.common_name:
                raise ReleaseVerificationError("publisher and approver must be different people")
    return result


def verify_release(
    manifest: Manifest,
    bundle: SignatureBundle,
    trusted_root: x509.Certificate,
    crls: Iterable[x509.CertificateRevocationList],
    now: dt.datetime | None = None,
) -> VerifiedRelease:
    """Verify both signatures and that the manifest is within its validity window."""
    now = now or dt.datetime.now(dt.UTC)
    if now > manifest.expires:
        raise ReleaseVerificationError("manifest has expired")
    if manifest.created > now + CLOCK_SKEW:
        raise ReleaseVerificationError("manifest is dated in the future")
    signers = verify_signatures(manifest, bundle, trusted_root, crls, now=now)
    return VerifiedRelease(manifest=manifest, signers=signers)
