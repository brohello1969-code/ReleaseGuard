"""Certificate authorities: an offline Root CA and an online Intermediate CA.

The chain of trust is::

    Root CA (self-signed, offline)  ->  Intermediate CA (online)  ->  leaf (publisher / approver)

All keys are Ed25519. The Root CA key signs only the Intermediate CA certificate
and the Root's CRL, so it can stay on an air-gapped machine. Day-to-day leaf
certificates and revocations are handled by the Intermediate CA.
"""

from __future__ import annotations

import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.x509.oid import NameOID

from releaseguard.pki.roles import Role

__all__ = [
    "ROOT_VALIDITY",
    "INTERMEDIATE_VALIDITY",
    "LEAF_VALIDITY",
    "make_name",
    "create_root_ca",
    "create_intermediate_ca",
    "issue_certificate",
    "certificate_to_pem",
    "load_certificate_pem",
    "get_role",
]

ROOT_VALIDITY = dt.timedelta(days=3650)
INTERMEDIATE_VALIDITY = dt.timedelta(days=3 * 365)
LEAF_VALIDITY = dt.timedelta(days=365)

#: Certificates start slightly in the past so small clock differences don't reject them.
CLOCK_SKEW = dt.timedelta(minutes=5)

ORGANIZATION = "ReleaseGuard"


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def make_name(common_name: str, organization: str = ORGANIZATION) -> x509.Name:
    """Build an X.509 name such as ``CN=Alice, O=ReleaseGuard``."""
    if not common_name:
        raise ValueError("common_name must not be empty")
    return x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )


def _builder(
    subject: x509.Name,
    issuer: x509.Name,
    subject_key: Ed25519PublicKey,
    issuer_key: Ed25519PublicKey,
    validity: dt.timedelta,
    now: dt.datetime | None,
) -> x509.CertificateBuilder:
    start = (now or _now()) - CLOCK_SKEW
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(subject_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + CLOCK_SKEW + validity)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(subject_key), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key), critical=False
        )
    )


def _ca_key_usage() -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=False,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=True,
        crl_sign=True,
        encipher_only=False,
        decipher_only=False,
    )


def _require_ca(cert: x509.Certificate) -> None:
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound as exc:
        raise ValueError("issuer certificate is not a CA") from exc
    if not bc.ca:
        raise ValueError("issuer certificate is not a CA")


def create_root_ca(
    private_key: Ed25519PrivateKey,
    common_name: str = "ReleaseGuard Root CA",
    validity: dt.timedelta = ROOT_VALIDITY,
    now: dt.datetime | None = None,
) -> x509.Certificate:
    """Create the self-signed Root CA certificate (the trust anchor).

    ``path_length=1`` means at most one CA (the Intermediate) may sit below it.
    """
    name = make_name(common_name)
    public = private_key.public_key()
    return (
        _builder(name, name, public, public, validity, now)
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .add_extension(_ca_key_usage(), critical=True)
        .sign(private_key, algorithm=None)  # Ed25519 hashes internally
    )


def create_intermediate_ca(
    root_key: Ed25519PrivateKey,
    root_cert: x509.Certificate,
    intermediate_public_key: Ed25519PublicKey,
    common_name: str = "ReleaseGuard Intermediate CA",
    validity: dt.timedelta = INTERMEDIATE_VALIDITY,
    now: dt.datetime | None = None,
) -> x509.Certificate:
    """Have the Root CA sign the Intermediate CA certificate.

    ``path_length=0`` means the Intermediate may only issue leaf certificates.
    """
    _require_ca(root_cert)
    return (
        _builder(
            make_name(common_name),
            root_cert.subject,
            intermediate_public_key,
            root_key.public_key(),
            validity,
            now,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(_ca_key_usage(), critical=True)
        .sign(root_key, algorithm=None)
    )


def issue_certificate(
    ca_key: Ed25519PrivateKey,
    ca_cert: x509.Certificate,
    subject_public_key: Ed25519PublicKey,
    common_name: str,
    role: Role,
    validity: dt.timedelta = LEAF_VALIDITY,
    now: dt.datetime | None = None,
) -> x509.Certificate:
    """Issue a leaf certificate for a person with one role (publisher or approver).

    The key may only make digital signatures and cannot issue certificates.
    """
    _require_ca(ca_cert)
    if not isinstance(subject_public_key, Ed25519PublicKey):
        raise TypeError("leaf certificates must hold an Ed25519 signing key")
    return (
        _builder(
            make_name(common_name),
            ca_cert.subject,
            subject_public_key,
            ca_key.public_key(),
            validity,
            now,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([role.oid]), critical=True)
        .sign(ca_key, algorithm=None)
    )


def get_role(cert: x509.Certificate) -> Role | None:
    """Return the role in a leaf certificate, or ``None`` if it has none."""
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return None
    roles = {Role.from_oid(oid) for oid in eku} - {None}
    if len(roles) != 1:
        return None  # no role, or an ambiguous certificate with several
    return roles.pop()


def certificate_to_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def load_certificate_pem(data: bytes) -> x509.Certificate:
    return x509.load_pem_x509_certificate(data)
