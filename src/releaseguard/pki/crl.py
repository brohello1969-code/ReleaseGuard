"""Signed certificate revocation lists (CRLs).

Each CA publishes a CRL signed with its own key: the Root CA lists revoked
Intermediates, and the Intermediate CA lists revoked publisher/approver
certificates. A CRL has a ``next_update`` time; after it the CRL is stale and the
updater must refuse to trust it.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

__all__ = ["CRL_VALIDITY", "create_crl", "crl_to_pem", "load_crl_pem"]

CRL_VALIDITY = dt.timedelta(days=7)


def create_crl(
    ca_key: Ed25519PrivateKey,
    ca_cert: x509.Certificate,
    revoked_serials: Iterable[int] = (),
    crl_number: int = 1,
    validity: dt.timedelta = CRL_VALIDITY,
    now: dt.datetime | None = None,
) -> x509.CertificateRevocationList:
    """Build and sign a CRL listing ``revoked_serials``.

    ``crl_number`` must go up every time a new CRL is published, so a client can
    tell an old CRL from a new one.
    """
    now = now or dt.datetime.now(dt.UTC)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_cert.subject)
        .last_update(now)
        .next_update(now + validity)
        .add_extension(x509.CRLNumber(crl_number), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
    )
    for serial in sorted(set(revoked_serials)):
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder().serial_number(serial).revocation_date(now).build()
        )
    return builder.sign(ca_key, algorithm=None)


def crl_to_pem(crl: x509.CertificateRevocationList) -> bytes:
    return crl.public_bytes(serialization.Encoding.PEM)


def load_crl_pem(data: bytes) -> x509.CertificateRevocationList:
    return x509.load_pem_x509_crl(data)
