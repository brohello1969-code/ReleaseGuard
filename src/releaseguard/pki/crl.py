"""Signed certificate revocation lists (CRLs).

Each CA publishes a CRL signed with its own key: the Root CA lists revoked
Intermediates, and the Intermediate CA lists revoked publisher/approver
certificates. A CRL has a ``next_update`` time; after it the CRL is stale and the
updater must refuse to trust it.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable
from dataclasses import dataclass

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

__all__ = [
    "CRL_VALIDITY",
    "Revocation",
    "create_crl",
    "crl_to_pem",
    "load_crl_pem",
    "revocation_reason",
]

CRL_VALIDITY = dt.timedelta(days=7)


@dataclass(frozen=True)
class Revocation:
    """One CRL entry: which certificate, when, and why."""

    serial: int
    date: dt.datetime
    reason: x509.ReasonFlags = x509.ReasonFlags.unspecified


def create_crl(
    ca_key: Ed25519PrivateKey,
    ca_cert: x509.Certificate,
    revoked: Iterable[int | Revocation] = (),
    crl_number: int = 1,
    validity: dt.timedelta = CRL_VALIDITY,
    now: dt.datetime | None = None,
) -> x509.CertificateRevocationList:
    """Build and sign a CRL listing ``revoked`` (serial numbers or :class:`Revocation`).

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
    entries: dict[int, Revocation] = {}
    for item in revoked:
        entry = item if isinstance(item, Revocation) else Revocation(item, now)
        entries.setdefault(entry.serial, entry)
    for entry in sorted(entries.values(), key=lambda e: e.serial):
        rb = (
            x509.RevokedCertificateBuilder().serial_number(entry.serial).revocation_date(entry.date)
        )
        if entry.reason is not x509.ReasonFlags.unspecified:
            rb = rb.add_extension(x509.CRLReason(entry.reason), critical=False)
        builder = builder.add_revoked_certificate(rb.build())
    return builder.sign(ca_key, algorithm=None)


def revocation_reason(revoked: x509.RevokedCertificate) -> x509.ReasonFlags:
    """The reason code on a CRL entry (``unspecified`` if none)."""
    try:
        return revoked.extensions.get_extension_for_class(x509.CRLReason).value.reason
    except x509.ExtensionNotFound:
        return x509.ReasonFlags.unspecified


def crl_to_pem(crl: x509.CertificateRevocationList) -> bytes:
    return crl.public_bytes(serialization.Encoding.PEM)


def load_crl_pem(data: bytes) -> x509.CertificateRevocationList:
    return x509.load_pem_x509_crl(data)
