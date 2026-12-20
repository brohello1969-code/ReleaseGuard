"""Certificate chain verification, done the way the updater client will do it.

Given a leaf certificate, the Intermediate(s) that issued it, the pinned Root CA
certificate and the current CRLs, :func:`verify_chain` checks, failing closed:

1. **Chain**: each certificate is signed by the next, ending at the pinned Root.
2. **Validity**: every certificate, Root included, is inside its validity dates.
3. **Revocation**: every non-root certificate is checked against a CRL that is
   signed by its issuer and not expired. No usable CRL means failure.
4. **Constraints**: issuers are CAs allowed to sign certificates, path lengths are
   respected, and the leaf is a signing-only, non-CA certificate.
5. **Role**: the leaf carries exactly one ReleaseGuard role, and it is the role
   the caller asked for.

Any problem raises :class:`ChainVerificationError` with a plain reason.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidSignature

from releaseguard.pki.ca import get_role
from releaseguard.pki.crl import revocation_reason
from releaseguard.pki.roles import Role

__all__ = ["ChainVerificationError", "RevocationError", "VerifiedChain", "verify_chain"]


class ChainVerificationError(Exception):
    """The certificate chain must not be trusted."""


class RevocationError(ChainVerificationError):
    """A certificate is revoked, or revocation could not be checked (no current CRL)."""


@dataclass(frozen=True)
class VerifiedChain:
    leaf: x509.Certificate
    role: Role
    common_name: str


def _cn(cert: x509.Certificate) -> str:
    attrs = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    return str(attrs[0].value) if attrs else cert.subject.rfc4514_string()


def _check_dates(cert: x509.Certificate, now: dt.datetime) -> None:
    if now < cert.not_valid_before_utc:
        raise ChainVerificationError(f"certificate '{_cn(cert)}' is not valid yet")
    if now > cert.not_valid_after_utc:
        raise ChainVerificationError(f"certificate '{_cn(cert)}' has expired")


def _check_critical_extensions(cert: x509.Certificate) -> None:
    for ext in cert.extensions:
        if ext.critical and isinstance(ext.value, x509.UnrecognizedExtension):
            raise ChainVerificationError(
                f"certificate '{_cn(cert)}' has an unknown critical extension "
                f"{ext.oid.dotted_string}"
            )


def _check_signed_by(child: x509.Certificate, parent: x509.Certificate) -> None:
    try:
        child.verify_directly_issued_by(parent)
    except (ValueError, TypeError, InvalidSignature) as exc:
        raise ChainVerificationError(
            f"certificate '{_cn(child)}' was not issued by '{_cn(parent)}'"
        ) from exc


def _check_issuer(parent: x509.Certificate, cas_below: int) -> None:
    """``cas_below`` is how many CA certificates sit between ``parent`` and the leaf."""
    try:
        bc = parent.extensions.get_extension_for_class(x509.BasicConstraints).value
        ku = parent.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise ChainVerificationError(f"'{_cn(parent)}' is missing CA extensions") from exc
    if not bc.ca or not ku.key_cert_sign:
        raise ChainVerificationError(f"'{_cn(parent)}' is not allowed to issue certificates")
    if bc.path_length is not None and cas_below > bc.path_length:
        raise ChainVerificationError(f"'{_cn(parent)}' path length exceeded")


def _check_leaf(leaf: x509.Certificate, required_role: Role | None) -> Role:
    try:
        bc = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
        ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise ChainVerificationError("leaf certificate is missing required extensions") from exc
    if bc.ca:
        raise ChainVerificationError("leaf certificate must not be a CA")
    if not ku.digital_signature:
        raise ChainVerificationError("leaf certificate may not make signatures")
    role = get_role(leaf)
    if role is None:
        raise ChainVerificationError("leaf certificate has no ReleaseGuard role")
    if required_role is not None and role != required_role:
        raise ChainVerificationError(
            f"certificate '{_cn(leaf)}' has role '{role.value}', need '{required_role.value}'"
        )
    return role


def _crl_number(crl: x509.CertificateRevocationList) -> int:
    try:
        return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number
    except x509.ExtensionNotFound:
        return -1


def _check_revocation(
    cert: x509.Certificate,
    issuer: x509.Certificate,
    crls: Sequence[x509.CertificateRevocationList],
    now: dt.datetime,
) -> None:
    usable = [
        crl
        for crl in crls
        if crl.issuer == issuer.subject
        and crl.is_signature_valid(issuer.public_key())
        and crl.last_update_utc <= now
        and crl.next_update_utc is not None
        and now <= crl.next_update_utc
    ]
    if not usable:
        raise RevocationError(
            f"no valid, current CRL from '{_cn(issuer)}', cannot check revocation"
        )
    newest = max(usable, key=_crl_number)
    entry = newest.get_revoked_certificate_by_serial_number(cert.serial_number)
    if entry is not None:
        reason = revocation_reason(entry).value
        raise RevocationError(f"certificate '{_cn(cert)}' has been revoked ({reason})")


def verify_chain(
    leaf: x509.Certificate,
    intermediates: Sequence[x509.Certificate],
    trusted_root: x509.Certificate,
    crls: Iterable[x509.CertificateRevocationList],
    required_role: Role | None = None,
    now: dt.datetime | None = None,
) -> VerifiedChain:
    """Verify ``leaf -> intermediates[0] -> ... -> trusted_root``.

    ``intermediates`` is ordered from the leaf's issuer up to the certificate the
    Root signed. ``trusted_root`` is the Root CA certificate pinned in the app,
    never one received over the network.
    """
    now = now or dt.datetime.now(dt.UTC)
    crls = list(crls)
    chain = [leaf, *intermediates, trusted_root]

    # The pinned root must itself be a sound, self-signed CA.
    _check_signed_by(trusted_root, trusted_root)

    for cert in chain:
        _check_critical_extensions(cert)
        _check_dates(cert, now)

    for i in range(len(chain) - 1):
        child, parent = chain[i], chain[i + 1]
        _check_signed_by(child, parent)
        _check_issuer(parent, cas_below=i)  # i CAs sit between parent and leaf
        _check_revocation(child, parent, crls, now)

    role = _check_leaf(leaf, required_role)
    return VerifiedChain(leaf=leaf, role=role, common_name=_cn(leaf))
