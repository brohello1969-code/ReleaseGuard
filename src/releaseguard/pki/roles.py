"""Roles carried inside ReleaseGuard certificates.

The role is stored in the standard X.509 v3 **Extended Key Usage** extension, which
exists for exactly this purpose: saying what a key may be used for. Each role has
its own object identifier (OID). The OIDs live under ``2.25.<uuid>``, the arc that
ITU-T X.667 lets anyone use without registering, so they cannot clash with real
OIDs.
"""

from __future__ import annotations

from enum import Enum

from cryptography.x509.oid import ObjectIdentifier

#: Root of ReleaseGuard's private OIDs (2.25 + a random UUID as an integer).
RELEASEGUARD_ARC = "2.25.103637515706935938498577354534829758502"


class Role(Enum):
    """What the holder of a leaf certificate is allowed to do."""

    #: Builds a release and signs its manifest (``scs sign``).
    PUBLISHER = "publisher"
    #: Reviews a release and adds the second signature (``scs cosign``).
    APPROVER = "approver"

    @property
    def oid(self) -> ObjectIdentifier:
        return _ROLE_OIDS[self]

    @classmethod
    def from_oid(cls, oid: ObjectIdentifier) -> Role | None:
        for role, role_oid in _ROLE_OIDS.items():
            if role_oid == oid:
                return role
        return None


_ROLE_OIDS = {
    Role.PUBLISHER: ObjectIdentifier(f"{RELEASEGUARD_ARC}.1.1"),
    Role.APPROVER: ObjectIdentifier(f"{RELEASEGUARD_ARC}.1.2"),
}
