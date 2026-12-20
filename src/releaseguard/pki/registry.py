"""A CA's own records: what it issued, what it revoked, and its CRL number.

Each CA (Root and Intermediate) keeps one small JSON file next to its certificate,
``<ca-cert>.db.json``. It is the CA operator's bookkeeping, not a security
boundary: clients never read it. What clients trust is the CRL, which is signed.

Key lifecycle operations built on it:

* **Revoke** a certificate, for example after a key compromise. The serial number
  goes on the next CRL and the CRL number goes up.
* **Rotate** a key: issue a new certificate (same name, same role) for a new key,
  and revoke the old one as ``superseded`` so the old key stops being accepted.
"""

from __future__ import annotations

import datetime as dt
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from releaseguard.pki.ca import create_intermediate_ca, get_role, issue_certificate
from releaseguard.pki.crl import CRL_VALIDITY, Revocation, create_crl

__all__ = ["IssuedRecord", "CARegistry", "registry_path", "rotate_certificate"]

REASONS = {r.value: r for r in x509.ReasonFlags}


def registry_path(ca_cert_path: str | Path) -> Path:
    p = Path(ca_cert_path)
    return p.with_name(p.name + ".db.json")


def _cn(cert: x509.Certificate) -> str:
    attrs = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    return str(attrs[0].value) if attrs else ""


def _iso(t: dt.datetime) -> str:
    return t.astimezone(dt.UTC).isoformat(timespec="seconds")


@dataclass
class IssuedRecord:
    serial: int
    common_name: str
    role: str  # "publisher", "approver" or "ca"
    not_after: str

    @classmethod
    def from_cert(cls, cert: x509.Certificate) -> IssuedRecord:
        role = get_role(cert)
        return cls(
            serial=cert.serial_number,
            common_name=_cn(cert),
            role=role.value if role else "ca",
            not_after=_iso(cert.not_valid_after_utc),
        )


@dataclass
class CARegistry:
    crl_number: int = 0
    issued: list[IssuedRecord] = field(default_factory=list)
    revoked: list[Revocation] = field(default_factory=list)

    # --- persistence -------------------------------------------------------------

    def to_json(self) -> bytes:
        doc = {
            "crl_number": self.crl_number,
            "issued": [r.__dict__ for r in self.issued],
            "revoked": [
                {"serial": r.serial, "date": _iso(r.date), "reason": r.reason.value}
                for r in self.revoked
            ],
        }
        return json.dumps(doc, indent=2).encode("utf-8") + b"\n"

    @classmethod
    def from_json(cls, blob: bytes) -> CARegistry:
        doc: dict[str, Any] = json.loads(blob)
        return cls(
            crl_number=int(doc["crl_number"]),
            issued=[IssuedRecord(**r) for r in doc["issued"]],
            revoked=[
                Revocation(
                    serial=int(r["serial"]),
                    date=dt.datetime.fromisoformat(r["date"]),
                    reason=REASONS[r["reason"]],
                )
                for r in doc["revoked"]
            ],
        )

    @classmethod
    def load(cls, path: str | Path) -> CARegistry:
        p = Path(path)
        return cls.from_json(p.read_bytes()) if p.exists() else cls()

    def save(self, path: str | Path) -> None:
        """Write atomically, so a crash never leaves a half-written file."""
        p = Path(path)
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_bytes(self.to_json())
        os.replace(tmp, p)

    # --- operations --------------------------------------------------------------

    def record(self, cert: x509.Certificate) -> None:
        self.issued.append(IssuedRecord.from_cert(cert))

    def is_revoked(self, serial: int) -> bool:
        return any(r.serial == serial for r in self.revoked)

    def find(self, serial: int) -> IssuedRecord | None:
        return next((r for r in self.issued if r.serial == serial), None)

    def revoke(
        self,
        serial: int,
        reason: x509.ReasonFlags = x509.ReasonFlags.key_compromise,
        now: dt.datetime | None = None,
    ) -> Revocation:
        if self.is_revoked(serial):
            raise ValueError(f"serial {serial} is already revoked")
        if self.find(serial) is None:
            raise ValueError(f"serial {serial} was not issued by this CA")
        entry = Revocation(serial, (now or dt.datetime.now(dt.UTC)).replace(microsecond=0), reason)
        self.revoked.append(entry)
        return entry

    def make_crl(
        self,
        ca_key: Ed25519PrivateKey,
        ca_cert: x509.Certificate,
        validity: dt.timedelta = CRL_VALIDITY,
        now: dt.datetime | None = None,
    ) -> x509.CertificateRevocationList:
        """Sign a fresh CRL with every revocation so far. The CRL number goes up by one."""
        self.crl_number += 1
        return create_crl(
            ca_key, ca_cert, self.revoked, crl_number=self.crl_number, validity=validity, now=now
        )


def rotate_certificate(
    registry: CARegistry,
    ca_key: Ed25519PrivateKey,
    ca_cert: x509.Certificate,
    old_cert: x509.Certificate,
    new_public_key: Ed25519PublicKey,
    revoke_old: bool = True,
    now: dt.datetime | None = None,
) -> x509.Certificate:
    """Issue a replacement for ``old_cert`` with a new key, same name and role.

    Works for leaf certificates (publisher/approver) and for the Intermediate CA
    (when ``ca_key``/``ca_cert`` are the Root's). The old certificate is revoked as
    ``superseded`` unless ``revoke_old`` is False, in which case it simply runs
    until it expires.
    """
    if old_cert.issuer != ca_cert.subject:
        raise ValueError("old certificate was not issued by this CA")
    if registry.find(old_cert.serial_number) is None:
        raise ValueError("old certificate is not in this CA's records")
    if registry.is_revoked(old_cert.serial_number):
        raise ValueError("old certificate is already revoked")
    if new_public_key == old_cert.public_key():
        raise ValueError("rotation needs a new key")
    role = get_role(old_cert)
    if role is None:
        new_cert = create_intermediate_ca(
            ca_key, ca_cert, new_public_key, common_name=_cn(old_cert), now=now
        )
    else:
        new_cert = issue_certificate(ca_key, ca_cert, new_public_key, _cn(old_cert), role, now=now)
    registry.record(new_cert)
    if revoke_old:
        registry.revoke(old_cert.serial_number, x509.ReasonFlags.superseded, now=now)
    return new_cert
