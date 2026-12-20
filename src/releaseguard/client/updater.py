"""The updater: verify a release with six checks, then install it or say why not.

The six checks, in the order a user sees them:

1. **Chain of trust**: each signer's certificate chains to the Root CA pinned in
   the app (never one from the server), every certificate is within its dates, and
   each signer has the right role.
2. **Revocation**: no certificate in either chain is on a current, correctly signed
   CRL. No current CRL means no update (fail closed). A CRL older than one already
   seen is refused, so a mirror can't hide a revocation by serving an old CRL.
3. **Signatures**: a valid publisher signature *and* a valid approver signature,
   from two different people, over this exact manifest.
4. **Hash**: the downloaded file's size and SHA-256 match the signed manifest.
5. **Version**: it is the app we asked for, and its version is higher than the one
   installed. No downgrades to an older, vulnerable release.
6. **Freshness**: the manifest has not expired and is not dated in the future, so
   an old signed manifest cannot be replayed forever.

Checks 1, 2, 3, 5 and 6 run before downloading; check 4 runs on the downloaded file
before anything is installed.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import tempfile
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature

from releaseguard import pki
from releaseguard.client.sources import Offer, Source, SourceError
from releaseguard.release import (
    ManifestError,
    ReleaseVerificationError,
    check_artifact,
    parse_version,
    verify_signatures,
)

CLOCK_SKEW = dt.timedelta(minutes=5)
STATE_FILE = ".releaseguard-state.json"


class Check(Enum):
    CHAIN = (1, "chain of trust")
    REVOCATION = (2, "revocation")
    SIGNATURES = (3, "publisher + approver signatures")
    HASH = (4, "SHA-256 matches manifest")
    VERSION = (5, "version newer than installed")
    FRESHNESS = (6, "manifest fresh (not expired or replayed)")

    @property
    def label(self) -> str:
        return f"{self.value[0]}. {self.value[1]}"


class Status(Enum):
    INSTALLED = "installed"
    UP_TO_DATE = "up-to-date"
    REJECTED = "rejected"


@dataclass
class UpdateResult:
    status: Status
    reason: str = ""
    version: str | None = None
    failed_check: Check | None = None
    passed: list[Check] = field(default_factory=list)
    publisher: str | None = None
    approver: str | None = None


class _Rejected(Exception):
    def __init__(self, check: Check | None, reason: str):
        super().__init__(reason)
        self.check, self.reason = check, reason


@dataclass
class InstallState:
    name: str | None = None
    version: str | None = None
    sha256: str | None = None
    artifact: str | None = None
    manifest_created: str | None = None
    #: Highest CRL number seen per CA (RFC 4514 name), to refuse rolled-back CRLs.
    crl_numbers: dict[str, int] = field(default_factory=dict)

    @classmethod
    def load(cls, install_dir: Path) -> InstallState:
        p = install_dir / STATE_FILE
        return cls(**json.loads(p.read_text())) if p.exists() else cls()

    def save(self, install_dir: Path) -> None:
        p = install_dir / STATE_FILE
        tmp = p.with_name(p.name + ".tmp")
        tmp.write_text(json.dumps(self.__dict__, indent=2))
        os.replace(tmp, p)


class Updater:
    def __init__(
        self,
        name: str,
        trusted_root: x509.Certificate,
        install_dir: Path,
        clock=None,
    ):
        self.name = name
        self.trusted_root = trusted_root
        self.install_dir = Path(install_dir)
        self.install_dir.mkdir(parents=True, exist_ok=True)
        self._clock = clock

    def now(self) -> dt.datetime:
        return self._clock() if self._clock else dt.datetime.now(dt.UTC)

    @property
    def state(self) -> InstallState:
        return InstallState.load(self.install_dir)

    # --- the checks ------------------------------------------------------------------

    def _load_crls(self, source: Source) -> list[x509.CertificateRevocationList]:
        crls = []
        for pem in source.crls():
            try:
                crls.append(pki.load_crl_pem(pem))
            except ValueError:
                continue  # unreadable CRLs are ignored; a missing one fails check 2
        return crls

    def _authentic_crls(self, offer: Offer, crls) -> dict[str, int]:
        """CRL numbers of CRLs signed by the pinned Root or an Intermediate it issued.

        Safe to remember even when the update is rejected, because these CRLs are
        authentic no matter what else the source sent.
        """
        cas = [self.trusted_root]
        for entry in offer.signatures.entries:
            for cert in entry.chain:
                try:
                    cert.verify_directly_issued_by(self.trusted_root)
                except (ValueError, TypeError, InvalidSignature):
                    continue
                cas.append(cert)
        numbers: dict[str, int] = {}
        for crl in crls:
            for ca in cas:
                if crl.issuer == ca.subject and crl.is_signature_valid(ca.public_key()):
                    try:
                        ext = crl.extensions.get_extension_for_class(x509.CRLNumber)
                    except x509.ExtensionNotFound:
                        break
                    key = crl.issuer.rfc4514_string()
                    numbers[key] = max(ext.value.crl_number, numbers.get(key, 0))
                    break
        return numbers

    def _check_crl_rollback(self, numbers: dict[str, int], state: InstallState) -> None:
        for issuer, n in numbers.items():
            seen = state.crl_numbers.get(issuer)
            if seen is not None and n < seen:
                raise _Rejected(
                    Check.REVOCATION,
                    f"CRL from '{issuer}' is older (number {n}) than one already seen "
                    f"({seen}); possible rollback attack",
                )

    def _check_chains(self, offer: Offer, crls, now: dt.datetime) -> None:
        """Checks 1 and 2 for every signer, reported separately."""
        for entry in offer.signatures.entries:
            try:
                pki.verify_chain(
                    entry.certificate,
                    entry.chain,
                    self.trusted_root,
                    crls,
                    required_role=entry.role,
                    now=now,
                )
            except pki.RevocationError as exc:
                raise _Rejected(Check.REVOCATION, f"{entry.role.value}: {exc}") from exc
            except pki.ChainVerificationError as exc:
                raise _Rejected(Check.CHAIN, f"{entry.role.value}: {exc}") from exc

    def _check_freshness(self, offer: Offer, state: InstallState, now: dt.datetime) -> None:
        m = offer.manifest
        if now > m.expires:
            raise _Rejected(Check.FRESHNESS, f"manifest expired at {m.expires:%Y-%m-%d %H:%M} UTC")
        if m.created > now + CLOCK_SKEW:
            raise _Rejected(Check.FRESHNESS, "manifest is dated in the future")
        if state.manifest_created and m.created < dt.datetime.fromisoformat(state.manifest_created):
            raise _Rejected(Check.FRESHNESS, "manifest is older than the installed one (replay)")

    def _check_version(self, offer: Offer, state: InstallState) -> bool:
        """Returns False if this exact version is already installed."""
        m = offer.manifest
        if m.name != self.name:
            raise _Rejected(Check.VERSION, f"release is for '{m.name}', not '{self.name}'")
        if state.version is None:
            return True
        new, cur = parse_version(m.version), parse_version(state.version)
        if new == cur:
            if state.sha256 != m.sha256:
                raise _Rejected(Check.VERSION, "same version number but different contents")
            return False
        if new < cur:
            raise _Rejected(Check.VERSION, f"downgrade from {state.version} to {m.version} refused")
        return True

    # --- main entry point ------------------------------------------------------------

    def update(self, source: Source) -> UpdateResult:
        passed: list[Check] = []
        state = self.state
        now = self.now()
        try:
            try:
                offer = source.latest(self.name)
                crls = self._load_crls(source)
            except SourceError as exc:
                raise _Rejected(None, str(exc)) from exc

            crl_numbers = self._authentic_crls(offer, crls)
            self._check_crl_rollback(crl_numbers, state)
            for issuer, n in crl_numbers.items():
                state.crl_numbers[issuer] = max(n, state.crl_numbers.get(issuer, n))
            state.save(self.install_dir)  # remember the newest authentic CRLs right away
            self._check_chains(offer, crls, now)
            passed += [Check.CHAIN, Check.REVOCATION]
            try:
                signers = verify_signatures(
                    offer.manifest, offer.signatures, self.trusted_root, crls, now=now
                )
            except ReleaseVerificationError as exc:
                raise _Rejected(Check.SIGNATURES, str(exc)) from exc
            passed.append(Check.SIGNATURES)
            self._check_freshness(offer, state, now)
            needed = self._check_version(offer, state)
            passed.append(Check.VERSION)
            passed.append(Check.FRESHNESS)

            publisher = signers[pki.Role.PUBLISHER].common_name
            approver = signers[pki.Role.APPROVER].common_name
            if not needed:
                return UpdateResult(
                    Status.UP_TO_DATE, "already installed", offer.manifest.version,
                    passed=passed, publisher=publisher, approver=approver,
                )  # fmt: skip

            self._download_and_install(source, offer, state)
            passed.insert(3, Check.HASH)
            return UpdateResult(
                Status.INSTALLED, "", offer.manifest.version,
                passed=passed, publisher=publisher, approver=approver,
            )  # fmt: skip
        except _Rejected as rej:
            return UpdateResult(Status.REJECTED, rej.reason, failed_check=rej.check, passed=passed)

    def _download_and_install(self, source: Source, offer: Offer, state: InstallState) -> None:
        m = offer.manifest
        fd, tmp_name = tempfile.mkstemp(dir=self.install_dir, prefix=".download-")
        tmp = Path(tmp_name)
        try:
            with os.fdopen(fd, "wb") as f:
                try:
                    source.download(offer, f, limit=m.size)
                except SourceError as exc:
                    raise _Rejected(Check.HASH, str(exc)) from exc
            try:
                check_artifact(m, tmp)  # check 4, before anything is installed
            except ManifestError as exc:
                raise _Rejected(Check.HASH, str(exc)) from exc
            os.replace(tmp, self.install_dir / m.artifact)
        finally:
            tmp.unlink(missing_ok=True)

        if state.artifact and state.artifact != m.artifact:
            (self.install_dir / state.artifact).unlink(missing_ok=True)  # remove old version
        state.name, state.version, state.sha256 = self.name, m.version, m.sha256
        state.artifact = m.artifact
        state.manifest_created = m.created.isoformat()
        state.save(self.install_dir)
