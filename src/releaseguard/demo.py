"""Attack and defence demo: Alice, Bob, the CA and Mallory.

Run it with ``scs demo``. Everything happens in a scratch folder:

* the **CA** (offline Root + online Intermediate) issues certificates,
* **Alice** (publisher) builds and signs releases,
* **Bob** (approver) reviews and cosigns them,
* **Mallory** (attacker) controls a mirror and tries every trick below,
* the **updater** on an end user's machine runs the six checks.

Each attack must be stopped by the expected check. The demo fails loudly if any
attack gets through.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import shutil
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509

from releaseguard import pki
from releaseguard.client import Check, DirectorySource, Status, Updater, UpdateResult
from releaseguard.crypto import keys
from releaseguard.pki import Role
from releaseguard.release import Manifest, SignatureBundle, create_manifest, sign_manifest

APP = "demo-app"
Echo = Callable[[str, str | None], None]


@dataclass
class Person:
    name: str
    key: keys.Ed25519PrivateKey
    cert: x509.Certificate


@dataclass
class ScenarioResult:
    title: str
    expected: Status
    expected_check: Check | None
    result: UpdateResult

    @property
    def ok(self) -> bool:
        return self.result.status is self.expected and (
            self.expected_check is None or self.result.failed_check is self.expected_check
        )


class CA:
    """Root + Intermediate with revocation records."""

    def __init__(self, label: str = "ReleaseGuard"):
        self.root_key = keys.generate_signing_key()
        self.root = pki.create_root_ca(self.root_key, f"{label} Root CA")
        self.inter_key = keys.generate_signing_key()
        self.inter = pki.create_intermediate_ca(
            self.root_key, self.root, self.inter_key.public_key(), f"{label} Intermediate CA"
        )
        self.root_reg, self.inter_reg = pki.CARegistry(), pki.CARegistry()
        self.root_reg.record(self.inter)

    def enroll(self, name: str, role: Role, key: keys.Ed25519PrivateKey | None = None) -> Person:
        key = key or keys.generate_signing_key()
        cert = pki.issue_certificate(self.inter_key, self.inter, key.public_key(), name, role)
        self.inter_reg.record(cert)
        return Person(name, key, cert)

    def crls(self) -> list[x509.CertificateRevocationList]:
        return [
            self.root_reg.make_crl(self.root_key, self.root),
            self.inter_reg.make_crl(self.inter_key, self.inter),
        ]


class Mirror:
    """A download folder. Mallory controls it, so the updater trusts none of it."""

    def __init__(self, path: Path):
        self.path = path
        path.mkdir(parents=True, exist_ok=True)

    def reset(self) -> None:
        shutil.rmtree(self.path)
        self.path.mkdir()

    def put_crls(self, crls: list[x509.CertificateRevocationList]) -> None:
        for old in self.path.glob("*.crl"):
            old.unlink()
        for i, crl in enumerate(crls):
            (self.path / f"ca-{i}.crl").write_bytes(pki.crl_to_pem(crl))

    def release(
        self,
        version: str,
        content: bytes,
        signers: list[tuple[Person, Role]],
        chain: x509.Certificate,
        validity: dt.timedelta = dt.timedelta(days=30),
        now: dt.datetime | None = None,
    ) -> Path:
        art = self.path / f"{APP}-{version}.zip"
        art.write_bytes(content)
        manifest = create_manifest(art, APP, version, validity=validity, now=now)
        bundle = SignatureBundle()
        for person, role in signers:
            bundle.add(sign_manifest(manifest, person.key, person.cert, role, [chain]))
        self._write(art, manifest, bundle)
        return art

    def _write(self, art: Path, manifest: Manifest, bundle: SignatureBundle) -> None:
        (self.path / f"{art.name}.manifest.json").write_bytes(manifest.to_json())
        (self.path / f"{art.name}.sigs.json").write_bytes(bundle.to_json())

    def snapshot(self, dest: Path) -> None:
        shutil.copytree(self.path, dest, dirs_exist_ok=True)


def run_demo(workdir: Path, echo: Echo | None = None) -> list[ScenarioResult]:
    """Run every scenario and return what happened."""
    say: Echo = echo or (lambda _text, _color=None: None)
    workdir.mkdir(parents=True, exist_ok=True)
    results: list[ScenarioResult] = []

    ca = CA()
    alice = ca.enroll("Alice", Role.PUBLISHER)
    bob = ca.enroll("Bob", Role.APPROVER)
    mallory_insider = ca.enroll("Mallory", Role.APPROVER)  # a real, but junior, approver
    both = [(alice, Role.PUBLISHER), (bob, Role.APPROVER)]
    mirror = Mirror(workdir / "mirror")
    updater = Updater(APP, ca.root, workdir / "user-device")
    malware = b"MZ... totally not malware ..."

    def scenario(title: str, story: str, expected: Status, check: Check | None = None):
        say("", None)
        say(f"== {title} ==", "cyan")
        say(story, None)
        r = updater.update(DirectorySource(mirror.path))
        for c in r.passed:
            say(f"   PASS  {c.label}", "green")
        if r.status is Status.REJECTED:
            label = r.failed_check.label if r.failed_check else "fetch"
            say(f"   FAIL  {label}: {r.reason}", "red")
            say("   -> REJECTED, nothing installed", "red")
        else:
            say(f"   -> {r.status.value.upper()} {APP} {r.version}", "green")
        res = ScenarioResult(title, expected, check, r)
        if not res.ok:
            say("   !!! UNEXPECTED RESULT: the defence did not behave as designed", "red")
        results.append(res)

    say("Setting up: offline Root CA, online Intermediate CA, Alice (publisher),", None)
    say("Bob (approver), Mallory (attacker; also a junior approver).", None)

    # 0. Normal release.
    mirror.put_crls(ca.crls())
    mirror.release("1.0.0", b"genuine app 1.0.0", both, ca.inter)
    scenario(
        "0. Normal release",
        "Alice builds 1.0.0 and signs it; Bob reviews and cosigns.",
        Status.INSTALLED,
    )

    # 1. Tampered file.
    mirror.reset()
    mirror.put_crls(ca.crls())
    art = mirror.release("1.1.0", b"genuine app 1.1.0", both, ca.inter)
    art.write_bytes(malware)
    scenario(
        "1. Tampered file",
        "Mallory swaps the 1.1.0 download on the mirror for malware, keeping the real "
        "manifest and signatures.",
        Status.REJECTED,
        Check.HASH,
    )

    # 2. Tampered manifest / signature.
    mf = mirror.path / f"{art.name}.manifest.json"
    doc = json.loads(mf.read_text())
    doc["sha256"] = (
        keys.public_key_to_raw(alice.key.public_key()).hex()[:0]
        or __import__("hashlib").sha256(malware).hexdigest()
    )
    doc["size"] = len(malware)
    mf.write_text(json.dumps(doc))
    scenario(
        "2. Tampered manifest",
        "Mallory edits the manifest so its SHA-256 matches her malware. The old "
        "signatures no longer match the manifest.",
        Status.REJECTED,
        Check.SIGNATURES,
    )
    mirror.reset()
    mirror.put_crls(ca.crls())
    art = mirror.release("1.1.0", b"genuine app 1.1.0", both, ca.inter)
    sf = mirror.path / f"{art.name}.sigs.json"
    sig_doc = json.loads(sf.read_text())
    raw = bytearray(base64.b64decode(sig_doc["signatures"][1]["signature"]))
    raw[0] ^= 0x01
    sig_doc["signatures"][1]["signature"] = base64.b64encode(bytes(raw)).decode()
    sf.write_text(json.dumps(sig_doc))
    scenario(
        "2b. Tampered signature",
        "Mallory flips one bit in Bob's approval signature.",
        Status.REJECTED,
        Check.SIGNATURES,
    )

    # 3. Untrusted CA.
    evil = CA()  # same names as the real CA, different keys
    fake_alice = evil.enroll("Alice", Role.PUBLISHER)
    fake_bob = evil.enroll("Bob", Role.APPROVER)
    mirror.reset()
    mirror.put_crls(ca.crls() + evil.crls())
    mirror.release(
        "1.1.0", malware, [(fake_alice, Role.PUBLISHER), (fake_bob, Role.APPROVER)], evil.inter
    )
    scenario(
        "3. Untrusted CA",
        "Mallory sets up her own 'ReleaseGuard Root CA' with identical names and issues "
        "herself 'Alice' and 'Bob' certificates.",
        Status.REJECTED,
        Check.CHAIN,
    )

    # 4. Impersonation.
    mirror.reset()
    mirror.put_crls(ca.crls())
    art = mirror.release("1.1.0", malware, both, ca.inter)
    manifest = Manifest.from_json((mirror.path / f"{art.name}.manifest.json").read_bytes())
    forged = SignatureBundle()
    for person, role in both:
        entry = sign_manifest(manifest, person.key, person.cert, role, [ca.inter])
        fake_sig = keys.sign(keys.generate_signing_key(), b"x")  # Mallory's own key
        forged.add(type(entry)(role, fake_sig, entry.certificate, entry.chain))
    (mirror.path / f"{art.name}.sigs.json").write_bytes(forged.to_json())
    scenario(
        "4. Impersonation",
        "Mallory attaches Alice's and Bob's real certificates but signs with her own key.",
        Status.REJECTED,
        Check.SIGNATURES,
    )
    mirror.reset()
    mirror.put_crls(ca.crls())
    mirror.release(
        "1.1.0",
        malware,
        [(mallory_insider, Role.APPROVER)],
        ca.inter,
    )
    bundle_path = mirror.path / f"{APP}-1.1.0.zip.sigs.json"
    m = Manifest.from_json((mirror.path / f"{APP}-1.1.0.zip.manifest.json").read_bytes())
    b = SignatureBundle.from_json(bundle_path.read_bytes())
    pub = sign_manifest(m, mallory_insider.key, mallory_insider.cert, Role.APPROVER, [ca.inter])
    b.entries.insert(0, type(pub)(Role.PUBLISHER, pub.signature, pub.certificate, pub.chain))
    bundle_path.write_bytes(b.to_json())
    scenario(
        "4b. Insider self-approval",
        "Mallory has a real approver certificate and tries to act as publisher too, "
        "shipping malware with no second person involved.",
        Status.REJECTED,
        Check.CHAIN,
    )

    # 5. Revoked certificate.
    mirror.reset()
    ca.inter_reg.revoke(alice.cert.serial_number, x509.ReasonFlags.key_compromise)
    mirror.put_crls(ca.crls())
    mirror.release("1.1.0", malware, both, ca.inter)
    scenario(
        "5. Revoked certificate",
        "Mallory steals Alice's private key and tricks Bob into cosigning. The CA has "
        "already revoked Alice's certificate (keyCompromise).",
        Status.REJECTED,
        Check.REVOCATION,
    )

    # 6. Downgrade and replay.
    alice = ca.enroll("Alice", Role.PUBLISHER)  # Alice gets a new key and certificate
    both = [(alice, Role.PUBLISHER), (bob, Role.APPROVER)]
    mirror.reset()
    mirror.put_crls(ca.crls())
    mirror.release("1.1.0", b"genuine app 1.1.0", both, ca.inter)
    scenario(
        "6. Recovery",
        "Alice rotates to a new key; she and Bob sign the genuine 1.1.0.",
        Status.INSTALLED,
    )
    mirror.reset()
    mirror.put_crls(ca.crls())
    mirror.release("1.0.5", b"maintenance build 1.0.5 (known bug)", both, ca.inter)
    scenario(
        "6b. Downgrade",
        "Mallory grabs 1.0.5, an older maintenance build that Alice and Bob really did "
        "sign but which has a known bug, and serves it to roll users back.",
        Status.REJECTED,
        Check.VERSION,
    )
    mirror.reset()
    mirror.put_crls(ca.crls())
    long_ago = dt.datetime.now(dt.UTC) - dt.timedelta(days=60)
    mirror.release("1.2.0", b"stale app 1.2.0", both, ca.inter, now=long_ago)
    scenario(
        "6c. Replay of an expired release",
        "Mallory replays a release whose signed manifest expired a month ago.",
        Status.REJECTED,
        Check.FRESHNESS,
    )

    # 7. MITM mirror.
    stale_crls = ca.crls()  # signed before Bob is revoked
    ca.inter_reg.revoke(bob.cert.serial_number, x509.ReasonFlags.key_compromise)
    fresh_crls = ca.crls()
    mirror.reset()
    mirror.put_crls(fresh_crls)
    mirror.release("1.3.0", malware, both, ca.inter)
    scenario(
        "7. Stolen approver key",
        "Mallory steals Bob's key too, and Alice's new key signs under pressure. The CA "
        "revokes Bob; the official CRL shows it.",
        Status.REJECTED,
        Check.REVOCATION,
    )
    for p in mirror.path.glob("*.crl"):
        p.unlink()
    scenario(
        "7b. MITM mirror hides the CRL",
        "Mallory's mirror serves the same release but leaves out the CRLs, hoping the "
        "updater skips the revocation check.",
        Status.REJECTED,
        Check.REVOCATION,
    )
    mirror.put_crls(stale_crls)
    scenario(
        "7c. MITM mirror serves an old CRL",
        "Mallory serves an older, genuinely signed CRL from before Bob's revocation. The "
        "updater remembers that it has already seen a newer one.",
        Status.REJECTED,
        Check.REVOCATION,
    )
    return results
