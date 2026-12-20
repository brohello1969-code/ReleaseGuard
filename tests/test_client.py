"""Tests for the updater client and its six checks."""

import datetime as dt

import pytest
from cryptography import x509
from fastapi.testclient import TestClient

from releaseguard import pki
from releaseguard.client import Check, DirectorySource, HttpSource, Status, Updater
from releaseguard.crypto import keys
from releaseguard.pki import Role
from releaseguard.release import SignatureBundle, create_manifest, sign_manifest
from tests.test_pki import NOW, build_world

DAY = dt.timedelta(days=1)


@pytest.fixture
def w():
    return build_world()


class Mirror:
    """A folder the updater reads from, plus helpers to put releases in it."""

    def __init__(self, w, path):
        self.w, self.path = w, path
        path.mkdir(parents=True, exist_ok=True)
        self.set_crls()

    def set_crls(self, crls=None):
        for old in self.path.glob("*.crl"):
            old.unlink()
        for i, crl in enumerate(crls if crls is not None else self.w.crls()):
            (self.path / f"{i}.crl").write_bytes(pki.crl_to_pem(crl))

    def publish(
        self, version, data=None, signers=None, now=NOW, validity=30 * DAY, name="demo", chain=None
    ):
        w = self.w
        art = self.path / f"{name}-{version}.zip"
        art.write_bytes(data or f"app {version}".encode())
        m = create_manifest(art, name, version, validity=validity, now=now)
        b = SignatureBundle()
        for key, cert, role in signers or [
            (w.alice_key, w.alice, Role.PUBLISHER),
            (w.bob_key, w.bob, Role.APPROVER),
        ]:
            b.add(
                sign_manifest(
                    m, key, cert, role, [w.inter if cert.issuer == w.inter.subject else cert]
                )
            )
        (self.path / f"{art.name}.manifest.json").write_bytes(m.to_json())
        (self.path / f"{art.name}.sigs.json").write_bytes(b.to_json())
        return art

    def clear(self):
        for p in self.path.glob("demo-*"):
            p.unlink()


@pytest.fixture
def mirror(w, tmp_path):
    return Mirror(w, tmp_path / "mirror")


@pytest.fixture
def updater(w, tmp_path):
    return Updater("demo", w.root, tmp_path / "app", clock=lambda: NOW)


def run(updater, mirror):
    return updater.update(DirectorySource(mirror.path))


def test_fresh_install_passes_all_six_checks(updater, mirror, tmp_path) -> None:
    mirror.publish("1.0.0")
    r = run(updater, mirror)
    assert r.status is Status.INSTALLED, r.reason
    assert set(r.passed) == set(Check)
    assert [c.value[0] for c in r.passed] == [1, 2, 3, 4, 5, 6]
    assert (r.publisher, r.approver) == ("Alice", "Bob")
    assert (tmp_path / "app" / "demo-1.0.0.zip").read_bytes() == b"app 1.0.0"
    assert updater.state.version == "1.0.0"


def test_up_to_date_then_upgrade(updater, mirror, tmp_path) -> None:
    mirror.publish("1.0.0")
    run(updater, mirror)
    assert run(updater, mirror).status is Status.UP_TO_DATE
    mirror.publish("1.1.0")
    r = run(updater, mirror)
    assert r.status is Status.INSTALLED
    assert not (tmp_path / "app" / "demo-1.0.0.zip").exists()
    assert (tmp_path / "app" / "demo-1.1.0.zip").exists()


def expect(result, check, text):
    assert result.status is Status.REJECTED
    assert result.failed_check is check, (result.failed_check, result.reason)
    assert text in result.reason


def test_downgrade_rejected(updater, mirror) -> None:
    mirror.publish("2.0.0")
    run(updater, mirror)
    mirror.clear()
    mirror.publish("1.9.0")  # validly signed, but older
    expect(run(updater, mirror), Check.VERSION, "downgrade")
    assert updater.state.version == "2.0.0"


def test_tampered_artifact_rejected_and_not_installed(updater, mirror, tmp_path) -> None:
    art = mirror.publish("1.0.0")
    art.write_bytes(b"app 6.6.6")  # same length, different bytes
    expect(run(updater, mirror), Check.HASH, "SHA-256")
    assert not (tmp_path / "app" / "demo-1.0.0.zip").exists()
    assert updater.state.version is None
    assert not list((tmp_path / "app").glob(".download-*"))


def test_oversized_download_rejected(updater, mirror) -> None:
    art = mirror.publish("1.0.0")
    art.write_bytes(art.read_bytes() + b"x" * 10)
    expect(run(updater, mirror), Check.HASH, "larger than the manifest")


def test_tampered_signature_rejected(updater, mirror) -> None:
    import base64
    import json

    mirror.publish("1.0.0")
    sig_file = mirror.path / "demo-1.0.0.zip.sigs.json"
    doc = json.loads(sig_file.read_text())
    raw = bytearray(base64.b64decode(doc["signatures"][0]["signature"]))
    raw[0] ^= 1
    doc["signatures"][0]["signature"] = base64.b64encode(bytes(raw)).decode()
    sig_file.write_text(json.dumps(doc))
    expect(run(updater, mirror), Check.SIGNATURES, "publisher signature is not valid")


def test_missing_approver_rejected(updater, mirror, w) -> None:
    mirror.publish("1.0.0", signers=[(w.alice_key, w.alice, Role.PUBLISHER)])
    expect(run(updater, mirror), Check.SIGNATURES, "missing approver")


def test_untrusted_ca_rejected(updater, mirror, w) -> None:
    evil = build_world()  # Mallory's own CA, with the same names as the real one
    mirror.set_crls(w.crls() + evil.crls())
    mirror.publish(
        "1.0.0",
        signers=[
            (evil.alice_key, evil.alice, Role.PUBLISHER),
            (evil.bob_key, evil.bob, Role.APPROVER),
        ],
        chain=evil.inter,
    )
    expect(run(updater, mirror), Check.CHAIN, "not issued by")


def test_revoked_signer_rejected(updater, mirror, w) -> None:
    mirror.set_crls(w.crls(revoked_leaves=[w.alice.serial_number]))
    mirror.publish("1.0.0")
    expect(run(updater, mirror), Check.REVOCATION, "revoked")


def test_missing_crl_rejected(updater, mirror) -> None:
    mirror.set_crls([])
    mirror.publish("1.0.0")
    expect(run(updater, mirror), Check.REVOCATION, "no valid, current CRL")


def test_crl_rollback_rejected(updater, mirror, w) -> None:
    def crls(number):
        return [
            pki.create_crl(w.root_key, w.root, crl_number=number, now=NOW),
            pki.create_crl(w.inter_key, w.inter, crl_number=number, now=NOW),
        ]

    mirror.set_crls(crls(5))
    mirror.publish("1.0.0")
    assert run(updater, mirror).status is Status.INSTALLED
    mirror.set_crls(crls(4))
    mirror.publish("1.1.0")
    expect(run(updater, mirror), Check.REVOCATION, "rollback")


def test_forged_crl_number_is_not_remembered(updater, mirror, w) -> None:
    evil = build_world()
    forged = pki.create_crl(evil.inter_key, w.inter, crl_number=10**6, now=NOW)  # bad signature
    mirror.set_crls(w.crls() + [forged])
    mirror.publish("1.0.0")
    assert run(updater, mirror).status is Status.INSTALLED
    assert max(updater.state.crl_numbers.values()) == 1


def test_expired_manifest_rejected(w, mirror, tmp_path) -> None:
    later = NOW + 3 * DAY
    mirror.set_crls(w.crls(now=later))
    mirror.publish("1.0.0", validity=DAY)
    up = Updater("demo", w.root, tmp_path / "app", clock=lambda: later)
    expect(up.update(DirectorySource(mirror.path)), Check.FRESHNESS, "expired")


def test_future_manifest_rejected(updater, mirror) -> None:
    mirror.publish("1.0.0", now=NOW + DAY)
    expect(run(updater, mirror), Check.FRESHNESS, "future")


def test_other_product_rejected(updater, mirror) -> None:
    """A validly signed release of a different app must not be installed as this one."""
    mirror.publish("9.0.0", name="otherapp")
    inner = DirectorySource(mirror.path)

    class Swapper:
        def latest(self, name):
            return inner.latest("otherapp")

        def crls(self):
            return inner.crls()

        def download(self, offer, dst, limit):
            return inner.download(offer, dst, limit)

    expect(updater.update(Swapper()), Check.VERSION, "not 'demo'")


def test_empty_mirror(updater, mirror) -> None:
    r = run(updater, mirror)
    assert r.status is Status.REJECTED
    assert r.failed_check is None


# --- through the real server ----------------------------------------------------------


def test_update_through_server(w, tmp_path) -> None:
    from releaseguard.server.app import create_app, create_user
    from releaseguard.server.config import Settings
    from tests.test_server import auth, login, make_release, upload

    settings = Settings(
        data_dir=tmp_path / "srv", trusted_root=w.root, jwt_secret=b"s" * 32,
        audit_key=keys.generate_signing_key(), clock=lambda: NOW,
    )  # fmt: skip
    app = create_app(settings)
    create_user(settings, "admin", "long enough password", "admin")
    http = TestClient(app)
    tok = login(http, "admin")
    for crl, issuer in zip(w.crls(), (w.root, w.inter), strict=True):
        http.post(
            "/crls", headers=auth(tok),
            files={"crl": pki.crl_to_pem(crl), "issuer_cert": pki.certificate_to_pem(issuer)},
        )  # fmt: skip
    assert upload(http, tok, *make_release(w, tmp_path, "1.0.0")).status_code == 201

    source = HttpSource("http://testserver", client=http)
    up = Updater("demo", w.root, tmp_path / "app", clock=lambda: NOW)
    r = up.update(source)
    assert r.status is Status.INSTALLED, r.reason
    assert (tmp_path / "app" / "demo-1.0.0.zip").read_bytes() == b"app bits"

    # Revoke Bob on the server: the client refuses the next release.
    reg = pki.CARegistry()
    reg.record(w.bob)
    reg.crl_number = 1
    reg.revoke(w.bob.serial_number, x509.ReasonFlags.key_compromise, now=NOW)
    http.post(
        "/crls", headers=auth(tok),
        files={
            "crl": pki.crl_to_pem(reg.make_crl(w.inter_key, w.inter, now=NOW)),
            "issuer_cert": pki.certificate_to_pem(w.inter),
        },
    )  # fmt: skip
    expect(up.update(source), Check.REVOCATION, "keyCompromise")
