"""Tests for key lifecycle: revocation records, CRL numbers and key rotation."""

import pytest
from cryptography import x509

from releaseguard import pki
from releaseguard.crypto import keys
from releaseguard.pki import CARegistry, ChainVerificationError, Role, rotate_certificate
from releaseguard.release import (
    ReleaseVerificationError,
    SignatureBundle,
    create_manifest,
    sign_manifest,
    verify_release,
)
from tests.test_pki import NOW, build_world


@pytest.fixture
def w():
    return build_world()


@pytest.fixture
def regs(w):
    root_reg, inter_reg = CARegistry(), CARegistry()
    root_reg.record(w.inter)
    inter_reg.record(w.alice)
    inter_reg.record(w.bob)
    return root_reg, inter_reg


def crls(w, regs, inter_ca=None):
    root_reg, inter_reg = regs
    inter_key, inter_cert = inter_ca or (w.inter_key, w.inter)
    return [
        root_reg.make_crl(w.root_key, w.root, now=NOW),
        inter_reg.make_crl(inter_key, inter_cert, now=NOW),
    ]


def test_revoke_key_compromise_shows_reason(w, regs) -> None:
    _, inter_reg = regs
    inter_reg.revoke(w.alice.serial_number, x509.ReasonFlags.key_compromise, now=NOW)
    with pytest.raises(ChainVerificationError, match=r"revoked \(keyCompromise\)"):
        pki.verify_chain(w.alice, [w.inter], w.root, crls(w, regs), now=NOW)
    pki.verify_chain(w.bob, [w.inter], w.root, crls(w, regs), now=NOW)


def test_crl_number_increases(w, regs) -> None:
    first = crls(w, regs)[1]
    second = crls(w, regs)[1]
    num = lambda c: c.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number  # noqa: E731
    assert num(second) == num(first) + 1


def test_revoke_checks(w, regs) -> None:
    _, inter_reg = regs
    with pytest.raises(ValueError, match="not issued by this CA"):
        inter_reg.revoke(12345)
    inter_reg.revoke(w.bob.serial_number)
    with pytest.raises(ValueError, match="already revoked"):
        inter_reg.revoke(w.bob.serial_number)


def test_registry_round_trip(w, regs, tmp_path) -> None:
    _, inter_reg = regs
    inter_reg.revoke(w.bob.serial_number, x509.ReasonFlags.superseded, now=NOW)
    inter_reg.make_crl(w.inter_key, w.inter, now=NOW)
    path = tmp_path / "inter.pem.db.json"
    inter_reg.save(path)
    again = CARegistry.load(path)
    assert again == inter_reg
    assert again.find(w.alice.serial_number).role == "publisher"


def test_rotate_leaf(w, regs) -> None:
    _, inter_reg = regs
    new_key = keys.generate_signing_key()
    new_cert = rotate_certificate(
        inter_reg, w.inter_key, w.inter, w.alice, new_key.public_key(), now=NOW
    )
    assert pki.get_role(new_cert) is Role.PUBLISHER
    assert new_cert.subject == w.alice.subject
    c = crls(w, regs)
    assert pki.verify_chain(new_cert, [w.inter], w.root, c, now=NOW).common_name == "Alice"
    with pytest.raises(ChainVerificationError, match=r"revoked \(superseded\)"):
        pki.verify_chain(w.alice, [w.inter], w.root, c, now=NOW)


def test_rotate_keep_old(w, regs) -> None:
    _, inter_reg = regs
    rotate_certificate(
        inter_reg, w.inter_key, w.inter, w.alice, keys.generate_signing_key().public_key(),
        revoke_old=False, now=NOW,
    )  # fmt: skip
    pki.verify_chain(w.alice, [w.inter], w.root, crls(w, regs), now=NOW)


def test_rotate_needs_new_key(w, regs) -> None:
    _, inter_reg = regs
    with pytest.raises(ValueError, match="new key"):
        rotate_certificate(inter_reg, w.inter_key, w.inter, w.alice, w.alice_key.public_key())


def test_rotate_intermediate(w, regs) -> None:
    root_reg, _ = regs
    new_inter_key = keys.generate_signing_key()
    new_inter = rotate_certificate(
        root_reg, w.root_key, w.root, w.inter, new_inter_key.public_key(), now=NOW
    )
    assert new_inter.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    new_alice = pki.issue_certificate(
        new_inter_key, new_inter, w.alice_key.public_key(), "Alice", Role.PUBLISHER, now=NOW
    )
    new_reg = CARegistry()
    new_reg.record(new_alice)
    c = [
        root_reg.make_crl(w.root_key, w.root, now=NOW),
        new_reg.make_crl(new_inter_key, new_inter, now=NOW),
    ]
    pki.verify_chain(new_alice, [new_inter], w.root, c, now=NOW)
    # Everything under the old Intermediate is now rejected.
    c_old = c + [CARegistry().make_crl(w.inter_key, w.inter, now=NOW)]
    with pytest.raises(ChainVerificationError, match="Intermediate CA' has been revoked"):
        pki.verify_chain(w.alice, [w.inter], w.root, c_old, now=NOW)


def test_compromised_publisher_key_cannot_ship_release(w, regs, tmp_path) -> None:
    """Mallory steals Alice's key; after revocation her signatures stop working."""
    _, inter_reg = regs
    art = tmp_path / "app.zip"
    art.write_bytes(b"evil")
    manifest = create_manifest(art, "demo-app", "6.6.6", now=NOW)
    bundle = SignatureBundle()
    bundle.add(sign_manifest(manifest, w.alice_key, w.alice, Role.PUBLISHER, [w.inter]))
    bundle.add(sign_manifest(manifest, w.bob_key, w.bob, Role.APPROVER, [w.inter]))
    verify_release(manifest, bundle, w.root, crls(w, regs), now=NOW)  # accepted before
    inter_reg.revoke(w.alice.serial_number, x509.ReasonFlags.key_compromise, now=NOW)
    with pytest.raises(ReleaseVerificationError, match="keyCompromise"):
        verify_release(manifest, bundle, w.root, crls(w, regs), now=NOW)
