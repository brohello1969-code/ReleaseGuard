"""Tests for the Root CA, Intermediate CA, role certificates, CRLs and chain checks."""

import datetime as dt
from dataclasses import dataclass

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from releaseguard import keystore, pki
from releaseguard.crypto import keys
from releaseguard.pki import ChainVerificationError, Role

NOW = dt.datetime(2027, 1, 15, 12, 0, tzinfo=dt.UTC)
DAY = dt.timedelta(days=1)


@dataclass
class World:
    root_key: keys.Ed25519PrivateKey
    root: x509.Certificate
    inter_key: keys.Ed25519PrivateKey
    inter: x509.Certificate
    alice_key: keys.Ed25519PrivateKey
    alice: x509.Certificate  # publisher
    bob_key: keys.Ed25519PrivateKey
    bob: x509.Certificate  # approver

    def crls(self, revoked_leaves=(), revoked_inters=(), now=NOW):
        return [
            pki.create_crl(self.root_key, self.root, revoked_inters, now=now),
            pki.create_crl(self.inter_key, self.inter, revoked_leaves, now=now),
        ]

    def verify(self, leaf=None, crls=None, role=None, now=NOW, root=None, inters=None):
        return pki.verify_chain(
            leaf or self.alice,
            inters or [self.inter],
            root or self.root,
            self.crls() if crls is None else crls,
            required_role=role,
            now=now,
        )


def build_world(now=NOW) -> World:
    root_key, inter_key = keys.generate_signing_key(), keys.generate_signing_key()
    alice_key, bob_key = keys.generate_signing_key(), keys.generate_signing_key()
    root = pki.create_root_ca(root_key, now=now)
    inter = pki.create_intermediate_ca(root_key, root, inter_key.public_key(), now=now)
    alice = pki.issue_certificate(
        inter_key, inter, alice_key.public_key(), "Alice", Role.PUBLISHER, now=now
    )
    bob = pki.issue_certificate(
        inter_key, inter, bob_key.public_key(), "Bob", Role.APPROVER, now=now
    )
    return World(root_key, root, inter_key, inter, alice_key, alice, bob_key, bob)


@pytest.fixture
def w() -> World:
    return build_world()


# --- happy path ------------------------------------------------------------------


def test_publisher_and_approver_verify(w) -> None:
    assert w.verify(w.alice, role=Role.PUBLISHER).role is Role.PUBLISHER
    result = w.verify(w.bob, role=Role.APPROVER)
    assert result.role is Role.APPROVER
    assert result.common_name == "Bob"


def test_certificate_contents(w) -> None:
    assert w.root.issuer == w.root.subject  # self-signed
    root_bc = w.root.extensions.get_extension_for_class(x509.BasicConstraints).value
    inter_bc = w.inter.extensions.get_extension_for_class(x509.BasicConstraints).value
    leaf_bc = w.alice.extensions.get_extension_for_class(x509.BasicConstraints).value
    assert (root_bc.ca, root_bc.path_length) == (True, 1)
    assert (inter_bc.ca, inter_bc.path_length) == (True, 0)
    assert leaf_bc.ca is False
    assert w.alice.version is x509.Version.v3
    assert pki.get_role(w.alice) is Role.PUBLISHER
    assert pki.get_role(w.inter) is None
    assert w.alice.public_key() == w.alice_key.public_key()


def test_pem_round_trip_still_verifies(w) -> None:
    leaf = pki.load_certificate_pem(pki.certificate_to_pem(w.alice))
    inter = pki.load_certificate_pem(pki.certificate_to_pem(w.inter))
    root = pki.load_certificate_pem(pki.certificate_to_pem(w.root))
    crls = [pki.load_crl_pem(pki.crl_to_pem(c)) for c in w.crls()]
    assert pki.verify_chain(leaf, [inter], root, crls, now=NOW).role is Role.PUBLISHER


def test_root_key_survives_keystore(w, tmp_path) -> None:
    fast = keystore.Argon2Params(time_cost=1, memory_cost=1024, parallelism=1)
    path = tmp_path / "root.key"
    keystore.save_private_key(path, w.root_key, "offline root passphrase", fast)
    root_key = keystore.load_private_key(path, "offline root passphrase")
    new_inter = pki.create_intermediate_ca(
        root_key, w.root, keys.generate_signing_key().public_key(), now=NOW
    )
    new_inter.verify_directly_issued_by(w.root)


# --- role ------------------------------------------------------------------------


def test_wrong_role_rejected(w) -> None:
    with pytest.raises(ChainVerificationError, match="role 'publisher'"):
        w.verify(w.alice, role=Role.APPROVER)
    with pytest.raises(ChainVerificationError, match="role 'approver'"):
        w.verify(w.bob, role=Role.PUBLISHER)


# --- trust anchor ----------------------------------------------------------------


def test_attacker_chain_with_same_names_rejected(w) -> None:
    evil = build_world()  # same CA names, different keys
    with pytest.raises(ChainVerificationError, match="not issued by"):
        w.verify(evil.alice, inters=[evil.inter], crls=evil.crls())


def test_attacker_cannot_swap_pinned_root(w) -> None:
    evil = build_world()
    with pytest.raises(ChainVerificationError, match="not issued by"):
        w.verify(w.alice, root=evil.root, crls=w.crls() + evil.crls())


def test_tampered_certificate_rejected(w) -> None:
    der = bytearray(w.alice.public_bytes(serialization.Encoding.DER))
    der[-1] ^= 0x01  # last byte is inside the signature
    tampered = x509.load_der_x509_certificate(bytes(der))
    with pytest.raises(ChainVerificationError, match="not issued by"):
        w.verify(tampered)


# --- validity dates --------------------------------------------------------------


def test_expired_leaf_rejected(w) -> None:
    later = NOW + 400 * DAY
    with pytest.raises(ChainVerificationError, match="'Alice' has expired"):
        w.verify(now=later, crls=w.crls(now=later))


def test_not_yet_valid_rejected(w) -> None:
    earlier = NOW - DAY
    with pytest.raises(ChainVerificationError, match="not valid yet"):
        w.verify(now=earlier, crls=w.crls(now=earlier))


def test_expired_intermediate_rejected(w) -> None:
    short = pki.create_intermediate_ca(
        w.root_key, w.root, w.inter_key.public_key(), validity=10 * DAY, now=NOW
    )
    later = NOW + 30 * DAY
    crls = [
        pki.create_crl(w.root_key, w.root, now=later),
        pki.create_crl(w.inter_key, short, now=later),
    ]
    with pytest.raises(ChainVerificationError, match="Intermediate CA' has expired"):
        w.verify(inters=[short], crls=crls, now=later)


# --- revocation ------------------------------------------------------------------


def test_revoked_leaf_rejected(w) -> None:
    crls = w.crls(revoked_leaves=[w.alice.serial_number])
    with pytest.raises(ChainVerificationError, match="'Alice' has been revoked"):
        w.verify(w.alice, crls=crls)
    assert w.verify(w.bob, crls=crls).role is Role.APPROVER  # Bob is unaffected


def test_revoked_intermediate_rejects_everything_below(w) -> None:
    crls = w.crls(revoked_inters=[w.inter.serial_number])
    for leaf in (w.alice, w.bob):
        with pytest.raises(ChainVerificationError, match="Intermediate CA' has been revoked"):
            w.verify(leaf, crls=crls)


def test_missing_crl_fails_closed(w) -> None:
    with pytest.raises(ChainVerificationError, match="no valid, current CRL"):
        w.verify(crls=[])
    with pytest.raises(ChainVerificationError, match="no valid, current CRL"):
        w.verify(crls=w.crls()[:1])  # only the Root's CRL


def test_stale_crl_rejected(w) -> None:
    old = w.crls(now=NOW - 10 * DAY)  # next_update was 3 days ago
    with pytest.raises(ChainVerificationError, match="no valid, current CRL"):
        w.verify(crls=old)


def test_crl_signed_by_wrong_key_rejected(w) -> None:
    evil = build_world()
    forged = pki.create_crl(evil.inter_key, w.inter, now=NOW)  # right name, wrong key
    with pytest.raises(ChainVerificationError, match="no valid, current CRL"):
        w.verify(crls=[w.crls()[0], forged])


def test_newest_crl_wins(w) -> None:
    old = pki.create_crl(w.inter_key, w.inter, [], crl_number=1, now=NOW)
    new = pki.create_crl(w.inter_key, w.inter, [w.alice.serial_number], crl_number=2, now=NOW)
    root_crl = w.crls()[0]
    with pytest.raises(ChainVerificationError, match="revoked"):
        w.verify(crls=[root_crl, old, new])
    with pytest.raises(ChainVerificationError, match="revoked"):
        w.verify(crls=[root_crl, new, old])


# --- constraints -----------------------------------------------------------------


def test_leaf_cannot_act_as_ca(w) -> None:
    with pytest.raises(ValueError, match="not a CA"):
        pki.issue_certificate(
            w.alice_key, w.alice, keys.generate_signing_key().public_key(), "Mallory",
            Role.APPROVER, now=NOW,
        )  # fmt: skip


def test_leaf_signed_certificate_rejected(w) -> None:
    # Build by hand what issue_certificate refuses to make: a cert signed by Alice.
    mallory_key = keys.generate_signing_key()
    forged = (
        x509.CertificateBuilder()
        .subject_name(pki.make_name("Mallory"))
        .issuer_name(w.alice.subject)
        .public_key(mallory_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - DAY)
        .not_valid_after(NOW + DAY)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([Role.APPROVER.oid]), critical=True)
        .sign(w.alice_key, algorithm=None)
    )
    with pytest.raises(ChainVerificationError, match="'Alice' is not allowed to issue"):
        w.verify(forged, inters=[w.alice, w.inter])


def test_intermediate_path_length_enforced(w) -> None:
    sub_key = keys.generate_signing_key()
    sub = pki.create_intermediate_ca(
        w.inter_key, w.inter, sub_key.public_key(), common_name="Sub CA", now=NOW
    )
    leaf = pki.issue_certificate(
        sub_key, sub, keys.generate_signing_key().public_key(), "Eve", Role.PUBLISHER, now=NOW
    )
    crls = w.crls() + [pki.create_crl(sub_key, sub, now=NOW)]
    with pytest.raises(ChainVerificationError, match="path length exceeded"):
        w.verify(leaf, inters=[sub, w.inter], crls=crls)


def test_leaf_must_hold_ed25519_key(w) -> None:
    with pytest.raises(TypeError):
        pki.issue_certificate(
            w.inter_key, w.inter, keys.generate_encryption_key().public_key(), "X",
            Role.PUBLISHER, now=NOW,
        )  # fmt: skip
