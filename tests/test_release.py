"""Tests for release manifests and publisher + approver signatures."""

import base64
import dataclasses
import datetime as dt
import json

import pytest

from releaseguard import pki
from releaseguard.crypto import keys
from releaseguard.pki import Role
from releaseguard.release import (
    Manifest,
    ManifestError,
    ReleaseVerificationError,
    SignatureBundle,
    check_artifact,
    create_manifest,
    parse_version,
    sign_manifest,
    verify_release,
    verify_signatures,
)
from tests.test_pki import NOW, build_world

DAY = dt.timedelta(days=1)


@pytest.fixture
def w():
    return build_world()


@pytest.fixture
def artifact(tmp_path):
    path = tmp_path / "demo-app-1.2.0.zip"
    path.write_bytes(b"PK\x03\x04 pretend zip " * 1000)
    return path


@pytest.fixture
def manifest(artifact):
    return create_manifest(artifact, "demo-app", "1.2.0", now=NOW)


def signed_bundle(w, manifest) -> SignatureBundle:
    bundle = SignatureBundle()
    bundle.add(sign_manifest(manifest, w.alice_key, w.alice, Role.PUBLISHER, [w.inter]))
    bundle.add(sign_manifest(manifest, w.bob_key, w.bob, Role.APPROVER, [w.inter]))
    return bundle


def verify(w, manifest, bundle, now=NOW, crls=None):
    return verify_release(manifest, bundle, w.root, w.crls() if crls is None else crls, now=now)


# --- manifest --------------------------------------------------------------------


def test_manifest_fields(artifact, manifest) -> None:
    assert manifest.artifact == artifact.name
    assert manifest.size == artifact.stat().st_size
    assert manifest.expires - manifest.created == dt.timedelta(days=30)
    check_artifact(manifest, artifact)


def test_manifest_json_round_trip(manifest) -> None:
    again = Manifest.from_json(manifest.to_json())
    assert again == manifest
    assert again.canonical_bytes() == manifest.canonical_bytes()


def test_tampered_artifact_detected(artifact, manifest) -> None:
    data = bytearray(artifact.read_bytes())
    data[100] ^= 0x01  # same size, one bit different
    artifact.write_bytes(bytes(data))
    with pytest.raises(ManifestError, match="SHA-256"):
        check_artifact(manifest, artifact)
    artifact.write_bytes(bytes(data) + b"x")
    with pytest.raises(ManifestError, match="size"):
        check_artifact(manifest, artifact)


@pytest.mark.parametrize(
    "change",
    [
        {"extra": "field"},
        {"schema": 2},
        {"version": "1.2"},
        {"version": "01.2.3"},
        {"artifact": "../../etc/passwd"},
        {"sha256": "ABC"},
        {"size": -1},
        {"size": True},
        {"created": "yesterday"},
        {"expires": "2000-01-01T00:00:00Z"},
    ],
)
def test_strict_manifest_parsing(manifest, change) -> None:
    data = manifest.to_dict() | change
    with pytest.raises(ManifestError):
        Manifest.from_dict(data)


def test_missing_field_rejected(manifest) -> None:
    data = manifest.to_dict()
    del data["sha256"]
    with pytest.raises(ManifestError):
        Manifest.from_dict(data)


def test_version_ordering() -> None:
    assert parse_version("1.10.0") > parse_version("1.9.9")
    assert parse_version("2.0.0") > parse_version("1.99.99")


# --- signatures ------------------------------------------------------------------


def test_valid_release(w, manifest) -> None:
    result = verify(w, manifest, signed_bundle(w, manifest))
    assert result.signers[Role.PUBLISHER].common_name == "Alice"
    assert result.signers[Role.APPROVER].common_name == "Bob"


def test_bundle_json_round_trip(w, manifest) -> None:
    bundle = SignatureBundle.from_json(signed_bundle(w, manifest).to_json())
    assert verify(w, manifest, bundle).manifest == manifest


def test_publisher_alone_is_not_enough(w, manifest) -> None:
    bundle = SignatureBundle()
    bundle.add(sign_manifest(manifest, w.alice_key, w.alice, Role.PUBLISHER, [w.inter]))
    with pytest.raises(ReleaseVerificationError, match="missing approver"):
        verify(w, manifest, bundle)


def test_changed_manifest_breaks_signatures(w, manifest) -> None:
    bundle = signed_bundle(w, manifest)
    for change in ({"version": "9.9.9"}, {"sha256": "0" * 64}, {"expires": NOW + 999 * DAY}):
        with pytest.raises(ReleaseVerificationError, match="signature is not valid"):
            verify(w, dataclasses.replace(manifest, **change), bundle)


def test_tampered_signature_rejected(w, manifest) -> None:
    doc = json.loads(signed_bundle(w, manifest).to_json())
    sig = bytearray(base64.b64decode(doc["signatures"][1]["signature"]))
    sig[5] ^= 0x01
    doc["signatures"][1]["signature"] = base64.b64encode(bytes(sig)).decode()
    bundle = SignatureBundle.from_json(json.dumps(doc).encode())
    with pytest.raises(ReleaseVerificationError, match="approver signature is not valid"):
        verify(w, manifest, bundle)


def test_publisher_signature_cannot_be_relabelled_as_approver(w, manifest) -> None:
    # Mallory copies Alice's publisher signature and labels it "approver" with Bob's cert.
    pub_entry = sign_manifest(manifest, w.alice_key, w.alice, Role.PUBLISHER, [w.inter])
    fake = dataclasses.replace(pub_entry, role=Role.APPROVER, certificate=w.bob)
    bundle = SignatureBundle([pub_entry, fake])
    with pytest.raises(ReleaseVerificationError, match="approver signature is not valid"):
        verify(w, manifest, bundle)


def test_sign_refuses_wrong_role_or_key(w, manifest) -> None:
    with pytest.raises(ValueError, match="not a approver"):
        sign_manifest(manifest, w.alice_key, w.alice, Role.APPROVER)
    with pytest.raises(ValueError, match="does not match"):
        sign_manifest(manifest, w.bob_key, w.alice, Role.PUBLISHER)


def test_same_person_cannot_sign_twice(w, manifest) -> None:
    # Alice gets an approver cert for her same key and tries to approve her own release.
    alice_appr = pki.issue_certificate(
        w.inter_key, w.inter, w.alice_key.public_key(), "Alice", Role.APPROVER, now=NOW
    )
    bundle = SignatureBundle()
    bundle.add(sign_manifest(manifest, w.alice_key, w.alice, Role.PUBLISHER, [w.inter]))
    bundle.add(sign_manifest(manifest, w.alice_key, alice_appr, Role.APPROVER, [w.inter]))
    with pytest.raises(ReleaseVerificationError, match="different people"):
        verify(w, manifest, bundle)


def test_duplicate_role_rejected(w, manifest) -> None:
    bundle = signed_bundle(w, manifest)
    with pytest.raises(ReleaseVerificationError, match="already has"):
        bundle.add(sign_manifest(manifest, w.bob_key, w.bob, Role.APPROVER, [w.inter]))
    doubled = SignatureBundle(bundle.entries + bundle.entries[1:])
    with pytest.raises(ReleaseVerificationError, match="more than one"):
        verify(w, manifest, doubled)


def test_revoked_signer_rejected(w, manifest) -> None:
    crls = w.crls(revoked_leaves=[w.bob.serial_number])
    with pytest.raises(ReleaseVerificationError, match="approver certificate rejected.*revoked"):
        verify(w, manifest, signed_bundle(w, manifest), crls=crls)


def test_untrusted_ca_rejected(w, manifest) -> None:
    evil = build_world()
    bundle = SignatureBundle()
    bundle.add(sign_manifest(manifest, evil.alice_key, evil.alice, Role.PUBLISHER, [evil.inter]))
    bundle.add(sign_manifest(manifest, evil.bob_key, evil.bob, Role.APPROVER, [evil.inter]))
    with pytest.raises(ReleaseVerificationError, match="certificate rejected"):
        verify(w, manifest, bundle, crls=w.crls() + evil.crls())


def test_expired_manifest_rejected(w, manifest) -> None:
    later = NOW + 31 * DAY
    with pytest.raises(ReleaseVerificationError, match="expired"):
        verify(w, manifest, signed_bundle(w, manifest), now=later, crls=w.crls(now=later))


def test_future_manifest_rejected(w, artifact) -> None:
    future = create_manifest(artifact, "demo-app", "1.2.0", now=NOW + DAY)
    with pytest.raises(ReleaseVerificationError, match="future"):
        verify(w, future, signed_bundle(w, future))


def test_cosign_flow_checks_publisher_first(w, manifest) -> None:
    bundle = SignatureBundle()
    bundle.add(sign_manifest(manifest, w.alice_key, w.alice, Role.PUBLISHER, [w.inter]))
    signers = verify_signatures(
        manifest, bundle, w.root, w.crls(), required_roles=[Role.PUBLISHER], now=NOW
    )
    assert signers[Role.PUBLISHER].common_name == "Alice"


def test_malformed_signature_file() -> None:
    for blob in (b"nope", b"{}", b'{"signatures": 5}', b'{"signatures": [{"role": "x"}]}'):
        with pytest.raises(ReleaseVerificationError):
            SignatureBundle.from_json(blob)


def test_signature_over_role_and_context(w, manifest) -> None:
    from releaseguard.release import signing_message

    entry = sign_manifest(manifest, w.alice_key, w.alice, Role.PUBLISHER)
    assert keys.verify(
        w.alice_key.public_key(), entry.signature, signing_message(manifest, Role.PUBLISHER)
    )
    assert not keys.verify(w.alice_key.public_key(), entry.signature, manifest.canonical_bytes())
