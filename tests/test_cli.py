"""End-to-end test of the ``scs`` CLI: set up a CA, sign, cosign, verify."""

import json

import pytest
from typer.testing import CliRunner

from releaseguard.cli import app

PASS = "test passphrase"


@pytest.fixture
def run(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SCS_PASSPHRASE", PASS)
    runner = CliRunner()

    def _run(*args, ok=True):
        result = runner.invoke(app, [str(a) for a in args])
        if ok:
            assert result.exit_code == 0, result.output
        else:
            assert result.exit_code == 1, result.output
        return result

    return _run


@pytest.fixture
def pki_files(run):
    for name in ("root", "inter", "alice", "bob"):
        run("keygen", "--out", f"{name}.key")
    run("ca", "init-root", "--key", "root.key", "--out", "root.pem")
    run(
        "ca", "init-intermediate", "--root-key", "root.key", "--root-cert", "root.pem",
        "--pubkey", "inter.key.pub.pem", "--out", "inter.pem",
    )  # fmt: skip
    for person, role in (("alice", "publisher"), ("bob", "approver")):
        run(
            "ca", "issue", "--ca-key", "inter.key", "--ca-cert", "inter.pem",
            "--pubkey", f"{person}.key.pub.pem", "--name", person.title(), "--role", role,
            "--out", f"{person}.pem",
        )  # fmt: skip
    run("ca", "crl", "--ca-key", "root.key", "--ca-cert", "root.pem", "--out", "root.crl")
    run("ca", "crl", "--ca-key", "inter.key", "--ca-cert", "inter.pem", "--out", "inter.crl")


VERIFY = ("--root", "root.pem", "--crl", "root.crl", "--crl", "inter.crl")


def _sign_and_cosign(run, artifact="app.zip"):
    run(
        "sign", artifact, "--name", "demo-app", "--version", "1.0.0",
        "--key", "alice.key", "--cert", "alice.pem", "--chain", "inter.pem",
    )  # fmt: skip
    run(
        "cosign", artifact, "--key", "bob.key", "--cert", "bob.pem", "--chain", "inter.pem",
        *VERIFY,
    )  # fmt: skip


def test_full_flow(run, pki_files, tmp_path) -> None:
    (tmp_path / "app.zip").write_bytes(b"release bits")
    _sign_and_cosign(run)
    result = run("verify", "app.zip", *VERIFY)
    assert "published by Alice, approved by Bob" in result.output


def test_private_keys_are_encrypted(run, pki_files, tmp_path) -> None:
    doc = json.loads((tmp_path / "alice.key").read_text())
    assert doc["kdf"]["name"] == "argon2id"
    assert doc["cipher"]["name"] == "aes-256-gcm"


def test_verify_fails_without_approver(run, pki_files, tmp_path) -> None:
    (tmp_path / "app.zip").write_bytes(b"release bits")
    run(
        "sign", "app.zip", "--name", "demo-app", "--version", "1.0.0",
        "--key", "alice.key", "--cert", "alice.pem", "--chain", "inter.pem",
    )  # fmt: skip
    result = run("verify", "app.zip", *VERIFY, ok=False)
    assert "missing approver signature" in result.output


def test_tampered_artifact_fails(run, pki_files, tmp_path) -> None:
    (tmp_path / "app.zip").write_bytes(b"release bits")
    _sign_and_cosign(run)
    (tmp_path / "app.zip").write_bytes(b"release bitz")
    assert "SHA-256" in run("verify", "app.zip", *VERIFY, ok=False).output


def test_approver_refuses_tampered_artifact(run, pki_files, tmp_path) -> None:
    (tmp_path / "app.zip").write_bytes(b"release bits")
    run(
        "sign", "app.zip", "--name", "demo-app", "--version", "1.0.0",
        "--key", "alice.key", "--cert", "alice.pem", "--chain", "inter.pem",
    )  # fmt: skip
    (tmp_path / "app.zip").write_bytes(b"evil bits!!!")
    result = run(
        "cosign", "app.zip", "--key", "bob.key", "--cert", "bob.pem", "--chain", "inter.pem",
        *VERIFY, ok=False,
    )  # fmt: skip
    assert "SHA-256" in result.output


def test_publisher_cannot_cosign(run, pki_files, tmp_path) -> None:
    (tmp_path / "app.zip").write_bytes(b"release bits")
    run(
        "sign", "app.zip", "--name", "demo-app", "--version", "1.0.0",
        "--key", "alice.key", "--cert", "alice.pem", "--chain", "inter.pem",
    )  # fmt: skip
    result = run(
        "cosign", "app.zip", "--key", "alice.key", "--cert", "alice.pem",
        "--chain", "inter.pem", *VERIFY, ok=False,
    )  # fmt: skip
    assert "not a approver certificate" in result.output


def test_revoked_approver_fails(run, pki_files, tmp_path) -> None:
    (tmp_path / "app.zip").write_bytes(b"release bits")
    _sign_and_cosign(run)
    run(
        "ca", "revoke", "--ca-key", "inter.key", "--ca-cert", "inter.pem", "--cert", "bob.pem",
        "--out", "inter.crl",
    )  # fmt: skip
    assert "revoked" in run("verify", "app.zip", *VERIFY, ok=False).output


def test_wrong_passphrase(run, pki_files, tmp_path, monkeypatch) -> None:
    (tmp_path / "app.zip").write_bytes(b"release bits")
    monkeypatch.setenv("SCS_PASSPHRASE", "wrong")
    result = run(
        "sign", "app.zip", "--name", "demo-app", "--version", "1.0.0",
        "--key", "alice.key", "--cert", "alice.pem", "--chain", "inter.pem", ok=False,
    )  # fmt: skip
    assert "wrong passphrase" in result.output


def test_encrypt_decrypt(run, tmp_path) -> None:
    run("keygen", "--type", "x25519", "--out", "bob.enc.key")
    run("keygen", "--type", "x25519", "--out", "eve.enc.key")
    (tmp_path / "build.zip").write_bytes(b"private build " * 10_000)
    run("encrypt", "build.zip", "--to", "bob.enc.key.pub.pem")
    run("decrypt", "build.zip.enc", "--key", "bob.enc.key", "--out", "out.zip")
    assert (tmp_path / "out.zip").read_bytes() == (tmp_path / "build.zip").read_bytes()

    result = run("decrypt", "build.zip.enc", "--key", "eve.enc.key", "--out", "eve.zip", ok=False)
    assert "not a recipient" in result.output
    assert not (tmp_path / "eve.zip").exists()
    assert not (tmp_path / "eve.zip.partial").exists()


def test_decrypt_tampered_writes_nothing(run, tmp_path) -> None:
    run("keygen", "--type", "x25519", "--out", "bob.enc.key")
    (tmp_path / "build.zip").write_bytes(b"private build " * 10_000)
    run("encrypt", "build.zip", "--to", "bob.enc.key.pub.pem")
    blob = bytearray((tmp_path / "build.zip.enc").read_bytes())
    blob[-100] ^= 0x01
    (tmp_path / "build.zip.enc").write_bytes(bytes(blob))
    run("decrypt", "build.zip.enc", "--key", "bob.enc.key", "--out", "out.zip", ok=False)
    assert not (tmp_path / "out.zip").exists()


def test_rotate_and_list(run, pki_files, tmp_path) -> None:
    run("keygen", "--out", "alice2.key")
    run(
        "ca", "rotate", "--ca-key", "inter.key", "--ca-cert", "inter.pem",
        "--old-cert", "alice.pem", "--pubkey", "alice2.key.pub.pem", "--out", "alice2.pem",
        "--crl-out", "inter.crl",
    )  # fmt: skip
    listing = run("ca", "list", "--ca-cert", "inter.pem").output
    assert "REVOKED (superseded)" in listing
    assert listing.count("Alice") == 2

    (tmp_path / "app.zip").write_bytes(b"release bits")
    # The old key is refused, the new one works.
    run(
        "sign", "app.zip", "--name", "demo-app", "--version", "1.0.0",
        "--key", "alice.key", "--cert", "alice.pem", "--chain", "inter.pem",
    )  # fmt: skip
    refused = run(
        "cosign", "app.zip", "--key", "bob.key", "--cert", "bob.pem", "--chain", "inter.pem",
        *VERIFY, ok=False,
    )  # fmt: skip
    assert "superseded" in refused.output
    for f in ("app.zip.manifest.json", "app.zip.sigs.json"):
        (tmp_path / f).unlink()
    run(
        "sign", "app.zip", "--name", "demo-app", "--version", "1.0.0",
        "--key", "alice2.key", "--cert", "alice2.pem", "--chain", "inter.pem",
    )  # fmt: skip
    run(
        "cosign", "app.zip", "--key", "bob.key", "--cert", "bob.pem", "--chain", "inter.pem",
        *VERIFY,
    )  # fmt: skip
    result = run("verify", "app.zip", *VERIFY)
    assert "published by Alice" in result.output


def test_revoke_needs_one_target(run, pki_files) -> None:
    result = run(
        "ca", "revoke", "--ca-key", "inter.key", "--ca-cert", "inter.pem", "--out", "x.crl",
        ok=False,
    )  # fmt: skip
    assert "exactly one" in result.output


def test_server_add_user(run, pki_files, tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("SCS_USER_PASSWORD", "a long password")
    run("server", "add-user", "alice", "--role", "publisher", "--root", "root.pem")
    assert (tmp_path / "server-data" / "audit.key").exists()
    assert len((tmp_path / "server-data" / "jwt.secret").read_bytes()) == 32
    # Second run reloads the encrypted audit key.
    run("server", "add-user", "bob", "--role", "approver", "--root", "root.pem")
    result = run("server", "add-user", "bob", "--role", "approver", "--root", "root.pem", ok=False)
    assert "already exists" in result.output
    monkeypatch.setenv("SCS_PASSPHRASE", "wrong")
    result = run("server", "add-user", "carol", "--role", "admin", "--root", "root.pem", ok=False)
    assert "wrong passphrase" in result.output


def test_update_from_mirror(run, pki_files, tmp_path) -> None:
    (tmp_path / "demo-1.0.0.zip").write_bytes(b"release bits")
    _sign_and_cosign(run, "demo-1.0.0.zip")
    upd = ("update", "--name", "demo-app", "--root", "root.pem", "--install-dir", "app")
    result = run(*upd, "--mirror", ".")
    assert "INSTALLED demo-app 1.0.0" in result.output
    assert result.output.count("PASS") == 6
    assert "demo-app 1.0.0" in run("status", "--install-dir", "app").output
    assert "Up to date" in run(*upd, "--mirror", ".").output

    (tmp_path / "demo-1.0.0.zip").write_bytes(b"evil bits!!!")
    (tmp_path / "app" / ".releaseguard-state.json").unlink()
    result = CliRunner().invoke(app, [*upd, "--mirror", "."])
    assert result.exit_code == 2
    assert "FAIL  4. SHA-256" in result.output
