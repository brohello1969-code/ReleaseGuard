"""Tests for the FastAPI update server: login, publish gate, downloads, CRLs, audit log."""

import datetime as dt
import json

import pytest
from cryptography import x509
from fastapi.testclient import TestClient
from sqlalchemy import update

from releaseguard import pki
from releaseguard.crypto import keys
from releaseguard.pki import Role
from releaseguard.release import SignatureBundle, create_manifest, sign_manifest
from releaseguard.server.app import create_app, create_user
from releaseguard.server.config import Settings
from releaseguard.server.db import AuditEntry
from tests.test_pki import NOW, build_world

PW = "long enough password"


@pytest.fixture
def w():
    return build_world()


@pytest.fixture
def settings(w, tmp_path):
    return Settings(
        data_dir=tmp_path / "server",
        trusted_root=w.root,
        jwt_secret=b"k" * 32,
        audit_key=keys.generate_signing_key(),
        clock=lambda: NOW,
    )


@pytest.fixture
def client(settings, w):
    app = create_app(settings)
    for user, role in (("admin", "admin"), ("alice", "publisher"), ("bob", "approver")):
        create_user(settings, user, PW, role)
    c = TestClient(app)
    c.app_state = app.state
    # Admin uploads both CRLs.
    tok = login(c, "admin")
    for crl, issuer in zip(w.crls(), (w.root, w.inter), strict=True):
        r = c.post(
            "/crls",
            headers=auth(tok),
            files={"crl": pki.crl_to_pem(crl), "issuer_cert": pki.certificate_to_pem(issuer)},
        )
        assert r.status_code == 200, r.text
    return c


def login(c, user, pw=PW) -> str:
    r = c.post("/auth/login", json={"username": user, "password": pw})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def auth(token):
    return {"Authorization": f"Bearer {token}"}


def make_release(w, tmp_path, version="1.0.0", data=b"app bits", approver=True, name="demo"):
    art = tmp_path / f"{name}-{version}.zip"
    art.write_bytes(data)
    m = create_manifest(art, name, version, now=NOW)
    b = SignatureBundle()
    b.add(sign_manifest(m, w.alice_key, w.alice, Role.PUBLISHER, [w.inter]))
    if approver:
        b.add(sign_manifest(m, w.bob_key, w.bob, Role.APPROVER, [w.inter]))
    return art, m.to_json(), b.to_json()


def upload(c, token, art, manifest, sigs, data=None):
    return c.post(
        "/releases",
        headers=auth(token),
        files={
            "artifact": (art.name, data if data is not None else art.read_bytes()),
            "manifest": ("m.json", manifest),
            "signatures": ("s.json", sigs),
        },
    )


# --- auth --------------------------------------------------------------------------


def test_health(client) -> None:
    assert client.get("/health").json()["status"] == "ok"


def test_login_wrong_password(client) -> None:
    r = client.post("/auth/login", json={"username": "alice", "password": "nope nope"})
    assert r.status_code == 401
    r = client.post("/auth/login", json={"username": "ghost", "password": "nope nope"})
    assert r.status_code == 401


def test_upload_needs_login(client, w, tmp_path) -> None:
    art, m, s = make_release(w, tmp_path)
    assert upload(client, "garbage", art, m, s).status_code == 401
    r = client.post("/releases", files={"artifact": ("a", b"x")})
    assert r.status_code == 401


def test_forged_and_expired_tokens(client, settings) -> None:
    import jwt

    forged = jwt.encode(
        {"iss": "releaseguard", "sub": "admin", "role": "admin", "iat": 0, "exp": 2**40},
        b"x" * 32,
        algorithm="HS256",
    )
    assert client.get("/audit", headers=auth(forged)).status_code == 401
    none_alg = jwt.encode(
        {"iss": "releaseguard", "sub": "admin", "role": "admin", "iat": 0, "exp": 2**40},
        None,
        algorithm="none",
    )
    assert client.get("/audit", headers=auth(none_alg)).status_code == 401
    tok = login(client, "admin")
    settings.clock = lambda: NOW + dt.timedelta(hours=2)
    assert client.get("/audit", headers=auth(tok)).status_code == 401


def test_roles_enforced(client) -> None:
    tok = login(client, "alice")
    assert client.get("/audit", headers=auth(tok)).status_code == 403
    r = client.post("/crls", headers=auth(tok), files={"crl": b"x", "issuer_cert": b"y"})
    assert r.status_code == 403


# --- publish gate --------------------------------------------------------------------


def test_publish_and_download(client, w, tmp_path) -> None:
    art, m, s = make_release(w, tmp_path)
    r = upload(client, login(client, "alice"), art, m, s)
    assert r.status_code == 201, r.text
    assert r.json()["publisher"] == "Alice"
    assert r.json()["approver"] == "Bob"

    latest = client.get("/releases/demo/latest").json()
    assert latest["manifest"]["version"] == "1.0.0"
    assert len(latest["signatures"]["signatures"]) == 2
    assert client.get("/releases/demo/1.0.0/artifact").content == b"app bits"
    assert client.get("/releases/demo/1.0.0/manifest").content == m
    assert json.loads(client.get("/releases/demo/1.0.0/signatures").content)
    assert [x["version"] for x in client.get("/releases").json()] == ["1.0.0"]
    assert client.get("/releases/demo/9.9.9/artifact").status_code == 404


@pytest.mark.parametrize(
    ("case", "reason"),
    [
        ("no_approver", "missing approver"),
        ("tampered_file", "SHA-256"),
        ("wrong_name", "file name"),
        ("bad_manifest", "not valid JSON"),
    ],
)
def test_gate_rejections(client, w, tmp_path, case, reason) -> None:
    tok = login(client, "alice")
    art, m, s = make_release(w, tmp_path, approver=case != "no_approver")
    data = None
    if case == "tampered_file":
        data = b"evil bits"[: len(b"app bits")]
    if case == "wrong_name":
        art = art.rename(tmp_path / "other.zip")
    if case == "bad_manifest":
        m = b"{"
    r = upload(client, tok, art, m, s, data=data)
    assert r.status_code == 422
    assert reason in r.json()["detail"]
    assert client.get("/releases").json() == []


def test_gate_rejects_untrusted_ca(client, w, tmp_path) -> None:
    evil = build_world()
    art, m, s = make_release(evil, tmp_path)
    r = upload(client, login(client, "alice"), art, m, s)
    assert r.status_code == 422
    assert "certificate rejected" in r.json()["detail"]


def test_gate_rejects_downgrade_and_duplicate(client, w, tmp_path) -> None:
    tok = login(client, "alice")
    assert upload(client, tok, *make_release(w, tmp_path, "1.2.0")).status_code == 201
    for v in ("1.2.0", "1.1.9"):
        r = upload(client, tok, *make_release(w, _sub(tmp_path, v), v))
        assert r.status_code == 422
        assert "not newer" in r.json()["detail"]
    assert upload(client, tok, *make_release(w, _sub(tmp_path, "x"), "1.10.0")).status_code == 201


def _sub(tmp_path, name):
    p = tmp_path / name
    p.mkdir(exist_ok=True)
    return p


def test_revocation_on_server_blocks_publish(client, w, tmp_path) -> None:
    reg = pki.CARegistry()
    reg.record(w.alice)
    reg.crl_number = 1  # the fixture already uploaded CRL number 1
    reg.revoke(w.alice.serial_number, x509.ReasonFlags.key_compromise, now=NOW)
    crl = reg.make_crl(w.inter_key, w.inter, now=NOW)
    admin = login(client, "admin")
    r = client.post(
        "/crls",
        headers=auth(admin),
        files={"crl": pki.crl_to_pem(crl), "issuer_cert": pki.certificate_to_pem(w.inter)},
    )
    assert r.status_code == 200, r.text
    assert r.json()["crl_number"] == 2
    r = upload(client, login(client, "alice"), *make_release(w, tmp_path))
    assert r.status_code == 422
    assert "keyCompromise" in r.json()["detail"]
    assert pki.crl_to_pem(crl).decode() in client.get("/crls").text


def test_crl_rollback_and_forgery_rejected(client, w) -> None:
    admin = login(client, "admin")
    old = pki.create_crl(w.inter_key, w.inter, crl_number=1, now=NOW)
    r = client.post(
        "/crls",
        headers=auth(admin),
        files={"crl": pki.crl_to_pem(old), "issuer_cert": pki.certificate_to_pem(w.inter)},
    )
    assert r.status_code == 422
    assert "not newer" in r.json()["detail"]
    evil = build_world()
    forged = pki.create_crl(evil.inter_key, evil.inter, crl_number=99, now=NOW)
    r = client.post(
        "/crls",
        headers=auth(admin),
        files={"crl": pki.crl_to_pem(forged), "issuer_cert": pki.certificate_to_pem(evil.inter)},
    )
    assert r.status_code == 422
    assert "pinned Root" in r.json()["detail"]


# --- audit log ---------------------------------------------------------------------------


def test_audit_log_records_and_verifies(client, w, tmp_path) -> None:
    upload(client, login(client, "alice"), *make_release(w, tmp_path, approver=False))
    upload(client, login(client, "alice"), *make_release(w, _sub(tmp_path, "b")))
    admin = login(client, "admin")
    actions = [e["action"] for e in client.get("/audit", headers=auth(admin)).json()]
    assert "publish" in actions
    assert "publish_rejected" in actions
    assert "crl_update" in actions
    assert client.get("/audit/verify", headers=auth(admin)).json()["ok"] is True


def test_audit_log_tampering_detected(client) -> None:
    admin = login(client, "admin")
    with client.app_state.sessions() as session:
        session.execute(
            update(AuditEntry).where(AuditEntry.id == 2).values(details='{"edited":true}')
        )
        session.commit()
    report = client.get("/audit/verify", headers=auth(admin)).json()
    assert report["ok"] is False
    assert report["bad_entry"] == 2


def test_audit_log_deletion_detected(client) -> None:
    from sqlalchemy import delete

    admin = login(client, "admin")
    with client.app_state.sessions() as session:
        session.execute(delete(AuditEntry).where(AuditEntry.id == 3))
        session.commit()
    report = client.get("/audit/verify", headers=auth(admin)).json()
    assert report["ok"] is False


# --- dashboard -----------------------------------------------------------------------------


def test_dashboard_served_with_csp(client) -> None:
    r = client.get("/dashboard")
    assert r.status_code == 200
    assert "ReleaseGuard dashboard" in r.text
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp
    assert "unsafe-inline" not in csp
    assert r.headers["x-frame-options"] == "DENY"
    for asset in ("dashboard.js", "dashboard.css"):
        assert client.get(f"/static/{asset}").status_code == 200
    assert client.get("/", follow_redirects=False).headers["location"] == "/dashboard"


def test_dashboard_js_never_uses_innerhtml() -> None:
    from releaseguard.server.app import STATIC_DIR

    js = (STATIC_DIR / "dashboard.js").read_text()
    assert "innerHTML" not in js.replace("never innerHTML", "")
    assert "textContent" in js


def test_crl_status(client, w) -> None:
    items = client.get("/crls/status").json()
    assert {i["issuer"] for i in items} == {
        w.root.subject.rfc4514_string(),
        w.inter.subject.rfc4514_string(),
    }
    assert all(i["crl_number"] == 1 and i["revoked"] == 0 for i in items)
