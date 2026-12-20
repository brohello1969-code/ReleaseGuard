"""FastAPI update server.

Public (no login), used by the updater client:

* ``GET /health``
* ``GET /releases`` and ``GET /releases/{name}``: published releases
* ``GET /releases/{name}/latest``: newest release's manifest and signatures
* ``GET /releases/{name}/{version}/manifest`` | ``/signatures`` | ``/artifact``
* ``GET /crls``: the current CRL of every CA, as PEM

Logged in (``Authorization: Bearer <token>`` from ``POST /auth/login``):

* ``POST /releases`` (publisher, approver or admin): upload through the publish gate
* ``POST /crls`` (admin): upload a newer CRL
* ``GET /audit`` and ``GET /audit/verify`` (admin): the audit log and its check

The server is a *distribution point*, not a trust anchor: clients re-check
everything themselves, so a hacked server or mirror still can't make them install
a bad release.
"""

import json
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile, status
from fastapi.responses import FileResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from releaseguard import __version__, pki
from releaseguard.server import audit, auth, gate
from releaseguard.server.config import Settings
from releaseguard.server.db import (
    AuditEntry,
    Release,
    StoredCRL,
    User,
    make_engine,
    make_sessionmaker,
)

STATIC_DIR = Path(__file__).parent / "static"
DASHBOARD_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105 - token type name, not a secret
    expires_in: int


class ReleaseInfo(BaseModel):
    name: str
    version: str
    artifact: str
    sha256: str
    size: int
    publisher: str
    approver: str
    published_at: str


def _info(r: Release) -> ReleaseInfo:
    return ReleaseInfo(
        name=r.name,
        version=r.version,
        artifact=r.artifact,
        sha256=r.sha256,
        size=r.size,
        publisher=r.publisher,
        approver=r.approver,
        published_at=r.published_at.isoformat(timespec="seconds"),
    )


def create_app(settings: Settings) -> FastAPI:
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    settings.artifact_dir.mkdir(parents=True, exist_ok=True)
    engine = make_engine(settings.db_url)
    sessions = make_sessionmaker(engine)
    bearer = HTTPBearer(auto_error=False)

    app = FastAPI(
        title="ReleaseGuard update server",
        version=__version__,
        description="Signed software updates. Every release needs a publisher and an "
        "approver signature that chain to the pinned Root CA.",
    )
    app.state.settings = settings
    app.state.sessions = sessions
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.path == "/dashboard" or request.url.path.startswith("/static/"):
            response.headers["Content-Security-Policy"] = DASHBOARD_CSP
            response.headers["X-Frame-Options"] = "DENY"
        return response

    def get_session() -> Iterator[Session]:
        with sessions() as session:
            yield session

    SessionDep = Annotated[Session, Depends(get_session)]

    def current_user(
        session: SessionDep,
        creds: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    ) -> User:
        if creds is None:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "login required")
        try:
            claims = auth.read_token(settings.jwt_secret, creds.credentials, settings.now())
        except auth.TokenError as exc:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, str(exc)) from exc
        user = session.scalars(select(User).where(User.username == claims["sub"])).first()
        if user is None or user.role != claims["role"]:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid token")
        return user

    def require(*roles: str):
        def dep(user: Annotated[User, Depends(current_user)]) -> User:
            if user.role not in roles:
                raise HTTPException(status.HTTP_403_FORBIDDEN, "not allowed for your role")
            return user

        return dep

    def log(session: Session, actor: str, action: str, **details: Any) -> None:
        audit.append(session, settings.audit_key, actor, action, details, settings.now())

    def client_ip(request: Request) -> str:
        return request.client.host if request.client else "?"

    # --- auth --------------------------------------------------------------------

    @app.post("/auth/login", response_model=TokenResponse, tags=["auth"])
    def login(body: LoginRequest, request: Request, session: SessionDep) -> TokenResponse:
        user = session.scalars(select(User).where(User.username == body.username)).first()
        if user is None or not auth.check_password(user.password_hash, body.password):
            if user is None:
                auth.check_password(None, body.password)  # same work, so timing doesn't leak
            log(session, body.username[:64], "login_failed", ip=client_ip(request))
            session.commit()
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "wrong username or password")
        token = auth.make_token(
            settings.jwt_secret, user.username, user.role, settings.now(), settings.token_lifetime
        )
        log(session, user.username, "login", ip=client_ip(request))
        session.commit()
        return TokenResponse(
            access_token=token, expires_in=int(settings.token_lifetime.total_seconds())
        )

    # --- dashboard ----------------------------------------------------------------------

    @app.get("/", include_in_schema=False)
    def root() -> RedirectResponse:
        return RedirectResponse("/dashboard")

    @app.get("/dashboard", include_in_schema=False)
    def dashboard() -> FileResponse:
        return FileResponse(STATIC_DIR / "dashboard.html", media_type="text/html")

    # --- public read API ------------------------------------------------------------

    @app.get("/health", tags=["public"])
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.get("/releases", response_model=list[ReleaseInfo], tags=["public"])
    def list_releases(session: SessionDep) -> list[ReleaseInfo]:
        rows = session.scalars(select(Release).order_by(Release.name, Release.version_key.desc()))
        return [_info(r) for r in rows]

    def _get(session: Session, name: str, version: str | None = None) -> Release:
        q = select(Release).where(Release.name == name)
        if version is None:
            q = q.order_by(Release.version_key.desc()).limit(1)
        else:
            q = q.where(Release.version == version)
        release = session.scalars(q).first()
        if release is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "release not found")
        return release

    @app.get("/releases/{name}", response_model=list[ReleaseInfo], tags=["public"])
    def list_versions(name: str, session: SessionDep) -> list[ReleaseInfo]:
        rows = session.scalars(
            select(Release).where(Release.name == name).order_by(Release.version_key.desc())
        )
        return [_info(r) for r in rows]

    @app.get("/releases/{name}/latest", tags=["public"])
    def latest(name: str, session: SessionDep) -> dict[str, Any]:
        r = _get(session, name)
        return {
            "release": _info(r).model_dump(),
            "manifest": json.loads(r.manifest_json),
            "signatures": json.loads(r.signatures_json),
        }

    @app.get("/releases/{name}/{version}/manifest", tags=["public"])
    def get_manifest(name: str, version: str, session: SessionDep) -> Response:
        return Response(_get(session, name, version).manifest_json, media_type="application/json")

    @app.get("/releases/{name}/{version}/signatures", tags=["public"])
    def get_signatures(name: str, version: str, session: SessionDep) -> Response:
        r = _get(session, name, version)
        return Response(r.signatures_json, media_type="application/json")

    @app.get("/releases/{name}/{version}/artifact", tags=["public"])
    def get_artifact(name: str, version: str, session: SessionDep) -> FileResponse:
        r = _get(session, name, version)
        return FileResponse(
            gate.artifact_path(settings, r),
            media_type="application/octet-stream",
            filename=r.artifact,
        )

    @app.get("/crls", response_class=PlainTextResponse, tags=["public"])
    def get_crls(session: SessionDep) -> str:
        rows = session.scalars(select(StoredCRL).order_by(StoredCRL.issuer))
        return "".join(row.pem.decode("ascii") for row in rows)

    @app.get("/crls/status", tags=["public"])
    def crl_status(session: SessionDep) -> list[dict[str, Any]]:
        out = []
        for row in session.scalars(select(StoredCRL).order_by(StoredCRL.issuer)):
            crl = pki.load_crl_pem(row.pem)
            out.append(
                {
                    "issuer": row.issuer,
                    "crl_number": row.crl_number,
                    "revoked": len(list(crl)),
                    "this_update": crl.last_update_utc.isoformat(),
                    "next_update": crl.next_update_utc.isoformat() if crl.next_update_utc else None,
                    "updated_at": row.updated_at.isoformat(timespec="seconds"),
                }
            )
        return out

    # --- publishing -------------------------------------------------------------------

    @app.post("/releases", response_model=ReleaseInfo, status_code=201, tags=["publish"])
    def upload_release(
        session: SessionDep,
        user: Annotated[User, Depends(require("publisher", "approver", "admin"))],
        artifact: Annotated[UploadFile, File(description="The release file")],
        manifest: Annotated[UploadFile, File(description="<artifact>.manifest.json")],
        signatures: Annotated[UploadFile, File(description="<artifact>.sigs.json")],
    ) -> ReleaseInfo:
        manifest_json = manifest.file.read(64 * 1024)
        signatures_json = signatures.file.read(256 * 1024)
        try:
            release = gate.publish(
                session,
                settings,
                artifact.filename or "",
                artifact.file,
                manifest_json,
                signatures_json,
                user.id,
            )
        except gate.GateRejected as exc:
            session.rollback()
            log(
                session,
                user.username,
                "publish_rejected",
                artifact=artifact.filename,
                reason=str(exc),
            )
            session.commit()
            raise HTTPException(422, f"rejected: {exc}") from exc
        log(
            session,
            user.username,
            "publish",
            name=release.name,
            version=release.version,
            sha256=release.sha256,
            publisher=release.publisher,
            approver=release.approver,
        )
        session.commit()
        return _info(release)

    @app.post("/crls", tags=["admin"])
    def upload_crl(
        session: SessionDep,
        user: Annotated[User, Depends(require("admin"))],
        crl: Annotated[UploadFile, File(description="CRL (PEM)")],
        issuer_cert: Annotated[
            UploadFile, File(description="Certificate of the CA that signed it")
        ],
    ) -> dict[str, Any]:
        try:
            row = gate.update_crl(session, settings, crl.file.read(), issuer_cert.file.read())
        except gate.GateRejected as exc:
            session.rollback()
            log(session, user.username, "crl_rejected", reason=str(exc))
            session.commit()
            raise HTTPException(422, f"rejected: {exc}") from exc
        log(session, user.username, "crl_update", issuer=row.issuer, crl_number=row.crl_number)
        session.commit()
        return {"issuer": row.issuer, "crl_number": row.crl_number}

    # --- audit -------------------------------------------------------------------------

    @app.get("/audit", tags=["admin"])
    def get_audit(
        session: SessionDep,
        _user: Annotated[User, Depends(require("admin"))],
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        rows = session.scalars(
            select(AuditEntry).order_by(AuditEntry.id.desc()).limit(min(max(limit, 1), 1000))
        )
        return [
            {
                "id": e.id,
                "timestamp": e.timestamp,
                "actor": e.actor,
                "action": e.action,
                "details": e.details,
                "entry_hash": e.entry_hash,
            }
            for e in rows
        ]

    @app.get("/audit/verify", tags=["admin"])
    def verify_audit(
        session: SessionDep, _user: Annotated[User, Depends(require("admin"))]
    ) -> dict[str, Any]:
        report = audit.verify_chain(session, settings.audit_key.public_key())
        return report.__dict__

    return app


def create_user(settings: Settings, username: str, password: str, role: str) -> None:
    """Add a user (used by ``scs server add-user``)."""
    if role not in auth.ROLES:
        raise ValueError(f"role must be one of {', '.join(auth.ROLES)}")
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    sessions = make_sessionmaker(make_engine(settings.db_url))
    with sessions() as session:
        if session.scalars(select(User).where(User.username == username)).first():
            raise ValueError(f"user {username} already exists")
        session.add(User(username=username, password_hash=auth.hash_password(password), role=role))
        audit.append(
            session, settings.audit_key, "cli", "user_created", {"user": username, "role": role},
            settings.now(),
        )  # fmt: skip
        session.commit()
