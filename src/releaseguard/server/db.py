"""SQLite storage via SQLAlchemy 2.0."""

from __future__ import annotations

import datetime as dt

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    create_engine,
)
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    #: admin, publisher or approver
    role: Mapped[str] = mapped_column(String(16))


class Release(Base):
    __tablename__ = "releases"
    __table_args__ = (UniqueConstraint("name", "version"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(64), index=True)
    version: Mapped[str] = mapped_column(String(32))
    #: Zero-padded "MMMMMMMMM.mmmmmmmmm.ppppppppp", so text order equals version order.
    version_key: Mapped[str] = mapped_column(String(32), index=True)
    artifact: Mapped[str] = mapped_column(String(64))
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(Integer)
    manifest_json: Mapped[bytes] = mapped_column(LargeBinary)
    signatures_json: Mapped[bytes] = mapped_column(LargeBinary)
    publisher: Mapped[str] = mapped_column(String(128))
    approver: Mapped[str] = mapped_column(String(128))
    uploaded_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    published_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))


class StoredCRL(Base):
    __tablename__ = "crls"

    id: Mapped[int] = mapped_column(primary_key=True)
    #: RFC 4514 name of the CA that signed it. One current CRL per CA.
    issuer: Mapped[str] = mapped_column(String(255), unique=True)
    crl_number: Mapped[int] = mapped_column(Integer)
    pem: Mapped[bytes] = mapped_column(LargeBinary)
    issuer_cert_pem: Mapped[bytes] = mapped_column(LargeBinary)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True))


class AuditEntry(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(primary_key=True)
    timestamp: Mapped[str] = mapped_column(String(32))
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64))
    details: Mapped[str] = mapped_column(Text)
    prev_hash: Mapped[str] = mapped_column(String(64))
    entry_hash: Mapped[str] = mapped_column(String(64), unique=True)
    signature: Mapped[str] = mapped_column(String(128))


def version_key(v: tuple[int, int, int]) -> str:
    """Sortable text form of a version (each part is below 10^9)."""
    return "{:09d}.{:09d}.{:09d}".format(*v)


def make_engine(url: str) -> Engine:
    engine = create_engine(url, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    return engine


def make_sessionmaker(engine: Engine) -> sessionmaker:
    return sessionmaker(engine, expire_on_commit=False)
