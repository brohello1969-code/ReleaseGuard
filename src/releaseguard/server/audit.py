"""Signed, hash-chained audit log.

Every important server event (login, publish, rejection, CRL update) becomes one
entry. Each entry's hash covers its own content **and the previous entry's hash**,
so editing, deleting or reordering any old entry breaks every hash after it. Each
entry hash is also signed with the server's Ed25519 audit key, so someone with
write access to the database can't simply recompute the chain.

    entry_hash = SHA-256( canonical JSON of {id, timestamp, actor, action, details, prev_hash} )
    signature  = Ed25519(audit_key, b"releaseguard/audit/v1" 0x00 entry_hash)
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import json
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from sqlalchemy import select
from sqlalchemy.orm import Session

from releaseguard.crypto import keys
from releaseguard.server.db import AuditEntry

GENESIS = "0" * 64
CONTEXT = b"releaseguard/audit/v1\x00"


def _entry_hash(
    entry_id: int, timestamp: str, actor: str, action: str, details: str, prev: str
) -> str:
    doc = {
        "id": entry_id,
        "timestamp": timestamp,
        "actor": actor,
        "action": action,
        "details": details,
        "prev_hash": prev,
    }
    blob = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def append(
    session: Session,
    key: Ed25519PrivateKey,
    actor: str,
    action: str,
    details: dict[str, Any],
    now: dt.datetime,
) -> AuditEntry:
    """Add one entry to the chain. The caller commits the session."""
    last = session.scalars(select(AuditEntry).order_by(AuditEntry.id.desc()).limit(1)).first()
    entry_id = (last.id + 1) if last else 1
    prev = last.entry_hash if last else GENESIS
    timestamp = now.astimezone(dt.UTC).isoformat(timespec="seconds")
    details_json = json.dumps(details, sort_keys=True, separators=(",", ":"))
    h = _entry_hash(entry_id, timestamp, actor, action, details_json, prev)
    sig = keys.sign(key, CONTEXT + bytes.fromhex(h))
    entry = AuditEntry(
        id=entry_id,
        timestamp=timestamp,
        actor=actor,
        action=action,
        details=details_json,
        prev_hash=prev,
        entry_hash=h,
        signature=base64.b64encode(sig).decode("ascii"),
    )
    session.add(entry)
    session.flush()
    return entry


@dataclass
class ChainReport:
    ok: bool
    entries: int
    problem: str | None = None
    bad_entry: int | None = None


def verify_chain(session: Session, public_key: Ed25519PublicKey) -> ChainReport:
    """Walk the whole log and check every hash link and signature."""
    prev, expected_id, count = GENESIS, 1, 0
    for e in session.scalars(select(AuditEntry).order_by(AuditEntry.id)):
        count += 1
        if e.id != expected_id:
            return ChainReport(False, count, "entry missing (gap in ids)", e.id)
        if e.prev_hash != prev:
            return ChainReport(False, count, "broken link to previous entry", e.id)
        h = _entry_hash(e.id, e.timestamp, e.actor, e.action, e.details, e.prev_hash)
        if h != e.entry_hash:
            return ChainReport(False, count, "entry content was modified", e.id)
        try:
            sig = base64.b64decode(e.signature, validate=True)
        except ValueError:
            return ChainReport(False, count, "bad signature encoding", e.id)
        if not keys.verify(public_key, sig, CONTEXT + bytes.fromhex(h)):
            return ChainReport(False, count, "signature does not match", e.id)
        prev, expected_id = e.entry_hash, expected_id + 1
    return ChainReport(True, count)
