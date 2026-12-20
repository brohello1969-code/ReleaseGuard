"""Passwords (Argon2id) and login tokens (JWT, HS256)."""

from __future__ import annotations

import datetime as dt
import secrets

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

ROLES = ("admin", "publisher", "approver")
ISSUER = "releaseguard"
_hasher = PasswordHasher()  # Argon2id with the library's RFC 9106 defaults

# A real hash to compare against when the username doesn't exist, so a failed login
# takes the same time whether or not the user exists.
_DUMMY_HASH = _hasher.hash(secrets.token_hex(16))


def hash_password(password: str) -> str:
    if len(password) < 8:
        raise ValueError("password must be at least 8 characters")
    return _hasher.hash(password)


def check_password(password_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and bool(password_hash)
    except (VerificationError, InvalidHashError):
        return False


def make_token(
    secret: bytes, username: str, role: str, now: dt.datetime, lifetime: dt.timedelta
) -> str:
    claims = {
        "iss": ISSUER,
        "sub": username,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + lifetime).timestamp()),
    }
    return jwt.encode(claims, secret, algorithm="HS256")


class TokenError(Exception):
    pass


def read_token(secret: bytes, token: str, now: dt.datetime) -> dict:
    """Validate a token and return its claims. Only HS256 is accepted (no "none")."""
    try:
        claims = jwt.decode(
            token,
            secret,
            algorithms=["HS256"],
            issuer=ISSUER,
            options={
                "require": ["exp", "iat", "sub", "iss"],
                "verify_exp": False,
                "verify_iat": False,
                "verify_nbf": False,
            },
        )
    except jwt.PyJWTError as exc:
        raise TokenError("invalid token") from exc
    # Times are checked against the server clock (which tests can pin).
    ts = int(now.timestamp())
    if claims["exp"] <= ts:
        raise TokenError("token has expired")
    if claims["iat"] > ts + 60:
        raise TokenError("token issued in the future")
    if claims.get("role") not in ROLES:
        raise TokenError("invalid token")
    return claims
