"""Password hashing and session tokens."""
import hashlib
import hmac
import os
import re
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app import config
from app.db_conn import get_conn

bearer = HTTPBearer(auto_error=False)

# argon2id with argon2-cffi defaults (RFC 9106 low-memory profile: t=3, m=64 MiB, p=4).
# The test suite sets PORTAL_ARGON2_TEST_PARAMS=1 for speed. Never set it outside tests.
_hasher = (
    PasswordHasher(time_cost=1, memory_cost=1024, parallelism=1)
    if os.environ.get("PORTAL_ARGON2_TEST_PARAMS") == "1"
    else PasswordHasher()
)
_LEGACY_MD5 = re.compile(r"^[0-9a-f]{32}$")
# Used to spend the same time on unknown usernames, so response timing doesn't reveal which accounts exist.
_DUMMY_HASH = _hasher.hash("timing-equalizer-not-a-password")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> tuple[bool, str | None]:
    """Return (ok, new_hash). new_hash is set when the stored hash should be upgraded."""
    if password_hash is None:
        try:
            _hasher.verify(_DUMMY_HASH, password)
        except VerificationError:
            pass
        return False, None

    if _LEGACY_MD5.match(password_hash):
        # Pre-migration account: verify once against MD5, then upgrade to argon2id.
        ok = hmac.compare_digest(hashlib.md5(password.encode()).hexdigest(), password_hash)
        return ok, (hash_password(password) if ok else None)

    try:
        _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False, None
    return True, (hash_password(password) if _hasher.check_needs_rehash(password_hash) else None)


def issue_token(user_id: int) -> str:
    now = datetime.now(timezone.utc)
    claims = {"sub": str(user_id), "iat": now, "exp": now + timedelta(minutes=config.TOKEN_TTL_MINUTES)}
    return jwt.encode(claims, config.JWT_SECRET, algorithm=config.JWT_ALGORITHM)


def current_user(creds: HTTPAuthorizationCredentials | None = Depends(bearer)) -> dict:
    if creds is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        claims = jwt.decode(
            creds.credentials,
            config.JWT_SECRET,
            algorithms=[config.JWT_ALGORITHM],
            options={"require": ["sub", "iat", "exp"]},
        )
        user_id = int(claims["sub"])
    except (jwt.PyJWTError, KeyError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid token")

    # Identity and authorization attributes come from the user store, never from token claims.
    conn = get_conn()
    row = conn.execute(
        "SELECT id, username, role, patient_id FROM users WHERE id = ?", (user_id,)
    ).fetchone()
    conn.close()
    if row is None:
        raise HTTPException(status_code=401, detail="Invalid token")
    return dict(row)
