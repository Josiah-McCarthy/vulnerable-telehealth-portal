from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app import audit, config, ratelimit
from app.db import get_conn
from app.security import issue_token, verify_password

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str


def _user_key(username: str) -> str:
    return "u:" + username.strip().lower()[:64]


def _ip_key(request: Request) -> str:
    return "ip:" + (request.client.host if request.client else "unknown")


@router.post("/login")
def login(body: LoginRequest, request: Request):
    if not config.ALLOW_LOCAL_LOGIN:
        # F-15: local passwords are retired. Okta (OIDC + MFA policy) is the only way in.
        raise HTTPException(status_code=404, detail="Local login is disabled. Sign in at /auth/login.")
    user_key, ip_key = _user_key(body.username), _ip_key(request)

    # Check limits BEFORE touching the password, so a locked account costs no argon2 work and reveals nothing.
    wait = max(ratelimit.by_username.retry_after(user_key), ratelimit.by_ip.retry_after(ip_key))
    if wait:
        audit.record("auth.login", "denied", request=request, actor_username=body.username[:64])
        raise HTTPException(
            status_code=429,
            detail="Too many failed attempts. Try again later.",
            headers={"Retry-After": str(wait)},
        )

    conn = get_conn()
    row = conn.execute("SELECT id, username, role, password_hash FROM users WHERE username = ?", (body.username,)).fetchone()
    ok, new_hash = verify_password(body.password, row["password_hash"] if row else None)
    if not ok:
        conn.close()
        ratelimit.by_username.record_failure(user_key)
        ratelimit.by_ip.record_failure(ip_key)
        # Feeds brute-force / credential-stuffing detection. Never log the password.
        audit.record("auth.login", "failure", request=request,
                     actor={"id": row["id"], "role": row["role"], "username": row["username"]} if row else None,
                     actor_username=None if row else body.username[:64])
        raise HTTPException(status_code=401, detail="Invalid credentials")
    if new_hash:
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, row["id"]))
        conn.commit()
    conn.close()
    # Success clears the account's counter; the IP counter keeps counting so stuffing can't be laundered
    # through one known-good account.
    ratelimit.by_username.reset(user_key)
    audit.record("auth.login", "success", request=request,
                 actor={"id": row["id"], "role": row["role"], "username": row["username"]})
    return {
        "access_token": issue_token(row["id"]),
        "token_type": "bearer",
        "expires_in": config.TOKEN_TTL_MINUTES * 60,
    }
