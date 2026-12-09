from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from app import audit, config
from app.db import get_conn
from app.security import issue_token, verify_password

router = APIRouter(prefix="/api/auth", tags=["auth"])


class LoginRequest(BaseModel):
    username: str
    password: str


@router.post("/login")
def login(body: LoginRequest, request: Request):
    conn = get_conn()
    row = conn.execute("SELECT id, username, role, password_hash FROM users WHERE username = ?", (body.username,)).fetchone()
    ok, new_hash = verify_password(body.password, row["password_hash"] if row else None)
    if not ok:
        conn.close()
        # Feeds brute-force / credential-stuffing detection. Never log the password.
        audit.record("auth.login", "failure", request=request,
                     actor={"id": row["id"], "role": row["role"], "username": row["username"]} if row else None,
                     actor_username=None if row else body.username[:64])
        raise HTTPException(status_code=401, detail="Invalid credentials")
    if new_hash:
        conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (new_hash, row["id"]))
        conn.commit()
    conn.close()
    audit.record("auth.login", "success", request=request,
                 actor={"id": row["id"], "role": row["role"], "username": row["username"]})
    return {
        "access_token": issue_token(row["id"]),
        "token_type": "bearer",
        "expires_in": config.TOKEN_TTL_MINUTES * 60,
    }
