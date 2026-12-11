from datetime import datetime, timedelta, timezone

import jwt
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse

from app import audit, config, okta
from app.db import get_conn
from app.security import issue_token

router = APIRouter(prefix="/auth", tags=["okta"])

TXN_COOKIE = "oidc_txn"
TXN_TTL = timedelta(minutes=10)


def _seal(txn: dict) -> str:
    now = datetime.now(timezone.utc)
    body = {k: txn[k] for k in ("state", "nonce", "verifier")}
    return jwt.encode({**body, "iat": now, "exp": now + TXN_TTL, "typ": "oidc_txn"},
                      config.JWT_SECRET, algorithm=config.JWT_ALGORITHM)


def _unseal(token: str | None) -> dict:
    if not token:
        raise okta.OIDCError("Login session missing or expired")
    try:
        txn = jwt.decode(token, config.JWT_SECRET, algorithms=[config.JWT_ALGORITHM],
                         options={"require": ["exp", "state", "nonce", "verifier"]})
    except jwt.PyJWTError as exc:
        raise okta.OIDCError("Login session missing or expired") from exc
    if txn.get("typ") != "oidc_txn":
        raise okta.OIDCError("Login session missing or expired")
    return txn


@router.get("/login")
def okta_login():
    try:
        okta.require_configured()
    except okta.OIDCError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    txn = okta.new_transaction()
    resp = RedirectResponse(okta.authorize_url(txn), status_code=302)
    resp.set_cookie(TXN_COOKIE, _seal(txn), max_age=int(TXN_TTL.total_seconds()), httponly=True,
                    samesite="lax", secure=config.OKTA_REDIRECT_URI.startswith("https://"), path="/auth")
    return resp


@router.get("/callback")
def okta_callback(request: Request, code: str | None = None, state: str | None = None, error: str | None = None):
    def fail(reason: str, public: str, status: int = 401, detail: str | None = None):
        audit.record("auth.oidc.login", "failure", request=request, actor_username=reason, detail=detail)
        raise HTTPException(status_code=status, detail=public)

    if error:
        fail(f"okta_error:{error[:40]}", "Sign-in was not completed")
    try:
        txn = _unseal(request.cookies.get(TXN_COOKIE))
    except okta.OIDCError as exc:
        fail("txn_invalid", str(exc))
    # CSRF / login-injection guard: the state Okta echoes back must be the one we issued to THIS browser.
    if not state or not code or state != txn["state"]:
        fail("state_mismatch", "Sign-in could not be verified")
    try:
        tokens = okta.exchange_code(code, txn["verifier"])
        claims = okta.validate_id_token(tokens.get("id_token", ""), txn["nonce"])
    except okta.OIDCError as exc:
        fail("id_token_rejected", str(exc), detail=exc.detail)

    conn = get_conn()
    # Bind to Okta's immutable `sub`. Email is used once, to link a pre-provisioned account on first login.
    row = conn.execute("SELECT id, username, role, patient_id, okta_sub FROM users WHERE okta_sub = ?",
                       (claims["sub"],)).fetchone()
    if row is None and claims.get("email"):
        row = conn.execute("SELECT id, username, role, patient_id, okta_sub FROM users "
                           "WHERE lower(email) = lower(?) AND okta_sub IS NULL", (claims["email"],)).fetchone()
        if row is not None:
            conn.execute("UPDATE users SET okta_sub = ? WHERE id = ?", (claims["sub"], row["id"]))
            conn.commit()
    conn.close()
    if row is None:
        # Authenticated by Okta but not provisioned in the portal: no access by default.
        audit.record("auth.oidc.login", "denied", request=request, actor_username="unprovisioned")
        raise HTTPException(status_code=403, detail="Your account is not provisioned for this portal")

    actor = {"id": row["id"], "role": row["role"], "username": row["username"]}
    audit.record("auth.oidc.login", "success", request=request, actor=actor)
    body = {"access_token": issue_token(row["id"]), "token_type": "bearer",
            "expires_in": config.TOKEN_TTL_MINUTES * 60, "user": row["username"]}
    out = JSONResponse(body)
    out.delete_cookie(TXN_COOKIE, path="/auth")  # one-time use
    return out
