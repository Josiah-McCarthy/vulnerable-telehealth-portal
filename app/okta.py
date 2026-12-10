"""Okta OpenID Connect: authorization code flow with PKCE, ID token validation.

Okta authenticates the person (password + MFA per the Okta authentication policy).
The portal then validates Okta's signed ID token and maps it to a local account for
authorization (role, patient_id), which stays server-side as in PR #7.
"""
import base64
import hashlib
import hmac
import secrets
from urllib.parse import urlencode

import httpx
import jwt
from jwt import PyJWKClient

from app import config


class OIDCError(Exception):
    """Login must fail closed. Message is safe to show; details go to the audit log only."""


_jwks: PyJWKClient | None = None


def jwks_client() -> PyJWKClient:
    global _jwks
    if _jwks is None:
        # Okta publishes its signing keys here; PyJWKClient caches them and refetches on unknown `kid` (key rotation).
        _jwks = PyJWKClient(f"{config.OKTA_ISSUER}/v1/keys", cache_keys=True)
    return _jwks


def require_configured() -> None:
    missing = [n for n, v in (("OKTA_ISSUER", config.OKTA_ISSUER), ("OKTA_CLIENT_ID", config.OKTA_CLIENT_ID),
                              ("OKTA_CLIENT_SECRET", config.OKTA_CLIENT_SECRET)) if not v]
    if missing:
        raise OIDCError(f"Okta is not configured: set {', '.join(missing)} in .env")
    if not config.OKTA_ISSUER.startswith("https://"):
        raise OIDCError("OKTA_ISSUER must be https")


def new_transaction() -> dict:
    """Per-login secrets: state (CSRF), nonce (ID token replay), PKCE verifier (code interception)."""
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return {"state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32),
            "verifier": verifier, "challenge": challenge}


def authorize_url(txn: dict) -> str:
    query = urlencode({
        "client_id": config.OKTA_CLIENT_ID,
        "response_type": "code",
        "scope": "openid profile email",
        "redirect_uri": config.OKTA_REDIRECT_URI,
        "state": txn["state"],
        "nonce": txn["nonce"],
        "code_challenge": txn["challenge"],
        "code_challenge_method": "S256",
    })
    return f"{config.OKTA_ISSUER}/v1/authorize?{query}"


def exchange_code(code: str, verifier: str) -> dict:
    """Back-channel: trade the one-time code for tokens. Client secret travels only here, over TLS."""
    resp = httpx.post(
        f"{config.OKTA_ISSUER}/v1/token",
        data={"grant_type": "authorization_code", "code": code,
              "redirect_uri": config.OKTA_REDIRECT_URI, "code_verifier": verifier},
        auth=(config.OKTA_CLIENT_ID, config.OKTA_CLIENT_SECRET),
        headers={"Accept": "application/json"},
        timeout=10,
    )
    if resp.status_code != 200:
        raise OIDCError("Token exchange failed")
    return resp.json()


def validate_id_token(id_token: str, expected_nonce: str) -> dict:
    try:
        signing_key = jwks_client().get_signing_key_from_jwt(id_token).key
        claims = jwt.decode(
            id_token,
            signing_key,
            algorithms=["RS256"],  # pinned: never accept HS256/none from an asymmetric issuer
            audience=config.OKTA_CLIENT_ID,
            issuer=config.OKTA_ISSUER,
            options={"require": ["iss", "aud", "sub", "exp", "iat", "nonce"]},
            leeway=60,
        )
    except jwt.PyJWTError as exc:
        raise OIDCError("Invalid ID token") from exc
    if not hmac.compare_digest(str(claims["nonce"]), expected_nonce):
        raise OIDCError("Invalid ID token")
    if config.OKTA_REQUIRE_MFA and "mfa" not in claims.get("amr", []):
        raise OIDCError("Multi-factor authentication is required")
    return claims
