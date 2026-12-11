"""Runtime configuration for the GI telehealth portal.

Secrets come from the environment only. See .env.example.
"""
import logging
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _load_dotenv(path: Path) -> None:
    """Minimal .env loader: KEY=VALUE lines, never overrides real environment variables."""
    if not path.is_file():
        return
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


if os.environ.get("PORTAL_SKIP_DOTENV") != "1":
    _load_dotenv(BASE_DIR / ".env")

DB_PATH = os.environ.get("PORTAL_DB_PATH", str(BASE_DIR / "portal.db"))
LAB_RESULTS_DIR = BASE_DIR / "data" / "lab_results"
LOG_PATH = Path(os.environ.get("PORTAL_LOG_PATH", str(BASE_DIR / "app.log")))
AUDIT_LOG_PATH = Path(os.environ.get("PORTAL_AUDIT_LOG_PATH", str(BASE_DIR / "audit.log")))

# Session token signing key. The previous hardcoded key was exposed (F-00/F-05) and is retired.
# Set PORTAL_JWT_SECRET (>= 32 bytes, e.g. `python -c "import secrets;print(secrets.token_urlsafe(48))"`).
# If unset in local dev, a random per-process key is generated, so tokens reset on restart.
JWT_SECRET = os.environ.get("PORTAL_JWT_SECRET") or secrets.token_urlsafe(48)
if "PORTAL_JWT_SECRET" not in os.environ:
    logging.getLogger("portal").warning("PORTAL_JWT_SECRET not set; using an ephemeral dev key")
if len(JWT_SECRET.encode()) < 32:
    raise RuntimeError("PORTAL_JWT_SECRET must be at least 32 bytes")
JWT_ALGORITHM = "HS256"

# Access token lifetime. Short-lived tokens bound idle sessions (164.312(a)(2)(iii) automatic logoff).
TOKEN_TTL_MINUTES = int(os.environ.get("PORTAL_TOKEN_TTL_MINUTES", "15"))

# Failed-login throttling (F-14). 5 failures per account or 20 per IP within 15 minutes -> 429 until the window clears.
LOGIN_WINDOW_SECONDS = int(os.environ.get("PORTAL_LOGIN_WINDOW_SECONDS", "900"))
LOGIN_MAX_FAILURES_PER_USER = int(os.environ.get("PORTAL_LOGIN_MAX_FAILURES_PER_USER", "5"))
LOGIN_MAX_FAILURES_PER_IP = int(os.environ.get("PORTAL_LOGIN_MAX_FAILURES_PER_IP", "20"))

# Okta (OIDC authorization code + PKCE). See docs/OKTA.md. The client secret lives only in .env (gitignored).
OKTA_ISSUER = os.environ.get("OKTA_ISSUER", "").rstrip("/")
OKTA_CLIENT_ID = os.environ.get("OKTA_CLIENT_ID", "")
OKTA_CLIENT_SECRET = os.environ.get("OKTA_CLIENT_SECRET", "")
OKTA_REDIRECT_URI = os.environ.get("OKTA_REDIRECT_URI", "http://127.0.0.1:8000/auth/callback")
# Reject Okta logins whose ID token does not show MFA in `amr` (defense in depth on top of the Okta policy).
OKTA_REQUIRE_MFA = os.environ.get("OKTA_REQUIRE_MFA", "1") == "1"
# Step-up: ask Okta for two-factor assurance on every sign-in (OIDC acr_values) and verify the `acr` it returns.
OKTA_ACR = os.environ.get("OKTA_ACR", "urn:okta:loa:2fa:any")

# Local username/password login (F-15). Off by default: Okta is the only way in.
# Tests and offline dev can set PORTAL_ALLOW_LOCAL_LOGIN=1.
ALLOW_LOCAL_LOGIN = os.environ.get("PORTAL_ALLOW_LOCAL_LOGIN", "0") == "1"
