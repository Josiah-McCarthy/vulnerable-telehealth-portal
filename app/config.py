"""Runtime configuration for the GI telehealth portal.

Secrets come from the environment only. See .env.example.
"""
import logging
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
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

# Okta (OIDC). Values come from the environment; see .env.example.
OKTA_ISSUER = os.environ.get("OKTA_ISSUER", "")
OKTA_CLIENT_ID = os.environ.get("OKTA_CLIENT_ID", "")
