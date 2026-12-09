"""Runtime configuration for the GI telehealth portal."""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DB_PATH = os.environ.get("PORTAL_DB_PATH", str(BASE_DIR / "portal.db"))
LAB_RESULTS_DIR = BASE_DIR / "data" / "lab_results"
LOG_PATH = BASE_DIR / "app.log"

# Signing key for session tokens.
JWT_SECRET = "gi-portal-dev-signing-key-2024"
JWT_ALGORITHM = "HS256"

# Reporting DB service account (used by the nightly export job).
REPORTING_DB_USER = "portal_reporting"
REPORTING_DB_PASSWORD = "Gastro!Reporting2024"

# Okta (OIDC). Values come from the environment; see .env.example.
OKTA_ISSUER = os.environ.get("OKTA_ISSUER", "")
OKTA_CLIENT_ID = os.environ.get("OKTA_CLIENT_ID", "")
