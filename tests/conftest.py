import os
import tempfile

import pytest

os.environ["PORTAL_SKIP_DOTENV"] = "1"  # never read a developer's real .env in tests
os.environ["PORTAL_ALLOW_LOCAL_LOGIN"] = "1"  # local login is a test-only path after F-15
os.environ["PORTAL_JWT_SECRET"] = "test-only-signing-key-not-a-real-secret-0123456789"
os.environ["PORTAL_ARGON2_TEST_PARAMS"] = "1"
_tmp = tempfile.mkdtemp()
os.environ["PORTAL_LOG_PATH"] = os.path.join(_tmp, "app.log")
os.environ["PORTAL_AUDIT_LOG_PATH"] = os.path.join(_tmp, "audit.log")
os.environ["PORTAL_DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")

from fastapi.testclient import TestClient  # noqa: E402

from app.db import init_db  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture()
def client():
    from app import config, ratelimit
    init_db()
    ratelimit.by_username.reset()
    ratelimit.by_ip.reset()
    for path in (config.LOG_PATH, config.AUDIT_LOG_PATH):
        open(path, "w").close()  # fresh logs per test
    return TestClient(app)


def read_audit():
    import json

    from app import config
    with open(config.AUDIT_LOG_PATH) as fh:
        return [json.loads(line) for line in fh if line.strip()]


def login(client, username, password):
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture()
def avery(client):
    return login(client, "avery", "avery-pass")
