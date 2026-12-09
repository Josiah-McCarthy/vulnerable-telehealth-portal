import os
import tempfile

import pytest

os.environ["PORTAL_JWT_SECRET"] = "test-only-signing-key-not-a-real-secret-0123456789"
os.environ["PORTAL_ARGON2_TEST_PARAMS"] = "1"
os.environ["PORTAL_DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")

from fastapi.testclient import TestClient  # noqa: E402

from app.db import init_db  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture()
def client():
    init_db()
    return TestClient(app)


def login(client, username, password):
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture()
def avery(client):
    return login(client, "avery", "avery-pass")
