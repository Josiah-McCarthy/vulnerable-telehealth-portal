"""Security regression tests.

Each test asserts the SECURE behavior and is marked xfail(strict=True) while the
issue is open. Fixing the bug makes the test pass, which makes strict xfail FAIL,
so the fix PR must also delete the marker. That flip is the proof of fix.
"""
import pytest

from tests.conftest import login

OPEN = pytest.mark.xfail(strict=True, reason="open security issue")


def _claims(**extra):
    """Valid, unexpired base claims so each test isolates the one property it checks."""
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    return {"iat": now, "exp": now + timedelta(minutes=5), **extra}


def test_patient_cannot_read_another_patients_record(client, avery):
    r = client.get("/api/patients/2/record", headers=avery)
    assert r.status_code in (403, 404)


LEAKED_KEY = "gi-portal-dev-signing-key-2024"  # exposed via F-03 path traversal; must be dead


def test_token_signed_with_leaked_key_is_rejected(client):
    import jwt
    forged = jwt.encode(
        _claims(sub="4", username="dr.lee", role="provider", patient_id=None), LEAKED_KEY, algorithm="HS256"
    )
    r = client.get("/api/patients/2/record", headers={"Authorization": f"Bearer {forged}"})
    assert r.status_code == 401


def test_token_for_nonexistent_user_is_rejected(client):
    import jwt

    from app import config
    ghost = jwt.encode(_claims(sub="999", role="provider"), config.JWT_SECRET, algorithm="HS256")
    r = client.get("/api/patients/2/record", headers={"Authorization": f"Bearer {ghost}"})
    assert r.status_code == 401


def test_role_claim_in_token_is_ignored(client):
    import jwt

    from app import config
    # Real user avery (id 1, patient) claims to be a provider for patient 2.
    escalated = jwt.encode(_claims(sub="1", role="provider", patient_id=2), config.JWT_SECRET, algorithm="HS256")
    r = client.get("/api/patients/2/record", headers={"Authorization": f"Bearer {escalated}"})
    assert r.status_code == 404

def test_provider_search_is_not_injectable(client, avery):
    r = client.get("/api/providers/search", params={"q": "zzz') OR 1=1 --"}, headers=avery)
    assert r.json() == []


def test_provider_search_state_is_not_injectable(client, avery):
    r = client.get("/api/providers/search", params={"state": "XX' OR '1'='1"}, headers=avery)
    assert r.json() == []


def test_provider_search_wildcards_are_literal(client, avery):
    r = client.get("/api/providers/search", params={"q": "%"}, headers=avery)
    assert r.json() == []

def test_lab_download_blocks_path_traversal(client, avery):
    r = client.get("/api/labs/download", params={"file": "../../app/config.py"}, headers=avery)
    assert r.status_code in (400, 403, 404)


def test_lab_download_blocks_other_patients_files(client, avery):
    r = client.get("/api/labs/download", params={"file": "patient_2_crp.txt"}, headers=avery)
    assert r.status_code in (403, 404)


def test_session_tokens_expire(client, avery):
    import jwt
    token = avery["Authorization"].split()[1]
    claims = jwt.decode(token, options={"verify_signature": False})
    assert "exp" in claims


def test_passwords_not_stored_as_fast_hash(client):
    from app.db import get_conn
    row = get_conn().execute("SELECT password_hash FROM users WHERE username='avery'").fetchone()
    assert len(row["password_hash"]) != 32  # 32 hex chars = MD5


def test_expired_token_is_rejected(client):
    from datetime import datetime, timedelta, timezone

    import jwt

    from app import config
    past = datetime.now(timezone.utc) - timedelta(hours=1)
    stale = jwt.encode({"sub": "1", "iat": past, "exp": past + timedelta(minutes=15)}, config.JWT_SECRET, algorithm="HS256")
    r = client.get("/api/patients/me", headers={"Authorization": f"Bearer {stale}"})
    assert r.status_code == 401


def test_token_without_expiry_is_rejected(client):
    import jwt

    from app import config
    forever = jwt.encode({"sub": "1"}, config.JWT_SECRET, algorithm="HS256")
    r = client.get("/api/patients/me", headers={"Authorization": f"Bearer {forever}"})
    assert r.status_code == 401


def test_passwords_use_argon2id(client):
    from app.db import get_conn
    row = get_conn().execute("SELECT password_hash FROM users WHERE username='avery'").fetchone()
    assert row["password_hash"].startswith("$argon2id$")


def test_legacy_md5_hash_is_upgraded_on_login(client):
    import hashlib

    from app.db import get_conn
    conn = get_conn()
    conn.execute("UPDATE users SET password_hash = ? WHERE username='avery'", (hashlib.md5(b"avery-pass").hexdigest(),))
    conn.commit()
    assert client.post("/api/auth/login", json={"username": "avery", "password": "avery-pass"}).status_code == 200
    row = conn.execute("SELECT password_hash FROM users WHERE username='avery'").fetchone()
    conn.close()
    assert row["password_hash"].startswith("$argon2id$")


def test_unknown_user_and_wrong_password_look_the_same(client):
    a = client.post("/api/auth/login", json={"username": "nobody", "password": "x"})
    b = client.post("/api/auth/login", json={"username": "avery", "password": "x"})
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()
