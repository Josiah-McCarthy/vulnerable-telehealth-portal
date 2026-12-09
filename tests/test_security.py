"""Security regression tests.

Each test asserts the SECURE behavior and is marked xfail(strict=True) while the
issue is open. Fixing the bug makes the test pass, which makes strict xfail FAIL,
so the fix PR must also delete the marker. That flip is the proof of fix.
"""
import pytest

from tests.conftest import login

OPEN = pytest.mark.xfail(strict=True, reason="open security issue")


def test_patient_cannot_read_another_patients_record(client, avery):
    r = client.get("/api/patients/2/record", headers=avery)
    assert r.status_code in (403, 404)


LEAKED_KEY = "gi-portal-dev-signing-key-2024"  # exposed via F-03 path traversal; must be dead


def test_token_signed_with_leaked_key_is_rejected(client):
    import jwt
    forged = jwt.encode(
        {"sub": "4", "username": "dr.lee", "role": "provider", "patient_id": None}, LEAKED_KEY, algorithm="HS256"
    )
    r = client.get("/api/patients/2/record", headers={"Authorization": f"Bearer {forged}"})
    assert r.status_code == 401


def test_token_for_nonexistent_user_is_rejected(client):
    import jwt

    from app import config
    ghost = jwt.encode({"sub": "999", "role": "provider"}, config.JWT_SECRET, algorithm="HS256")
    r = client.get("/api/patients/2/record", headers={"Authorization": f"Bearer {ghost}"})
    assert r.status_code == 401


def test_role_claim_in_token_is_ignored(client):
    import jwt

    from app import config
    # Real user avery (id 1, patient) claims to be a provider for patient 2.
    escalated = jwt.encode({"sub": "1", "role": "provider", "patient_id": 2}, config.JWT_SECRET, algorithm="HS256")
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


@OPEN
def test_session_tokens_expire(client, avery):
    import jwt
    token = avery["Authorization"].split()[1]
    claims = jwt.decode(token, options={"verify_signature": False})
    assert "exp" in claims


@OPEN
def test_passwords_not_stored_as_fast_hash(client):
    from app.db import get_conn
    row = get_conn().execute("SELECT password_hash FROM users WHERE username='avery'").fetchone()
    assert len(row["password_hash"]) != 32  # 32 hex chars = MD5
