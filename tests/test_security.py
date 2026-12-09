"""Security regression tests.

Each test asserts the SECURE behavior and is marked xfail(strict=True) while the
issue is open. Fixing the bug makes the test pass, which makes strict xfail FAIL,
so the fix PR must also delete the marker. That flip is the proof of fix.
"""
import pytest

from tests.conftest import login

OPEN = pytest.mark.xfail(strict=True, reason="open security issue")


@OPEN
def test_patient_cannot_read_another_patients_record(client, avery):
    r = client.get("/api/patients/2/record", headers=avery)
    assert r.status_code in (403, 404)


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
