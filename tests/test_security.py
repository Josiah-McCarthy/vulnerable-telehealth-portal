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


def test_legacy_md5_hash_no_longer_authenticates(client):
    """No MD5 verification path exists: a leftover MD5 hash cannot be used to log in."""
    import hashlib

    from app.db import get_conn
    conn = get_conn()
    conn.execute("UPDATE users SET password_hash = ? WHERE username='avery'", (hashlib.md5(b"avery-pass").hexdigest(),))
    conn.commit()
    conn.close()
    assert client.post("/api/auth/login", json={"username": "avery", "password": "avery-pass"}).status_code == 401

def test_unknown_user_and_wrong_password_look_the_same(client):
    a = client.post("/api/auth/login", json={"username": "nobody", "password": "x"})
    b = client.post("/api/auth/login", json={"username": "avery", "password": "x"})
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


# --- PHI in logs, minimum necessary, audit trail (F-09, F-10, F-11) ---

PHI_VALUES = ["900-00-0001", "900-00-0002", "1988-03-14", "1979-11-02", "Avery Testpatient", "Jordan Sampleton"]


def test_logs_contain_no_phi(client):
    from app import config
    from tests.conftest import login
    dr = login(client, "dr.lee", "provider-pass")
    client.get("/api/patients/1/record", headers=dr)
    client.get("/api/patients/2/record", headers=dr)
    client.get("/api/labs/download", params={"file": "patient_2_crp.txt"}, headers=dr)
    for path in (config.LOG_PATH, config.AUDIT_LOG_PATH):
        text = open(path).read()
        for value in PHI_VALUES:
            assert value not in text, f"PHI {value!r} found in {path}"


def test_full_ssn_is_never_returned(client, avery):
    body = client.get("/api/patients/me", headers=avery).json()
    assert "900-00-0001" not in str(body)
    assert body["ssn_masked"].endswith("0001")


def test_record_views_are_audited_including_denials(client, avery):
    from tests.conftest import read_audit
    client.get("/api/patients/1/record", headers=avery)
    client.get("/api/patients/2/record", headers=avery)
    events = [(e["event"], e["outcome"], e["actor_user_id"], e["patient_id"]) for e in read_audit()]
    assert ("patient.record.view", "allowed", 1, 1) in events
    assert ("patient.record.view", "denied", 1, 2) in events


def test_lab_downloads_are_audited_including_denials(client, avery):
    from tests.conftest import read_audit
    client.get("/api/labs/download", params={"file": "patient_1_calprotectin.txt"}, headers=avery)
    client.get("/api/labs/download", params={"file": "patient_2_crp.txt"}, headers=avery)
    client.get("/api/labs/download", params={"file": "../../app/config.py"}, headers=avery)
    outcomes = [(e["event"], e["outcome"], e["patient_id"]) for e in read_audit()]
    assert ("lab.download", "allowed", 1) in outcomes
    assert ("lab.download", "denied", 2) in outcomes
    assert ("lab.download", "not_found", None) in outcomes


def test_failed_logins_are_audited_without_password(client):
    from tests.conftest import read_audit
    client.post("/api/auth/login", json={"username": "avery", "password": "Wr0ng-Guess!"})
    client.post("/api/auth/login", json={"username": "ghost", "password": "Wr0ng-Guess!"})
    events = read_audit()
    failures = [e for e in events if e["event"] == "auth.login" and e["outcome"] == "failure"]
    assert {f["actor_username"] for f in failures} == {"avery", "ghost"}
    assert "Wr0ng-Guess!" not in open(__import__("app.config", fromlist=["x"]).AUDIT_LOG_PATH).read()


# --- Brute force / credential stuffing (F-14) ---

def _fail(client, username, n):
    for _ in range(n):
        client.post("/api/auth/login", json={"username": username, "password": "wrong"})


def test_account_locks_after_repeated_failures(client):
    _fail(client, "avery", 5)
    r = client.post("/api/auth/login", json={"username": "avery", "password": "avery-pass"})
    assert r.status_code == 429
    assert int(r.headers["Retry-After"]) > 0


def test_lockout_does_not_reveal_whether_account_exists(client):
    _fail(client, "avery", 5)
    _fail(client, "no-such-user", 5)
    real = client.post("/api/auth/login", json={"username": "avery", "password": "x"})
    fake = client.post("/api/auth/login", json={"username": "no-such-user", "password": "x"})
    assert real.status_code == fake.status_code == 429
    assert real.json() == fake.json()


def test_ip_limit_stops_credential_stuffing_across_accounts(client):
    for i in range(20):
        client.post("/api/auth/login", json={"username": f"victim{i}", "password": "Spring2026!"})
    r = client.post("/api/auth/login", json={"username": "jordan", "password": "jordan-pass"})
    assert r.status_code == 429


def test_lockout_is_audited(client):
    from tests.conftest import read_audit
    _fail(client, "avery", 6)
    outcomes = [e["outcome"] for e in read_audit() if e["event"] == "auth.login"]
    assert outcomes.count("failure") == 5
    assert outcomes[-1] == "denied"


def test_lockout_expires_after_window():
    from app.ratelimit import FailedLoginLimiter
    now = [1000.0]
    lim = FailedLoginLimiter(max_failures=2, window_seconds=60, clock=lambda: now[0])
    lim.record_failure("u:avery")
    lim.record_failure("u:avery")
    assert lim.retry_after("u:avery") > 0
    now[0] += 61
    assert lim.retry_after("u:avery") == 0
