"""F-15: Okta OIDC + MFA. Okta is mocked with a locally generated RSA key; no network."""
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from app import config, okta

ISSUER = "https://integrator-5189539.okta.com/oauth2/default"
CLIENT_ID = "0oa1asiw75bbiUUjm698"

_okta_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_attacker_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)


class _Key:
    def __init__(self, key):
        self.key = key


class _FakeJWKS:
    def get_signing_key_from_jwt(self, token):
        return _Key(_okta_key.public_key())


@pytest.fixture()
def okta_env(monkeypatch, client):
    monkeypatch.setattr(config, "OKTA_ISSUER", ISSUER)
    monkeypatch.setattr(config, "OKTA_CLIENT_ID", CLIENT_ID)
    monkeypatch.setattr(config, "OKTA_CLIENT_SECRET", "test-secret")
    monkeypatch.setattr(config, "OKTA_REQUIRE_MFA", True)
    monkeypatch.setattr(config, "OKTA_ACR", "urn:okta:loa:2fa:any")
    monkeypatch.setattr(okta, "jwks_client", lambda: _FakeJWKS())
    issued = {}
    monkeypatch.setattr(okta, "exchange_code", lambda code, verifier: {"id_token": issued["id_token"]})
    return issued


def id_token(nonce, *, sub="00u-avery", email="avery@example.test", amr=("pwd", "mfa"),
             iss=ISSUER, aud=CLIENT_ID, key=None, alg="RS256", expired=False, acr=None):
    now = datetime.now(timezone.utc) - (timedelta(hours=2) if expired else timedelta(0))
    claims = {"iss": iss, "aud": aud, "sub": sub, "email": email, "nonce": nonce,
              "iat": now, "exp": now + timedelta(minutes=5), "amr": list(amr)}
    if acr is not None:
        claims["acr"] = acr
    return jwt.encode(claims, key or _okta_key, algorithm=alg)


def start_login(client):
    r = client.get("/auth/login", follow_redirects=False)
    assert r.status_code == 302
    q = parse_qs(urlparse(r.headers["location"]).query)
    return q["state"][0], q["nonce"][0], q


def finish(client, state, issued, token):
    issued["id_token"] = token
    return client.get("/auth/callback", params={"code": "one-time-code", "state": state})


# --- happy path -------------------------------------------------------------

def test_okta_login_issues_portal_session_and_reads_own_record(client, okta_env):
    state, nonce, _ = start_login(client)
    r = finish(client, state, okta_env, id_token(nonce))
    assert r.status_code == 200, r.text
    h = {"Authorization": f"Bearer {r.json()['access_token']}"}
    assert client.get("/api/patients/me", headers=h).json()["id"] == 1
    assert client.get("/api/patients/2/record", headers=h).status_code == 404  # authz unchanged


def test_authorize_request_uses_pkce_s256_and_code_flow(client, okta_env):
    _, _, q = start_login(client)
    assert q["response_type"] == ["code"]
    assert q["code_challenge_method"] == ["S256"]
    assert len(q["code_challenge"][0]) >= 43
    assert q["client_id"] == [CLIENT_ID]


def test_account_binds_to_okta_sub_after_first_login(client, okta_env):
    state, nonce, _ = start_login(client)
    assert finish(client, state, okta_env, id_token(nonce)).status_code == 200
    # Same email, different Okta subject (e.g. a re-created or spoofed account) must not get in.
    state, nonce, _ = start_login(client)
    assert finish(client, state, okta_env, id_token(nonce, sub="00u-impostor")).status_code == 403


# --- F-15: local passwords retired ------------------------------------------

def test_local_password_login_disabled_by_default(client, monkeypatch):
    monkeypatch.setattr(config, "ALLOW_LOCAL_LOGIN", False)
    r = client.post("/api/auth/login", json={"username": "avery", "password": "avery-pass"})
    assert r.status_code == 404


def test_login_without_mfa_is_rejected(client, okta_env):
    state, nonce, _ = start_login(client)
    assert finish(client, state, okta_env, id_token(nonce, amr=("pwd",))).status_code == 401


# --- ID token validation: fail closed ---------------------------------------

@pytest.mark.parametrize("bad", [
    {"iss": "https://evil.okta.com/oauth2/default"},
    {"aud": "0oa-some-other-app"},
    {"key": _attacker_key},
    {"expired": True},
])
def test_forged_or_misissued_id_tokens_are_rejected(client, okta_env, bad):
    state, nonce, _ = start_login(client)
    assert finish(client, state, okta_env, id_token(nonce, **bad)).status_code == 401


def test_hs256_id_token_signed_with_client_secret_is_rejected(client, okta_env):
    """Algorithm-confusion guard: RS256 is pinned."""
    state, nonce, _ = start_login(client)
    forged = id_token(nonce, key="test-secret-padded-to-32-bytes-minimum!!", alg="HS256")
    assert finish(client, state, okta_env, forged).status_code == 401


def test_nonce_mismatch_is_rejected(client, okta_env):
    state, _, _ = start_login(client)
    assert finish(client, state, okta_env, id_token("replayed-nonce")).status_code == 401


def test_state_mismatch_is_rejected(client, okta_env):
    _, nonce, _ = start_login(client)
    assert finish(client, "attacker-state", okta_env, id_token(nonce)).status_code == 401


def test_callback_without_login_transaction_is_rejected(client, okta_env):
    okta_env["id_token"] = "x"
    r = client.get("/auth/callback", params={"code": "c", "state": "s"})
    assert r.status_code == 401


def test_unprovisioned_okta_user_is_denied_and_audited(client, okta_env):
    from tests.conftest import read_audit
    state, nonce, _ = start_login(client)
    r = finish(client, state, okta_env, id_token(nonce, sub="00u-stranger", email="stranger@example.test"))
    assert r.status_code == 403
    assert any(e["event"] == "auth.oidc.login" and e["outcome"] == "denied" for e in read_audit())


def test_login_reports_missing_okta_config(client, monkeypatch):
    monkeypatch.setattr(config, "OKTA_CLIENT_SECRET", "")
    monkeypatch.setattr(config, "OKTA_ISSUER", ISSUER)
    monkeypatch.setattr(config, "OKTA_CLIENT_ID", CLIENT_ID)
    assert client.get("/auth/login", follow_redirects=False).status_code == 503


# --- amr: RFC 8176 factor categories (FastPass reports methods, not always the literal "mfa") ---

@pytest.mark.parametrize("amr", [
    ("pop", "fpt"),          # FastPass: device-bound key + Touch ID
    ("pwd", "pop"),          # password + Okta Verify
    ("pwd", "otp"),          # password + TOTP
    ("mfa",),                # IdP asserts MFA directly
    ("pwd", "mfa", "swk"),
])
def test_two_factor_categories_satisfy_mfa(client, okta_env, amr):
    state, nonce, _ = start_login(client)
    assert finish(client, state, okta_env, id_token(nonce, amr=amr)).status_code == 200


@pytest.mark.parametrize("amr", [
    ("pwd",),                # password only
    ("pwd", "kba"),          # two knowledge factors are still ONE category
    ("pop",),                # device key alone
    ("otp", "sms"),          # two possession factors are still ONE category
    (),                      # no amr at all
])
def test_single_factor_category_is_rejected(client, okta_env, amr):
    state, nonce, _ = start_login(client)
    assert finish(client, state, okta_env, id_token(nonce, amr=amr)).status_code == 401


def test_mfa_rejection_records_amr_in_audit(client, okta_env):
    from tests.conftest import read_audit
    state, nonce, _ = start_login(client)
    finish(client, state, okta_env, id_token(nonce, amr=("pwd",)))
    rejected = [e for e in read_audit() if e["event"] == "auth.oidc.login" and e["outcome"] == "failure"]
    assert rejected and rejected[-1]["detail"] == "acr=None amr=pwd"



# --- acr step-up (observed live: FastPass returned amr=["phr","okta_verify"], no RFC 8176 codes) ---

def test_authorize_request_asks_for_two_factor_acr(client, okta_env):
    _, _, q = start_login(client)
    assert q["acr_values"] == ["urn:okta:loa:2fa:any"]


def test_fastpass_with_2fa_acr_is_accepted(client, okta_env):
    """Exact claims Okta returned in the live test, plus the acr we now request."""
    state, nonce, _ = start_login(client)
    r = finish(client, state, okta_env, id_token(nonce, amr=("phr", "okta_verify"), acr="urn:okta:loa:2fa:any"))
    assert r.status_code == 200


def test_fastpass_without_acr_is_still_rejected(client, okta_env):
    """Vendor-specific amr alone does not prove two factors."""
    state, nonce, _ = start_login(client)
    r = finish(client, state, okta_env, id_token(nonce, amr=("phr", "okta_verify")))
    assert r.status_code == 401


@pytest.mark.parametrize("acr", ["urn:okta:loa:1fa:any", "urn:okta:loa:1fa:pwd", "phr", ""])
def test_weaker_or_different_acr_is_rejected(client, okta_env, acr):
    state, nonce, _ = start_login(client)
    assert finish(client, state, okta_env, id_token(nonce, amr=("pwd",), acr=acr)).status_code == 401


def test_acr_rejection_is_audited_with_both_claims(client, okta_env):
    from tests.conftest import read_audit
    state, nonce, _ = start_login(client)
    finish(client, state, okta_env, id_token(nonce, amr=("pwd",), acr="urn:okta:loa:1fa:pwd"))
    last = [e for e in read_audit() if e["event"] == "auth.oidc.login"][-1]
    assert last["detail"] == "acr=urn:okta:loa:1fa:pwd amr=pwd"
