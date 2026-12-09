# Okta sign-in (OIDC + MFA)

Closes **F-15** (homegrown auth, no MFA). Okta authenticates the person; the portal authorizes them.

```
Browser            Portal (FastAPI)                         Okta (integrator-5189539)
  | GET /auth/login  |                                          |
  |----------------->| new state, nonce, PKCE verifier          |
  |                  | sealed into short-lived HttpOnly cookie  |
  |<-- 302 ----------| /v1/authorize?code_challenge=S256...     |
  |------------------------------------------------------------>| password + MFA (Auth Policy)
  |<-- 302 /auth/callback?code&state --------------------------|
  |----------------->| state == cookie.state ?                  |
  |                  | POST /v1/token (code + verifier + secret)>|
  |                  |<---------------- id_token (RS256) --------|
  |                  | verify sig (JWKS), iss, aud, exp, nonce, amr contains "mfa"
  |                  | map Okta sub -> local user (role, patient_id from DB)
  |<-- portal token-| 15-min HS256 session (PR #8), audited    |
```

## One-time setup

1. Okta admin console > Applications > your OIDC **Web** app (`0oa1asiw75bbiUUjm698`):
   - Grant type: **Authorization Code** only. Require PKCE if offered.
   - Sign-in redirect URI: `http://127.0.0.1:8000/auth/callback`
   - Assignments: a group (for example `Portal-Patients`) containing your Okta user
2. Security > Authentication Policies: a policy requiring a **possession factor** (Okta Verify / FIDO2), assigned to the app.
3. In the repo root:
   ```bash
   cp .env.example .env
   # edit .env: set PORTAL_JWT_SECRET (generate one) and OKTA_CLIENT_SECRET (from the app's General tab)
   ```
   `.env` is gitignored. Push protection and secret scanning are the backstop if it ever gets committed.
4. Link your Okta identity to a seeded portal user (first login matches by email, then binds to Okta's immutable `sub`):
   ```bash
   python -m app.db
   sqlite3 portal.db "UPDATE users SET email='YOUR_OKTA_EMAIL' WHERE username='avery';"
   ```
5. Run and sign in:
   ```bash
   python -m uvicorn app.main:app --reload
   # browser: http://127.0.0.1:8000/auth/login
   ```
   After password + MFA, the callback returns JSON with `access_token`. Use it as a Bearer token.

## What is enforced

| Check | Defends against |
|---|---|
| `state` matches the sealed cookie | Login CSRF / session injection |
| PKCE S256 | Stolen authorization code reuse |
| ID token signature from Okta JWKS, **RS256 pinned** | Forged tokens, `alg` confusion (HS256-with-secret, `none`) |
| `iss`, `aud`, `exp`, `iat` required and checked | Tokens from another tenant, another app, or replayed later |
| `nonce` matches | ID token replay |
| `amr` contains `mfa` (`OKTA_REQUIRE_MFA=1`) | A misconfigured Okta policy silently allowing password-only |
| Bind to Okta `sub`, email used only for first link | Email reuse / re-created accounts taking over a patient |
| Unprovisioned Okta users get 403 | "Anyone in the Okta org" becoming "anyone can see PHI" |
| Local password login off by default | Bypassing Okta and MFA entirely |
| Every OIDC success, failure and denial audited | 164.312(b) |

## HIPAA mapping
- 164.312(d) person or entity authentication: Okta + MFA
- 164.312(a)(2)(i) unique user identification: Okta `sub` bound per user
- 164.312(a)(2)(iii) automatic logoff: 15-min portal token; Okta session policy on top
- 164.312(b) audit controls: `auth.oidc.login` events

## Not done (honest scope)
- No refresh tokens: users re-authenticate with Okta when the 15-minute portal token expires (Okta's SSO session makes that silent if still valid).
- No RP-initiated logout or back-channel revocation.
- Provisioning is manual (email link). Production: SCIM from Okta, or group claims mapped to roles.
