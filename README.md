# vulnerable-telehealth-portal

> **Deliberately vulnerable. Synthetic data only. Do not deploy.**
> Every name, SSN (900-xx range, never issued) and member ID in this repo is fake.

A small virtual-care patient portal for a GI telehealth practice (patients, care team, clinical notes, lab results), built to practice the work a first security engineer does at a healthcare startup:

1. Stand up SDLC guardrails with GitHub Advanced Security (CodeQL, secret scanning, push protection, Dependabot, rulesets, CODEOWNERS).
2. Find the planted flaws, some with tools and some only by review.
3. Fix each one in a pull request that the guardrails gate, with a regression test that proves the fix.
4. Map every fix to the HIPAA Security Rule technical safeguards (45 CFR 164.312).
5. Replace the homegrown login with Okta OIDC and an MFA policy.

## Why these bugs

The flaws are modeled on bug classes behind real healthcare exposures, not textbook toy examples:

- Logged-in patients reading other patients' records by changing an ID (broken object-level authorization). This is the most common patient-portal failure, with multiple public incidents and CVEs in 2025 and 2026.
- Credentials hardcoded in source, which has repeatedly exposed patient data through public GitHub repositories.
- PHI leaking into places it should never be: logs, files, other tenants.

## Run it

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
export PORTAL_JWT_SECRET=$(python -c "import secrets;print(secrets.token_urlsafe(48))")  # optional; random per run if unset
python -m app.db                 # seed synthetic data
python -m uvicorn app.main:app --reload    # http://127.0.0.1:8000/docs
python -m pytest -v
```

Test logins: `avery / avery-pass`, `jordan / jordan-pass`, `riley / riley-pass` (patients), `dr.lee / provider-pass` (provider).

## How the security tests work

`tests/test_security.py` asserts the secure behavior and marks each test `xfail(strict=True)` while the issue is open. CI stays green. When a fix lands, the test starts passing, strict xfail turns that into a failure, and the fix PR has to remove the marker. The marker flip in the diff is the proof the fix works.

## Guardrails in this repo

| Control | Where |
| --- | --- |
| CodeQL (python + actions, security-extended) on push, PR, weekly | `.github/workflows/codeql.yml` |
| Tests on every PR | `.github/workflows/ci.yml` |
| Dependabot for pip and Actions | `.github/dependabot.yml` |
| Code owners on auth, PHI routes, workflows | `.github/CODEOWNERS` |
| Actions pinned to commit SHAs, `persist-credentials: false` | workflows |
| Secret scanning, push protection, ruleset | repository settings |

## Progress

**Status: 17 / 17 findings fixed.** Every fix landed through a pull request gated by CodeQL + tests under the `main-protection` ruleset, with a regression test that failed before the fix and passes after.

| ID | Finding | Severity | Found by | 164.312 | Fixed in |
|---|---|---|---|---|---|
| F-00 | Account takeover chain: traversal > leaked key > forged token > trusted claims | Critical | Dynamic (manual chain) | (a)(1), (b), (d) | #5, #7 |
| F-01 | IDOR: any patient reads any patient record | Critical | Dynamic | (a)(1) | #7 |
| F-02 | IDOR: any patient downloads any lab result | High | Dynamic | (a)(1) | #5 |
| F-03 | Path traversal in lab download | High | Dynamic + CodeQL | (a)(1), (c)(1) | #5 |
| F-04 | SQL injection in provider search (`q`) | High | Dynamic + CodeQL | (c)(1) | #6 |
| F-05 | Hardcoded JWT key and DB password (key exposed, rotated) | High | Dynamic | (a)(1), (d) | #7 |
| F-06 | Identity and role trusted from token claims | High | Dynamic | (a)(1), (d) | #7 |
| F-07 | Session tokens never expire | Medium | Dynamic | (a)(2)(iii) | #8 |
| F-08 | Unsalted MD5 password hashes | Medium | Dynamic + CodeQL | (d) | #8 |
| F-09 | PHI (name, SSN, DOB) in application log | Medium | Dynamic | (a)(1), (b) | #9 |
| F-10 | No audit trail for downloads, denials, logins | Medium | Dynamic | (b) | #9 |
| F-11 | Full SSN and member ID returned to the UI | Low | Dynamic | minimum necessary | #9 |
| F-12 | HMAC key under 32 bytes | Low | Dynamic (PyJWT warning) | (d) | #7 |
| F-13 | Second SQL injection sink (`state`) | High | Code review | (c)(1) | #6 |
| F-14 | No brute-force / credential-stuffing protection | Medium | Code review | (d), (b) | #10 |
| F-15 | Homegrown auth, no MFA | Medium | Code review | (d) | #13, #14, #15 (live-verified: Okta FastPass, `acr=urn:okta:loa:2fa:any`) |
| F-16 | Unused dependency `requests==2.31.0` with known CVEs | Medium | Dependabot + code review | (c)(1) | #11 |

**Gate events**
- #4: deliberately introduced SQL injection. Tests passed, CodeQL raised a new High, and the ruleset blocked the merge. Closed unmerged.
- #8: the first push kept an MD5 legacy-verify shim. The gate blocked it, and the shim was removed.
- #9: the audit trail logs patient IDs (required by 164.312(b)). CodeQL flagged clear-text logging, which was dismissed as **Won't fix** with written justification, owner and review date. A log-injection warning was dismissed as **False positive** (`json.dumps` escapes CR/LF).
- #13 to #15: the Okta live test failed twice, and each failure became a fix. First the authorization server had no access policy (`no_matching_policy`, found in the Okta System Log). Then FastPass returned vendor-specific `amr` (`phr`, `okta_verify`). The app's audit trail captured it, and the fix was OIDC step-up: request `acr_values=urn:okta:loa:2fa:any` and verify the returned `acr`. MFA enforcement was never disabled to make it work.
- #1, #3: Dependabot Actions bumps, reviewed against release notes, gated like any other change. #2 superseded by #11.

**Compliance gaps found only by mapping to 164.312** (no tool or test surfaced these): no emergency access procedure (required), no encryption at rest, no integrity mechanism for notes and labs, no TLS. These are infrastructure and process controls, tracked outside this repo.
