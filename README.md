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

| # | Finding | Found by | 164.312 | Fix PR |
| --- | --- | --- | --- | --- |
| | (filled in as fixes land) | | | |
