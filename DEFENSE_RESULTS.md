# Defense Results — Broken Authentication / JWT lemah (secure API)

Real execution logs, captured by actually running `app_secure.py`
locally and then running the same three attack scripts from
`ATTACK_RESULTS.md` against it (`TARGET_URL=http://127.0.0.1:5051`).
This file is laid out like `ATTACK_RESULTS.md` so the two can be read
side by side.

- Target: `http://127.0.0.1:5051` (secure Flask API, `app_secure.py`)
- Date of run: Sun Nov 29 13:57 WIB 2026 (final build of `app_secure.py`, all
  transcripts below come from this one build)
- Python: 3.14.3, Flask 3.0.3, PyJWT 2.9.0, requests 2.32.3 (see `requirements.txt`)
- Server started with a random `JWT_SECRET` set through the environment (the
  server refuses to start without one, unless `ALLOW_DEV_SECRET=1`).
- The attack scripts were changed only to read the target from `TARGET_URL`
  and to accept the `access_token` field returned by the secure `/login`
  (plus a `sub` claim in the forged payloads, which the secure API expects).
  The attack logic is unchanged.

Nothing in this file is a fabricated/expected example; it is
copy-pasted terminal output. Each "FAILED" line below is the attack
script reporting that the attack did not work, which is the desired
outcome for the secure API.

---

## Attack 1 — Brute-force the weak JWT secret

Script: `attack_1_bruteforce_secret.py`

```
=== Attack 1: Brute-force the JWT secret ===

[*] Step 1: logging in as regular user 'alice' to get a real token
    POST /login -> status 200
    body: {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsInR5cGUiOiJhY2Nlc3MiLCJqdGkiOiJiOTc5NzBhMjU5N2M0ZTczYmZjN2UyZDkyZDMzMTc1MyIsImlhdCI6MTc5NTkzNTQ1NSwiZXhwIjoxNzk1OTM1NzU1fQ.m7Ph2iLv0CvkUTIj-Zb46LN2rhk5D1IAH2lTuE5PM54","expires_in":300,"refresh_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsInR5cGUiOiJyZWZyZXNoIiwianRpIjoiMmUyZjdiNjE3OGI2NGYwOTkyYWMwYTA0NzhmMjViNjUiLCJpYXQiOjE3OTU5MzU0NTUsImV4cCI6MTc5NTkzOTA1NX0.ZT7B4SfVqPIuhAwxcMETxvRZeJEqmfWgE_gt8HXV4WQ","token_type":"Bearer"}


[*] Captured token:
    eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsInR5cGUiOiJhY2Nlc3MiLCJqdGkiOiJiOTc5NzBhMjU5N2M0ZTczYmZjN2UyZDkyZDMzMTc1MyIsImlhdCI6MTc5NTkzNTQ1NSwiZXhwIjoxNzk1OTM1NzU1fQ.m7Ph2iLv0CvkUTIj-Zb46LN2rhk5D1IAH2lTuE5PM54

[*] Step 2: trying common secrets against the token signature
    tried '123456' -> failed (bad signature)
    tried 'password' -> failed (bad signature)
    tried 'admin' -> failed (bad signature)
    tried 'letmein' -> failed (bad signature)
    tried 'qwerty' -> failed (bad signature)
    tried 'secret' -> failed (bad signature)
    tried 'changeme' -> failed (bad signature)
    tried 'jwtsecret' -> failed (bad signature)
    tried 'supersecret' -> failed (bad signature)
    tried 'test' -> failed (bad signature)

[-] FAILED: secret not found in wordlist.
```

**Result: ATTACK FAILED (defended).** None of the 10 common secrets
verifies the signature, because the server secret is long and read
from the environment. The same wordlist recovered `"secret"` in
`ATTACK_RESULTS.md`. A secret with this much entropy cannot be found by
dictionary guessing in any reasonable time.

---

## Attack 2 — Forge a token with `alg: none`

Script: `attack_2_alg_none_forgery.py`

```
=== Attack 2: Forge token with alg 'none' ===

[*] Crafting unsigned token with payload: {'sub': 'alice', 'username': 'alice', 'role': 'user'}
[*] Forged alg=none token:
    eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhbGljZSIsInVzZXJuYW1lIjoiYWxpY2UiLCJyb2xlIjoidXNlciJ9.

[*] Sending forged token to GET /profile
    GET /profile -> status 401
    body: {"error":"invalid or expired token"}


[-] FAILED: server rejected the forged token.
```

**Result: ATTACK FAILED (defended).** The unsigned token is rejected
with HTTP 401. The server decodes with `algorithms=["HS256"]` and
always verifies the signature, so `alg: none` is never accepted.

---

## Attack 3 — Privilege escalation via role-claim tampering

Script: `attack_3_privilege_escalation.py`

```
=== Attack 3: Privilege escalation via role tampering ===

[*] Step 1: logging in as regular user 'alice'
    POST /login -> status 200
    body: {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsInR5cGUiOiJhY2Nlc3MiLCJqdGkiOiIyMzhiMDM3ZTZjMTc0NTlmYjdjY2RhNTEyNzNiOTBhNCIsImlhdCI6MTc5NTkzNTQ1NSwiZXhwIjoxNzk1OTM1NzU1fQ.cor1RXvxrn9QKllS-JaCQIyHKElBLo7kHn13KfAyXzE","expires_in":300,"refresh_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsInR5cGUiOiJyZWZyZXNoIiwianRpIjoiMDk5ZmU2MDUwMTlmNDY0Y2JkOGYwNzU0YzBhYTYwMGEiLCJpYXQiOjE3OTU5MzU0NTUsImV4cCI6MTc5NTkzOTA1NX0.4gLWXCMVBcbZzPu9VBrWDXx8uOM61LKqOgGgXrFgdzk","token_type":"Bearer"}


[*] Step 2: confirming the real user token CANNOT access /admin
    GET /admin (as alice/user) -> status 403
    body: {"error":"forbidden: admin role required"}


[*] Step 3: forging a token with role tampered to 'admin'
    forged payload: {'sub': 'alice', 'username': 'alice', 'role': 'admin'}
    forged token: eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJhbGljZSIsInVzZXJuYW1lIjoiYWxpY2UiLCJyb2xlIjoiYWRtaW4ifQ.

[*] Step 4: accessing GET /admin with the forged token
    GET /admin (forged role=admin) -> status 401
    body: {"error":"invalid or expired token"}


[-] FAILED: server rejected the forged admin token.
```

**Result: ATTACK FAILED (defended).** The legitimate `alice` token is
still rejected by `/admin` (HTTP 403), and the forged admin token is
rejected with HTTP 401. The token only carries the user id (`sub`), and
the server reads the role from its own user store, so a `role` claim in
a token has no effect.

---

## Additional checks of the other mitigations

Produced by `defense_checks.py` (run `./venv/bin/python defense_checks.py`).
The script starts its own `app_secure.py` instances with a random
`JWT_SECRET` and stops them at the end: port 5061 with default settings
(Extra 1, 2, 4, 5) and port 5062 with `ACCESS_TTL=2` so expiry is
observable within seconds (Extra 3, 6).

```
--- Extra 1: role tampering with a token re-signed using guessed secret 'secret' (HS256) ---
    GET /admin (HS256 signed with 'secret', role=admin) -> status 401  body: {"error":"invalid or expired token"}
--- Extra 2: token without exp (signed with guessed secret) ---
    GET /admin (no exp) -> status 401  body: {"error":"invalid or expired token"}
--- Extra 3: expiry (server started with ACCESS_TTL=2) ---
    GET /profile immediately -> status 200  body: {"role":"user","username":"alice"}
    GET /profile after 3s -> status 401  body: {"error":"invalid or expired token"}
--- Extra 4: refresh token rotation ---
    POST /refresh -> status 200
    GET /profile with new access token -> status 200  body: {"role":"user","username":"alice"}
    POST /refresh again with OLD refresh token (reuse) -> status 401  body: {"error":"invalid or expired refresh token"}
    GET /profile using refresh token as access token -> status 401  body: {"error":"invalid or expired token"}
--- Extra 5: logout / revocation ---
    GET /profile before logout -> status 200  body: {"role":"user","username":"alice"}
    POST /logout -> status 200  body: {"message":"logged out"}
    GET /profile after logout (same token) -> status 401  body: {"error":"invalid or expired token"}
    POST /refresh after logout -> status 401  body: {"error":"invalid or expired refresh token"}
--- Extra 6: login rate limiting (12 wrong-password attempts, limit 10/60s per IP) ---
    attempt  1: status 401 {"error":"invalid credentials"}  Retry-After=None
    attempt  2: status 401 {"error":"invalid credentials"}  Retry-After=None
    attempt  3: status 401 {"error":"invalid credentials"}  Retry-After=None
    attempt  4: status 401 {"error":"invalid credentials"}  Retry-After=None
    attempt  5: status 401 {"error":"invalid credentials"}  Retry-After=None
    attempt  6: status 401 {"error":"invalid credentials"}  Retry-After=None
    attempt  7: status 401 {"error":"invalid credentials"}  Retry-After=None
    attempt  8: status 401 {"error":"invalid credentials"}  Retry-After=None
    attempt  9: status 429 {"error":"too many login attempts, try again later"}  Retry-After=60
    attempt 10: status 429 {"error":"too many login attempts, try again later"}  Retry-After=60
    attempt 11: status 429 {"error":"too many login attempts, try again later"}  Retry-After=60
    attempt 12: status 429 {"error":"too many login attempts, try again later"}  Retry-After=60
```

- Extra 1: a token re-signed with the guessed secret `secret` and
  `role=admin` is rejected (secret is not `secret`).
- Extra 2: a token without `exp` is rejected (`exp` is a required claim).
- Extra 3: the access token works at first and is rejected after it
  expires.
- Extra 4: `/refresh` issues a new pair and rotates the refresh token
  (reusing the old one fails). A refresh token cannot be used as an
  access token.
- Extra 5: after `/logout` the access and refresh tokens are on the
  denylist and are rejected.
- Extra 6: after the limit the server answers 429 with `Retry-After`.
  (Two successful logins on that instance, one in Extra 3 and one before
  the loop, also count toward the limit, so the 9th wrong attempt was
  already blocked.)

---

## Summary (vulnerable vs secure)

| Attack | Vulnerable API (`ATTACK_RESULTS.md`) | Secure API (this file) | Mitigation |
|---|---|---|---|
| 1 | Secret `"secret"` recovered | Not found, 10 of 10 candidates fail | Strong secret from environment |
| 2 | `alg: none` accepted, `/profile` 200 | Rejected, 401 | Algorithm pinned to HS256, signature always verified |
| 3 | Forged `role=admin` reached `/admin`, 200 | Rejected, 401 (real user token gets 403) | Role looked up server-side from `sub` |
| extra | Tokens never expire | Expired token rejected | `exp` required and verified (5 min) |
| extra | No refresh or logout | Refresh rotation, logout revokes tokens | Refresh token plus `jti` denylist |
| extra | Unlimited login attempts | 429 after 10 attempts per 60 s per IP | In-memory rate limit on `/login` |

Limits of this demo: the rate limiter, denylist and refresh-token
state are in memory and per process (lost on restart, not shared
between workers). Two further known design limits:

- `_login_attempts` is keyed by `remote_addr` and idle keys are never
  evicted, so memory grows with the number of distinct client IPs. Behind
  a proxy all clients would also share one bucket.
- Reusing an already rotated refresh token is rejected (401), but it does
  not revoke the new refresh token issued by that rotation, so a stolen
  and a legitimate token can both be used until one is rotated again.

Both are accepted for this lab. A production deployment would use a
shared store with expiry (for example Redis) and revoke the whole token
family on refresh reuse. A production deployment would need a shared store
such as Redis, HTTPS, and a real secret set through `JWT_SECRET`.
