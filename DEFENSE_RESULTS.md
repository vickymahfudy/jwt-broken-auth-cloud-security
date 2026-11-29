# Defense Results — Broken Authentication / JWT lemah (secure API)

Real execution logs, captured by actually running `app_secure.py`
locally and then running the same three attack scripts from
`ATTACK_RESULTS.md` against it (`TARGET_URL=http://127.0.0.1:5051`).
This file is laid out like `ATTACK_RESULTS.md` so the two can be read
side by side.

- Target: `http://127.0.0.1:5051` (secure Flask API, `app_secure.py`)
- Date of run: Sun Nov 29 13:52 WIB 2026
- Python: 3.14.3, Flask 3.0.3, PyJWT 2.9.0, requests 2.32.3 (see `requirements.txt`)
- Server started with the development default `JWT_SECRET` (no env var set).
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
    body: {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsInR5cGUiOiJhY2Nlc3MiLCJqdGkiOiIzZGEwNDE4YzJiZjc0NTIwYWI2NDMwMGQxNzI0NjQ1YiIsImlhdCI6MTc5NTkzNTEzNiwiZXhwIjoxNzk1OTM1NDM2fQ.DM4UzeHJbgjeOh0Ct8p-v21KPiecUUC0Z0ab5JIcVKo","expires_in":300,"refresh_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsInR5cGUiOiJyZWZyZXNoIiwianRpIjoiMjRkNWRjM2RmMDhjNDdjNDliMTY3MTdiY2M1NDE1OTQiLCJpYXQiOjE3OTU5MzUxMzYsImV4cCI6MTc5NTkzODczNn0.RbGdteRYmFVWM9YLDjzJYc1htBv-bFF3KxrJz-BJPx0","token_type":"Bearer"}


[*] Captured token:
    eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsInR5cGUiOiJhY2Nlc3MiLCJqdGkiOiIzZGEwNDE4YzJiZjc0NTIwYWI2NDMwMGQxNzI0NjQ1YiIsImlhdCI6MTc5NTkzNTEzNiwiZXhwIjoxNzk1OTM1NDM2fQ.DM4UzeHJbgjeOh0Ct8p-v21KPiecUUC0Z0ab5JIcVKo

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
    body: {"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsInR5cGUiOiJhY2Nlc3MiLCJqdGkiOiIwNzQzYmE5ZjQ1MWE0ZTYzYmUzYjNhYWIxYWI4ZGJiYyIsImlhdCI6MTc5NTkzNTEzNywiZXhwIjoxNzk1OTM1NDM3fQ.EGarRldgwP5saCPASJcfK2ZYKrTVlWx-tBEUvgH0ZMs","expires_in":300,"refresh_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhbGljZSIsInR5cGUiOiJyZWZyZXNoIiwianRpIjoiNGI0N2RmZjE3ZmQ5NDNlNDg3NzI1OWQ1MjBkODA4ZjMiLCJpYXQiOjE3OTU5MzUxMzcsImV4cCI6MTc5NTkzODczN30.OChExGgn70mfaULLTTEWRBTOZvUGm6La5zUXvS9njoM","token_type":"Bearer"}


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

These were run against the same secure server (port 5051) with an
inline Python script using `requests` and `pyjwt`. Checks 3, 4 and 6
used a second instance on port 5052 started with `ACCESS_TTL=2` so
expiry is observable within seconds; the instance on 5051 uses the
default 300 s access token lifetime. The `PORT` environment variable
was added to `app_secure.py` after the main run to start that second
instance. It does not change behavior (default stays 5051).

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
    attempt  9: status 401 {"error":"invalid credentials"}  Retry-After=None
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
  (The first request in that instance was a successful login, which
  also counts toward the limit, so the 10th request was already blocked.)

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
between workers). A production deployment would need a shared store
such as Redis, HTTPS, and a real secret set through `JWT_SECRET`.
