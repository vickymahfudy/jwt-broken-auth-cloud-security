# Broken Authentication / JWT Lemah — Vulnerable REST API Lab

Coursework lab (Cloud Computing and Cybersecurity, Kelompok 7): an
intentionally vulnerable Flask REST API demonstrating Broken
Authentication via weak JWT handling, plus Python attack scripts that
exploit it.

Steps so far: (1) the vulnerable API and three attack scripts, proven
to work (`ATTACK_RESULTS.md`); (2) a secure version of the same API
(`app_secure.py`), against which the same three attacks fail
(`DEFENSE_RESULTS.md`); (3) deployment of both APIs to an AWS EC2
instance, with the same attacks/defenses re-verified over the network
(`CLOUD_DEPLOYMENT.md`).

## What's in this folder

- `app_vulnerable.py` — the vulnerable Flask API.
- `attack_1_bruteforce_secret.py` — brute-forces the weak JWT secret.
- `attack_2_alg_none_forgery.py` — forges an unsigned (`alg: none`) token.
- `attack_3_privilege_escalation.py` — tampers the `role` claim to reach `/admin`.
- `app_secure.py` — the hardened Flask API (port 5051).
- `defense_checks.py` — reproduces the extra checks (Extra 1-6) of `DEFENSE_RESULTS.md`.
- `requirements.txt` — Python dependencies.
- `ATTACK_RESULTS.md` — real terminal output from running each attack
  against the running API, proving all three attacks succeed.
- `DEFENSE_RESULTS.md` — real output of the same attacks against
  `app_secure.py`, proving all three fail, plus checks of expiry,
  refresh, revocation and rate limiting.

## Vulnerabilities implemented on purpose

1. **Weak, guessable JWT secret**: the server signs tokens with the
   secret `"secret"`.
2. **Accepts `alg: none`**: the server decodes tokens with
   `verify_signature=False` and allows `"none"` as a valid algorithm,
   so an unsigned token is accepted.
3. **No token expiry**: issued tokens carry no `exp` claim, and none
   is ever checked.
4. **Trusts the `role` claim blindly**: `GET /admin` only checks
   `payload["role"] == "admin"` from the token itself, with no
   server-side lookup against the real user record.

## In-memory users

| username | password  | role  |
|----------|-----------|-------|
| alice    | alice123  | user  |
| admin    | admin123  | admin |

## Endpoints

- `POST /login` — body `{"username": ..., "password": ...}`, returns a JWT.
- `GET /profile` — requires `Authorization: Bearer <token>`, returns the username/role from the token.
- `GET /admin` — requires `Authorization: Bearer <token>` with `role: admin` in the payload.

## Setup

```bash
cd "Final_Project"
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
```

## Running the API

```bash
./venv/bin/python app_vulnerable.py
```

The server listens on `http://127.0.0.1:5050`.

> Note: the API uses port **5050**, not 5000, because on macOS port
> 5000 is normally occupied by the AirPlay Receiver service.

Leave this running in one terminal (or background it), then run the
attack scripts in another terminal / tab.

## Running the attacks

With the API running, in a second terminal:

```bash
./venv/bin/python attack_1_bruteforce_secret.py
./venv/bin/python attack_2_alg_none_forgery.py
./venv/bin/python attack_3_privilege_escalation.py
```

Each script prints every HTTP request's status code and response
body, so the exploitation is visible step by step.

- **Attack 1** logs in as `alice` to get a real token, then tries a
  short wordlist of common secrets against the token's HS256
  signature until one verifies — revealing the real secret `"secret"`.
- **Attack 2** crafts a token with header `{"alg":"none"}` and an
  empty signature, and sends it to `GET /profile`. The server accepts
  it because it never verifies the signature or restricts the
  algorithm.
- **Attack 3** first confirms a real `user`-role token is rejected by
  `GET /admin` (403), then forges an unsigned token with `role`
  changed to `admin` and successfully reaches `GET /admin` (200).

See `ATTACK_RESULTS.md` for the actual captured output from running
all three scripts against the live server, confirming all three
attacks succeeded.

---

## Secure version (`app_secure.py`)

Same endpoints as the vulnerable API (`POST /login`, `GET /profile`,
`GET /admin`) plus `POST /refresh` and `POST /logout`. It listens on
`http://127.0.0.1:5051`, so both versions can run side by side.

`JWT_SECRET` is required. Without it the server exits with an error
instead of starting. Set a strong secret first:

```bash
export JWT_SECRET="$(./venv/bin/python -c 'import secrets; print(secrets.token_urlsafe(48))')"
./venv/bin/python app_secure.py
```

For local development only, `ALLOW_DEV_SECRET=1` lets the server start
without `JWT_SECRET` using a random secret generated at startup (with a
warning; tokens become invalid after a restart).

Optional environment variables: `ACCESS_TTL` (default 300 s),
`REFRESH_TTL` (3600 s), `LOGIN_MAX_ATTEMPTS` (10), `LOGIN_WINDOW`
(60 s), `PORT` (5051).

`POST /login` returns `access_token`, `refresh_token`, `expires_in`.
`POST /refresh` with `{"refresh_token": ...}` returns a new pair and
revokes the used refresh token. `POST /logout` (with the access token
in `Authorization`, and optionally `{"refresh_token": ...}`) revokes
the tokens.

### Re-running the attacks against the secure API

The attack scripts read the target from `TARGET_URL` (default is the
vulnerable API on 5050):

```bash
export TARGET_URL=http://127.0.0.1:5051
./venv/bin/python attack_1_bruteforce_secret.py
./venv/bin/python attack_2_alg_none_forgery.py
./venv/bin/python attack_3_privilege_escalation.py
```

`defense_checks.py` reproduces the extra checks of `DEFENSE_RESULTS.md`
(expiry, refresh rotation, logout, rate limit). It starts and stops its
own server instances, so run it with `./venv/bin/python defense_checks.py`.

All three report `FAILED`, which is the expected result here. Real
output is in `DEFENSE_RESULTS.md`. Note that `/login` is rate limited
(10 requests per 60 s per IP by default), so wait a minute between
many repeated runs.

### Vulnerable vs secure

| Weakness | `app_vulnerable.py` | `app_secure.py` |
|---|---|---|
| JWT secret | Hardcoded `"secret"` | From `JWT_SECRET` env var, server refuses to start without it |
| Algorithm | Any, including `none`, no signature check | Pinned to HS256 on encode and decode |
| Expiry | No `exp` | `exp` required and verified, 5 min access token |
| Session renewal | None | Refresh token with rotation (`/refresh`) |
| Role | Trusted from the token claim | Looked up server-side from `sub` |
| Brute-force on login | Unlimited | 10 attempts per 60 s per IP, then 429 |
| Logout / revocation | None | `jti` denylist (`/logout`) |
| Passwords | Plain text in store | Hashed (werkzeug) |

The rate limiter, denylist and refresh state are in memory and
per process, which is enough for this lab but not for production. Known
limits (idle rate-limiter keys not evicted, reuse of a rotated refresh
token does not revoke the new one) are listed in `DEFENSE_RESULTS.md`.
