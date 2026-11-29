# Broken Authentication / JWT Lemah — Vulnerable REST API Lab

Coursework lab (Cloud Computing and Cybersecurity, Kelompok 7): an
intentionally vulnerable Flask REST API demonstrating Broken
Authentication via weak JWT handling, plus Python attack scripts that
exploit it.

This is **Step 1 & 2 only**: build the vulnerable API and prove the
attacks work. The secure/mitigated version of the API is a separate,
later step and is **not** included here.

## What's in this folder

- `app_vulnerable.py` — the vulnerable Flask API.
- `attack_1_bruteforce_secret.py` — brute-forces the weak JWT secret.
- `attack_2_alg_none_forgery.py` — forges an unsigned (`alg: none`) token.
- `attack_3_privilege_escalation.py` — tampers the `role` claim to reach `/admin`.
- `requirements.txt` — Python dependencies.
- `ATTACK_RESULTS.md` — real terminal output from running each attack
  against the running API, proving all three attacks succeed.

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
