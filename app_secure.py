"""
app_secure.py

SECURE version of app_vulnerable.py (same endpoints: POST /login,
GET /profile, GET /admin) with these mitigations, one per weakness of
the vulnerable API:

  1. Strong JWT secret read from the environment (JWT_SECRET), not
     hardcoded. The server refuses to start without it, unless
     ALLOW_DEV_SECRET=1 (random per-run secret, development only).
  2. Algorithm pinned to HS256 on both encode and decode. Tokens with
     alg "none" or any other algorithm are rejected. Signature is always
     verified.
  3. Short-lived access token (exp, 5 minutes) enforced by the server.
     "exp", "iat", "sub", "jti" are required claims.
  4. Refresh token (POST /refresh, 1 hour, rotated on every use) so the
     user does not log in again, while access tokens stay short-lived.
  5. Role is NEVER read from the token. The token only carries the user
     id ("sub"); the role is looked up in the server-side user store on
     every request.
  6. In-memory rate limiting on POST /login (brute-force protection).
  7. In-memory denylist (revocation) by "jti", used by POST /logout.

Run:
    JWT_SECRET=... python app_secure.py
Server listens on http://127.0.0.1:5051 (the vulnerable API uses 5050).
"""

import os
import secrets
import sys
import time
import uuid
import threading

import jwt
from flask import Flask, request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# --- Mitigation 1: secret from environment -----------------------------
# JWT_SECRET is required. If it is missing the server refuses to start,
# because any value kept in the repo would be public. For local
# development only, ALLOW_DEV_SECRET=1 allows a random secret generated at
# startup (tokens stop working after a restart).
#   export JWT_SECRET="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
JWT_SECRET = os.environ.get("JWT_SECRET")
if not JWT_SECRET:
    if os.environ.get("ALLOW_DEV_SECRET") == "1":
        JWT_SECRET = secrets.token_urlsafe(48)
        print("WARNING: JWT_SECRET is not set. Using a random secret generated "
              "at startup because ALLOW_DEV_SECRET=1. DEVELOPMENT MODE ONLY.")
    else:
        sys.exit("ERROR: JWT_SECRET is not set. Set it, or set ALLOW_DEV_SECRET=1 "
                 "for local development only. Refusing to start.")

# --- Mitigation 2: algorithm pinned ------------------------------------
JWT_ALGORITHM = "HS256"

# --- Mitigation 3/4: token lifetimes (seconds) --------------------------
ACCESS_TTL = int(os.environ.get("ACCESS_TTL", "300"))        # 5 minutes
REFRESH_TTL = int(os.environ.get("REFRESH_TTL", "3600"))     # 1 hour

# --- Mitigation 5: login rate limit -------------------------------------
LOGIN_MAX_ATTEMPTS = int(os.environ.get("LOGIN_MAX_ATTEMPTS", "10"))
LOGIN_WINDOW = int(os.environ.get("LOGIN_WINDOW", "60"))     # seconds

# --- Server-side user store (source of truth for role) ------------------
# Passwords are stored hashed. Same demo credentials as the vulnerable app.
USERS = {
    "alice": {"password_hash": generate_password_hash("alice123"), "role": "user"},
    "admin": {"password_hash": generate_password_hash("admin123"), "role": "admin"},
}

_lock = threading.Lock()
_login_attempts = {}   # ip -> list of timestamps
_denylist = {}         # jti -> exp (revoked tokens)


# ----------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------
def rate_limited(ip):
    """Sliding window: at most LOGIN_MAX_ATTEMPTS /login calls per window."""
    now = time.time()
    with _lock:
        recent = [t for t in _login_attempts.get(ip, []) if now - t < LOGIN_WINDOW]
        if len(recent) >= LOGIN_MAX_ATTEMPTS:
            _login_attempts[ip] = recent
            return True
        recent.append(now)
        _login_attempts[ip] = recent
        return False


def issue_token(username, token_type, ttl):
    now = int(time.time())
    payload = {
        "sub": username,            # only the user id, NOT the role
        "type": token_type,         # "access" or "refresh"
        "jti": uuid.uuid4().hex,
        "iat": now,
        "exp": now + ttl,
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_token(token, expected_type):
    """Return payload or None. Algorithm pinned, signature + exp verified."""
    try:
        payload = jwt.decode(
            token,
            JWT_SECRET,
            algorithms=[JWT_ALGORITHM],
            options={"require": ["exp", "iat", "sub", "jti"]},
        )
    except jwt.PyJWTError:
        return None
    if payload.get("type") != expected_type:
        return None
    with _lock:
        now = time.time()
        for jti in [j for j, e in _denylist.items() if e < now]:
            del _denylist[jti]
        if payload["jti"] in _denylist:
            return None
    if payload["sub"] not in USERS:
        return None
    return payload


def revoke(payload):
    with _lock:
        _denylist[payload["jti"]] = payload["exp"]


def get_token_from_request():
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header.split(" ", 1)[1]
    return None


def authenticate():
    """Return (payload, None) or (None, error_response)."""
    token = get_token_from_request()
    if not token:
        return None, (jsonify({"error": "missing token"}), 401)
    payload = decode_token(token, "access")
    if payload is None:
        return None, (jsonify({"error": "invalid or expired token"}), 401)
    return payload, None


# ----------------------------------------------------------------------
# Endpoints
# ----------------------------------------------------------------------
@app.route("/login", methods=["POST"])
def login():
    if rate_limited(request.remote_addr):
        resp = jsonify({"error": "too many login attempts, try again later"})
        resp.headers["Retry-After"] = str(LOGIN_WINDOW)
        return resp, 429

    data = request.get_json(silent=True) or {}
    username = data.get("username")
    password = data.get("password")

    user = USERS.get(username) if isinstance(username, str) else None
    if not user or not isinstance(password, str) \
            or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "invalid credentials"}), 401

    return jsonify({
        "access_token": issue_token(username, "access", ACCESS_TTL),
        "refresh_token": issue_token(username, "refresh", REFRESH_TTL),
        "token_type": "Bearer",
        "expires_in": ACCESS_TTL,
    })


@app.route("/refresh", methods=["POST"])
def refresh():
    data = request.get_json(silent=True) or {}
    token = data.get("refresh_token")
    payload = decode_token(token, "refresh") if isinstance(token, str) else None
    if payload is None:
        return jsonify({"error": "invalid or expired refresh token"}), 401

    # Rotation: the used refresh token is revoked, a new pair is issued.
    revoke(payload)
    username = payload["sub"]
    return jsonify({
        "access_token": issue_token(username, "access", ACCESS_TTL),
        "refresh_token": issue_token(username, "refresh", REFRESH_TTL),
        "token_type": "Bearer",
        "expires_in": ACCESS_TTL,
    })


@app.route("/logout", methods=["POST"])
def logout():
    payload, err = authenticate()
    if err:
        return err
    revoke(payload)
    data = request.get_json(silent=True) or {}
    rt = data.get("refresh_token")
    if isinstance(rt, str):
        rp = decode_token(rt, "refresh")
        if rp is not None and rp["sub"] == payload["sub"]:
            revoke(rp)
    return jsonify({"message": "logged out"})


@app.route("/profile", methods=["GET"])
def profile():
    payload, err = authenticate()
    if err:
        return err
    username = payload["sub"]
    # Role comes from the server-side store, not from the token.
    return jsonify({"username": username, "role": USERS[username]["role"]})


@app.route("/admin", methods=["GET"])
def admin():
    payload, err = authenticate()
    if err:
        return err
    username = payload["sub"]
    if USERS[username]["role"] != "admin":
        return jsonify({"error": "forbidden: admin role required"}), 403
    return jsonify({"message": "welcome to the admin panel", "username": username})


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", "5051")), debug=False)
