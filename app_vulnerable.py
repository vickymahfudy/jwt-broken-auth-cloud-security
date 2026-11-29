"""
app_vulnerable.py

INTENTIONALLY VULNERABLE REST API for coursework (Cloud Computing and
Cybersecurity, topik Broken Authentication / JWT lemah).

DO NOT use any of these patterns in a real application. Vulnerabilities
present on purpose, for the attack scripts in this folder to exploit:

  1. Weak / guessable JWT secret ("secret").
  2. Server accepts tokens signed with alg "none" (no signature check).
  3. Tokens never expire (no "exp" claim, never validated).
  4. The "role" claim inside the token payload is trusted as-is, so a
     token holder can tamper with it to escalate to admin.

Run:
    python app_vulnerable.py
Server listens on http://127.0.0.1:5000
"""

from flask import Flask, request, jsonify
import jwt

app = Flask(__name__)

# --- Vulnerability 1: weak, guessable JWT secret -----------------------
JWT_SECRET = "secret"
JWT_ALGORITHM = "HS256"

# --- Simple in-memory user store (no real database needed) -------------
USERS = {
    "alice": {"password": "alice123", "role": "user"},
    "admin": {"password": "admin123", "role": "admin"},
}


def decode_token_insecurely(token):
    """
    Vulnerability 2: decode the token WITHOUT verifying the signature or
    restricting the algorithm. This accepts tokens signed with a valid
    secret, tokens signed with any guessed secret, and tokens using
    alg "none" (unsigned).

    Vulnerability 3: no "exp" check, so forged/old tokens never expire.
    """
    try:
        # options=verify_signature False means PyJWT will decode the
        # payload regardless of the algorithm or signature validity,
        # including alg "none" tokens that carry no signature at all.
        payload = jwt.decode(
            token,
            options={"verify_signature": False},
            algorithms=["HS256", "HS384", "HS512", "none"],
        )
        return payload
    except Exception:
        return None


def get_token_from_request():
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header.split(" ", 1)[1]
    return None


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    password = data.get("password")

    user = USERS.get(username)
    if not user or user["password"] != password:
        return jsonify({"error": "invalid credentials"}), 401

    # Vulnerability 3: no "exp" claim at all -> token never expires.
    payload = {
        "username": username,
        "role": user["role"],
    }
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return jsonify({"token": token})


@app.route("/profile", methods=["GET"])
def profile():
    token = get_token_from_request()
    if not token:
        return jsonify({"error": "missing token"}), 401

    payload = decode_token_insecurely(token)
    if payload is None:
        return jsonify({"error": "invalid token"}), 401

    return jsonify({
        "username": payload.get("username"),
        "role": payload.get("role"),
    })


@app.route("/admin", methods=["GET"])
def admin():
    token = get_token_from_request()
    if not token:
        return jsonify({"error": "missing token"}), 401

    payload = decode_token_insecurely(token)
    if payload is None:
        return jsonify({"error": "invalid token"}), 401

    # Vulnerability 4: "role" claim from the token payload is trusted
    # as-is, with no server-side check against a real user record.
    if payload.get("role") != "admin":
        return jsonify({"error": "forbidden: admin role required"}), 403

    return jsonify({
        "message": "welcome to the admin panel",
        "username": payload.get("username"),
    })


if __name__ == "__main__":
    # NOTE: port 5000 collides with macOS AirPlay Receiver on many Macs,
    # so this lab uses 5050 instead.
    app.run(host="127.0.0.1", port=5050, debug=False)
