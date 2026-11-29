"""
defense_checks.py

Reproduces "Extra 1-6" of DEFENSE_RESULTS.md. It starts its own
app_secure.py instances with a random JWT_SECRET:
  - port 5061: default settings (Extra 1, 2, 4, 5)
  - port 5062: ACCESS_TTL=2 so expiry is observable (Extra 3, 6)
and stops them at the end.

Run:  ./venv/bin/python defense_checks.py
"""
import os
import secrets
import subprocess
import sys
import time

import jwt
import requests

HERE = os.path.dirname(os.path.abspath(__file__))
SECRET = secrets.token_urlsafe(48)
A = "http://127.0.0.1:5061"
B = "http://127.0.0.1:5062"


def start(port, **extra):
    env = dict(os.environ, JWT_SECRET=SECRET, PORT=str(port), **extra)
    proc = subprocess.Popen([sys.executable, os.path.join(HERE, "app_secure.py")],
                            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            requests.get(f"http://127.0.0.1:{port}/", timeout=0.5)
            return proc
        except requests.ConnectionError:
            time.sleep(0.2)
    proc.terminate()
    sys.exit(f"server on port {port} did not start")


def login(base):
    return requests.post(f"{base}/login", json={"username": "alice", "password": "alice123"}).json()


def get(base, path, token):
    return requests.get(f"{base}{path}", headers={"Authorization": f"Bearer {token}"})


def show(label, r):
    print(f"    {label} -> status {r.status_code}  body: {r.text.strip()}")


def main():
    procs = [start(5061), start(5062, ACCESS_TTL="2")]
    try:
        now = int(time.time())
        print("--- Extra 1: role tampering with a token re-signed using guessed secret 'secret' (HS256) ---")
        t = jwt.encode({"sub": "alice", "role": "admin", "type": "access", "jti": "x",
                        "iat": now, "exp": now + 300}, "secret", algorithm="HS256")
        show("GET /admin (HS256 signed with 'secret', role=admin)", get(A, "/admin", t))

        print("--- Extra 2: token without exp (signed with guessed secret) ---")
        t = jwt.encode({"sub": "alice", "role": "admin", "type": "access", "jti": "x", "iat": now},
                       "secret", algorithm="HS256")
        show("GET /admin (no exp)", get(A, "/admin", t))

        print("--- Extra 3: expiry (server started with ACCESS_TTL=2) ---")
        tk = login(B)["access_token"]
        show("GET /profile immediately", get(B, "/profile", tk))
        time.sleep(3)
        show("GET /profile after 3s", get(B, "/profile", tk))

        print("--- Extra 4: refresh token rotation ---")
        tk = login(A)
        r = requests.post(f"{A}/refresh", json={"refresh_token": tk["refresh_token"]})
        print(f"    POST /refresh -> status {r.status_code}")
        show("GET /profile with new access token", get(A, "/profile", r.json()["access_token"]))
        show("POST /refresh again with OLD refresh token (reuse)",
             requests.post(f"{A}/refresh", json={"refresh_token": tk["refresh_token"]}))
        show("GET /profile using refresh token as access token", get(A, "/profile", tk["refresh_token"]))

        print("--- Extra 5: logout / revocation ---")
        tk = login(A)
        auth = {"Authorization": f"Bearer {tk['access_token']}"}
        show("GET /profile before logout", get(A, "/profile", tk["access_token"]))
        show("POST /logout", requests.post(f"{A}/logout", headers=auth,
                                           json={"refresh_token": tk["refresh_token"]}))
        show("GET /profile after logout (same token)", get(A, "/profile", tk["access_token"]))
        show("POST /refresh after logout",
             requests.post(f"{A}/refresh", json={"refresh_token": tk["refresh_token"]}))

        print("--- Extra 6: login rate limiting (12 wrong-password attempts, limit 10/60s per IP) ---")
        login(B)  # one successful login first, it also counts toward the limit
        for i in range(1, 13):
            r = requests.post(f"{B}/login", json={"username": "alice", "password": "wrong"})
            print(f"    attempt {i:2d}: status {r.status_code} {r.text.strip()}  "
                  f"Retry-After={r.headers.get('Retry-After')}")
    finally:
        for p in procs:
            p.terminate()
            p.wait()


if __name__ == "__main__":
    main()
