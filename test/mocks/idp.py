"""A mock OpenID Connect provider for Taisclann's test harness.

Each first path segment is its own issuer (http://localhost:8080/okta,
http://localhost:8080/entra, ...), so one process stands in for several
identity providers. The sign-in page lets a test choose who signs in, their
groups and how they authenticated (amr/acr), which is what Taisclann's role
mapping and MFA check read. It checks what a real provider checks: the
client's id and secret, the redirect address, PKCE (S256) and single-use codes.

Test use only: it signs anyone in. Needs the `cryptography` package.
  python3 idp.py [port]                   (default 8080)
Clients: id "taisclann", secret "harness-client-secret" (public test values).
"""
import base64
import hashlib
import html
import json
import os
import secrets
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else int(os.environ.get("IDP_PORT", "8080"))
BASE = os.environ.get("IDP_BASE", "")   # default: from the Host header the caller used
CLIENTS = {os.environ.get("IDP_CLIENT_ID", "taisclann"): os.environ.get("IDP_CLIENT_SECRET", "harness-client-secret")}
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
KID = "harness-" + secrets.token_hex(4)
CODES = {}   # code -> details, used once
LOG = []     # authorisation requests seen, for tests that check what Taisclann sent


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def num(n):
    return b64(n.to_bytes((n.bit_length() + 7) // 8, "big"))


def sign(claims):
    head = b64(json.dumps({"alg": "RS256", "typ": "JWT", "kid": KID}).encode())
    body = b64(json.dumps(claims).encode())
    sig = KEY.sign(f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{head}.{body}.{b64(sig)}"


def split(v):
    return [x.strip() for x in (v or "").split(",") if x.strip()]


PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Mock identity provider: {tenant}</title></head>
<body><main><h1>Sign in to {tenant} (mock)</h1>
<form method="post" action="{action}">
{hidden}
<label>User name <input name="username" value="alice" autocomplete="username"></label><br>
<label>Email <input name="email" value=""></label><br>
<label>Name <input name="name" value=""></label><br>
<label>Groups (comma-separated) <input name="groups" value=""></label><br>
<label>Groups as one string <input type="checkbox" name="groups_string" value="1"></label><br>
<label>How they signed in (amr) <input name="amr" value="pwd"></label><br>
<label>Assurance (acr) <input name="acr" value="{acr}"></label><br>
<button type="submit" name="decision" value="allow">Sign in</button>
<button type="submit" name="decision" value="deny">Refuse</button>
</form></main></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("idp: " + fmt % args + "\n")

    def send(self, code, body, ctype="application/json", headers=None):
        raw = body if isinstance(body, bytes) else (json.dumps(body) if ctype == "application/json" else body).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def base(self):
        return BASE or "http://" + self.headers.get("Host", f"127.0.0.1:{PORT}")

    def route(self):
        u = urllib.parse.urlsplit(self.path)
        parts = u.path.strip("/").split("/", 1)
        return parts[0], "/" + (parts[1] if len(parts) > 1 else ""), urllib.parse.parse_qs(u.query)

    def do_GET(self):
        tenant, path, q = self.route()
        iss = f"{self.base()}/{tenant}"
        if tenant == "_log":
            return self.send(200, LOG)
        if path == "/.well-known/openid-configuration":
            return self.send(200, {
                "issuer": iss, "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/token",
                "jwks_uri": iss + "/jwks", "userinfo_endpoint": iss + "/userinfo",
                "response_types_supported": ["code"], "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"], "code_challenge_methods_supported": ["S256"],
                "scopes_supported": ["openid", "profile", "email", "groups"],
                "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"]})
        if path == "/jwks":
            pub = KEY.public_key().public_numbers()
            return self.send(200, {"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": KID, "n": num(pub.n), "e": num(pub.e)}]})
        if path == "/authorize":
            p = {k: v[0] for k, v in q.items()}
            LOG.append({"tenant": tenant, **p})
            if p.get("client_id") not in CLIENTS:
                return self.send(400, "unknown client", "text/plain")
            if p.get("response_type") != "code" or p.get("code_challenge_method") != "S256" or not p.get("code_challenge"):
                return self.send(400, "code flow with S256 PKCE required", "text/plain")
            hidden = "".join(f'<input type="hidden" name="{html.escape(k)}" value="{html.escape(v)}">' for k, v in p.items())
            return self.send(200, PAGE.format(tenant=html.escape(tenant), action=html.escape(iss + "/authorize"), hidden=hidden,
                                              acr=html.escape(p.get("acr_values", ""))), "text/html; charset=utf-8")
        return self.send(404, {"error": "not_found"})

    def form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(n).decode(), keep_blank_values=True).items()}

    def do_POST(self):
        tenant, path, _ = self.route()
        iss = f"{self.base()}/{tenant}"
        f = self.form()
        if path == "/authorize":
            redirect = f.get("redirect_uri", "")
            sep = "&" if "?" in redirect else "?"
            if f.get("decision") == "deny":
                to = redirect + sep + urllib.parse.urlencode({"error": "access_denied", "state": f.get("state", "")})
                return self.send(302, b"", "text/plain", {"Location": to})
            code = secrets.token_urlsafe(24)
            CODES[code] = {**f, "tenant": tenant, "at": time.time()}
            to = redirect + sep + urllib.parse.urlencode({"code": code, "state": f.get("state", "")})
            return self.send(302, b"", "text/plain", {"Location": to})
        if path == "/token":
            cid, csec = f.get("client_id"), f.get("client_secret")
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Basic "):
                cid, _, csec = base64.b64decode(auth[6:]).decode().partition(":")
                cid, csec = urllib.parse.unquote_plus(cid), urllib.parse.unquote_plus(csec)
            if CLIENTS.get(cid) != csec:
                return self.send(401, {"error": "invalid_client"})
            c = CODES.pop(f.get("code", ""), None)
            if not c or c["tenant"] != tenant or time.time() - c["at"] > 60:
                return self.send(400, {"error": "invalid_grant"})
            if f.get("redirect_uri") != c.get("redirect_uri") or c.get("client_id") != cid:
                return self.send(400, {"error": "invalid_grant", "error_description": "redirect or client mismatch"})
            want = b64(hashlib.sha256(f.get("code_verifier", "").encode()).digest())
            if want != c.get("code_challenge"):
                return self.send(400, {"error": "invalid_grant", "error_description": "PKCE check failed"})
            user = c.get("username") or "alice"
            now = int(time.time())
            claims = {"iss": iss, "sub": f"{tenant}|{user}", "aud": cid, "azp": cid, "iat": now, "exp": now + 300,
                      "nonce": c.get("nonce", ""), "email": c.get("email") or f"{user}@example.org", "email_verified": True,
                      "name": c.get("name") or user.title(), "preferred_username": user}
            groups = split(c.get("groups"))
            if groups:
                claims["groups"] = groups[0] if c.get("groups_string") and len(groups) == 1 else groups
            amr = split(c.get("amr"))
            if amr:
                claims["amr"] = amr
            if c.get("acr"):
                claims["acr"] = c["acr"]
            return self.send(200, {"access_token": secrets.token_urlsafe(24), "token_type": "Bearer", "expires_in": 300,
                                   "id_token": sign(claims)})
        return self.send(404, {"error": "not_found"})


if __name__ == "__main__":
    print(f"mock identity provider on port {PORT}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
