"""Mock APIs for the Taisclann lab: an asset tool and Microsoft Graph.

Serves the files world.py writes, re-reading them on every request so a
change of state shows up at once. Standard library only.

    /assets/api/v1/assets        asset tool: offset paging, bearer token
    /assets/api/v1/applications  asset tool: applications and the assets they run on
    /login/<tenant>/oauth2/v2.0/token   Entra ID token endpoint (client credentials)
    /graph/v1.0/servicePrincipals, /users, /auditLogs/signIns   Microsoft Graph, with @odata.nextLink paging

The credentials are lab values, printed in lab/README.md. This is for a lab
on your own machine only.
"""

import json
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

RUN = os.environ.get("LAB_RUN_DIR", "/lab/run")
BASE = os.environ.get("LAB_BASE_URL", "http://lab-mock:8080").rstrip("/")
ASSET_TOKEN = os.environ.get("LAB_ASSET_TOKEN", "lab-asset-token")
TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT_ID = os.environ.get("LAB_GRAPH_CLIENT_ID", "lab-client-id")
CLIENT_SECRET = os.environ.get("LAB_GRAPH_CLIENT_SECRET", "lab-client-secret")
GRAPH_TOKEN = "lab-graph-token"
PAGE = 50


def load(name):
    with open(os.path.join(RUN, name), encoding="utf-8") as f:
        return json.load(f)


class Handler(BaseHTTPRequestHandler):
    server_version = "taisclann-lab-mock"

    def send(self, code, body):
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def bearer(self):
        h = self.headers.get("Authorization", "")
        return h[7:] if h.startswith("Bearer ") else ""

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        try:
            if u.path == "/health":
                return self.send(200, {"status": "ok", "state": open(os.path.join(RUN, "state.txt")).read().strip()})
            if u.path.startswith("/assets/"):
                if self.bearer() != ASSET_TOKEN:
                    return self.send(401, {"error": "invalid token"})
                name = {"/assets/api/v1/assets": "assets.json", "/assets/api/v1/applications": "applications.json"}.get(u.path)
                if not name:
                    return self.send(404, {"error": "not found"})
                rows = load(name)["data"]
                off = int(q.get("offset", ["0"])[0])
                lim = min(int(q.get("limit", ["100"])[0]), 500)
                return self.send(200, {"data": rows[off:off + lim], "total": len(rows)})
            if u.path.startswith("/graph/v1.0/"):
                if self.bearer() != GRAPH_TOKEN:
                    return self.send(401, {"error": {"code": "InvalidAuthenticationToken"}})
                key = {"/graph/v1.0/servicePrincipals": "servicePrincipals", "/graph/v1.0/users": "users",
                       "/graph/v1.0/auditLogs/signIns": "signIns"}.get(u.path)
                if not key:
                    return self.send(404, {"error": {"code": "ResourceNotFound"}})
                rows = load("graph.json")[key]
                skip = int(q.get("$skiptoken", ["0"])[0])
                body = {"value": rows[skip:skip + PAGE]}
                if skip + PAGE < len(rows):
                    body["@odata.nextLink"] = f"{BASE}{u.path}?$skiptoken={skip + PAGE}"
                return self.send(200, body)
            return self.send(404, {"error": "not found"})
        except FileNotFoundError:
            return self.send(503, {"error": "no lab data yet: run lab/world.sh base"})

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        if u.path == f"/login/{TENANT}/oauth2/v2.0/token":
            n = int(self.headers.get("Content-Length", "0") or 0)
            form = urllib.parse.parse_qs(self.rfile.read(n).decode())
            if form.get("client_id", [""])[0] != CLIENT_ID or form.get("client_secret", [""])[0] != CLIENT_SECRET:
                return self.send(401, {"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided."})
            return self.send(200, {"access_token": GRAPH_TOKEN, "token_type": "Bearer", "expires_in": 3600})
        if u.path.startswith("/login/"):
            return self.send(400, {"error": "invalid_request", "error_description": "AADSTS90002: Tenant not found."})
        return self.send(404, {"error": "not found"})

    def log_message(self, fmt, *args):
        print("%s %s" % (self.command, self.path.split("?")[0]), flush=True)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8080"))
    print(f"Lab mock APIs on :{port}, data from {RUN}", flush=True)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()
