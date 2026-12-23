"""Mock APIs for the Taisclann lab: an asset tool and Microsoft Graph.

Serves the files world.py writes, re-reading them on every request so a
change of state shows up at once. Standard library only.

    /assets/api/v1/assets        asset tool: offset paging, bearer token
    /assets/api/v1/applications  asset tool: applications and the assets they run on
    /login/<tenant>/oauth2/v2.0/token   Entra ID token endpoint (client credentials)
    /graph/v1.0/servicePrincipals, /users, /auditLogs/signIns   Microsoft Graph, with @odata.nextLink paging
    /graph/v1.0/deviceManagement/detectedApps[/<id>/managedDevices]   Intune, the same way
    /servicenow/api/now/table/<table>   ServiceNow Table API: basic auth, offset paging, sysparm_fields
    /lansweeper/api/v2/graphql          Lansweeper Data API: "Token" auth, cursor paging in the query
    /jamf/api/oauth/token, /jamf/api/v1/computers-inventory, /departments   Jamf Pro API

The credentials are lab values, printed in lab/README.md. This is for a lab
on your own machine only.
"""

import base64
import json
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

RUN = os.environ.get("LAB_RUN_DIR", "/lab/run")
BASE = os.environ.get("LAB_BASE_URL", "http://lab-mock:8080").rstrip("/")
ASSET_TOKEN = os.environ.get("LAB_ASSET_TOKEN", "lab-asset-token")
TENANT = "11111111-2222-3333-4444-555555555555"
CLIENT_ID = os.environ.get("LAB_GRAPH_CLIENT_ID", "lab-client-id")
CLIENT_SECRET = os.environ.get("LAB_GRAPH_CLIENT_SECRET", "lab-client-secret")
GRAPH_TOKEN = "lab-graph-token"
SN_USER, SN_PASSWORD = "lab-sn-user", os.environ.get("LAB_SN_PASSWORD", "lab-sn-password")
LANSWEEPER_TOKEN = os.environ.get("LAB_LANSWEEPER_TOKEN", "lab-lansweeper-token")
LANSWEEPER_SITE = "lab-site-1"
JAMF_CLIENT, JAMF_SECRET, JAMF_TOKEN = "lab-jamf-client", os.environ.get("LAB_JAMF_CLIENT_SECRET", "lab-jamf-secret"), "lab-jamf-token"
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

    def basic(self):
        h = self.headers.get("Authorization", "")
        if not h.startswith("Basic "):
            return None, None
        user, _, pw = base64.b64decode(h[6:]).decode().partition(":")
        return user, pw

    def body(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        return self.rfile.read(n).decode()

    def graph_page(self, u, q, rows):
        skip = int(q.get("$skiptoken", ["0"])[0])
        body = {"value": rows[skip:skip + PAGE]}
        if skip + PAGE < len(rows):
            body["@odata.nextLink"] = f"{BASE}{u.path}?$skiptoken={skip + PAGE}"
        return self.send(200, body)

    def servicenow(self, u, q):
        if self.basic() != (SN_USER, SN_PASSWORD):
            return self.send(401, {"error": {"message": "User Not Authenticated", "detail": "Required to provide Auth information"}})
        table = u.path.removeprefix("/servicenow/api/now/table/")
        rows = load("servicenow.json").get(table)
        if rows is None:
            return self.send(400, {"error": {"message": "Invalid table " + table}})
        for clause in filter(None, q.get("sysparm_query", [""])[0].split("^")):
            if clause == "install_status!=7":
                rows = [r for r in rows if r.get("install_status") != "7"]
            elif clause.startswith("type.name="):
                rows = [r for r in rows if r.get("type") == clause.split("=", 1)[1]]
        fields = [f for f in q.get("sysparm_fields", [""])[0].split(",") if f]
        if fields:
            rows = [{f: r.get(f, "") for f in fields} for r in rows]
        off, lim = int(q.get("sysparm_offset", ["0"])[0]), min(int(q.get("sysparm_limit", ["100"])[0]), 500)
        return self.send(200, {"result": rows[off:off + lim]})

    def jamf(self, u, q):
        if self.bearer() != JAMF_TOKEN:
            return self.send(401, {"httpStatus": 401, "errors": [{"code": "INVALID_TOKEN"}]})
        data = load("jamf.json")
        rows = {"/jamf/api/v1/computers-inventory": data["computers"], "/jamf/api/v1/departments": data["departments"]}.get(u.path)
        if rows is None:
            return self.send(404, {"httpStatus": 404})
        if u.path.endswith("computers-inventory") and sorted(q.get("section", [])) != ["APPLICATIONS", "GENERAL", "USER_AND_LOCATION"]:
            return self.send(400, {"httpStatus": 400, "errors": [{"description": "sections"}]})
        page, size = int(q.get("page", ["0"])[0]), min(int(q.get("page-size", ["100"])[0]), 2000)
        size = min(size, 5)  # small pages, so paging is exercised
        return self.send(200, {"totalCount": len(rows), "results": rows[page * size:(page + 1) * size]})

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
            if u.path.startswith("/servicenow/api/now/table/"):
                return self.servicenow(u, q)
            if u.path.startswith("/jamf/api/"):
                return self.jamf(u, q)
            if u.path.startswith("/graph/v1.0/deviceManagement/detectedApps"):
                if self.bearer() != GRAPH_TOKEN:
                    return self.send(401, {"error": {"code": "InvalidAuthenticationToken"}})
                apps = load("graph.json")["detectedApps"]
                m = re.fullmatch(r"/graph/v1.0/deviceManagement/detectedApps/([^/]+)/managedDevices", u.path)
                if m:
                    found = [a for a in apps if a["id"] == m.group(1)]
                    if not found:
                        return self.send(404, {"error": {"code": "ResourceNotFound"}})
                    return self.graph_page(u, q, found[0]["devices"])
                return self.graph_page(u, q, [{k: v for k, v in a.items() if k != "devices"} for a in apps])
            if u.path.startswith("/graph/v1.0/"):
                if self.bearer() != GRAPH_TOKEN:
                    return self.send(401, {"error": {"code": "InvalidAuthenticationToken"}})
                key = {"/graph/v1.0/servicePrincipals": "servicePrincipals", "/graph/v1.0/users": "users",
                       "/graph/v1.0/auditLogs/signIns": "signIns"}.get(u.path)
                if not key:
                    return self.send(404, {"error": {"code": "ResourceNotFound"}})
                return self.graph_page(u, q, load("graph.json")[key])
            return self.send(404, {"error": "not found"})
        except FileNotFoundError:
            return self.send(503, {"error": "no lab data yet: run lab/world.sh base"})

    def lansweeper(self):
        if self.headers.get("Authorization", "") != "Token " + LANSWEEPER_TOKEN:
            return self.send(401, {"errors": [{"message": "Unauthenticated", "extensions": {"code": "UNAUTHENTICATED"}}]})
        query = json.loads(self.body() or "{}").get("query", "")
        if f'site(id: "{LANSWEEPER_SITE}")' not in query:
            return self.send(200, {"errors": [{"message": "Site not found or not authorised"}], "data": None})
        assets = load("lansweeper.json")["assets"]
        size, off = 4, 0  # small pages, so the cursor is exercised
        if "page: NEXT" in query:
            m = re.search(r'cursor: "c(\d+)"', query)
            if not m:
                return self.send(200, {"errors": [{"message": "a NEXT page needs the cursor"}], "data": None})
            off = int(m.group(1))
        nxt = f"c{off + size}" if off + size < len(assets) else None
        return self.send(200, {"data": {"site": {"assetResources": {"total": len(assets),
            "pagination": {"limit": size, "current": f"c{off}", "next": nxt, "page": "NEXT" if off else "FIRST"},
            "items": assets[off:off + size]}}}})

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        try:
            if u.path == "/lansweeper/api/v2/graphql":
                return self.lansweeper()
        except FileNotFoundError:
            return self.send(503, {"error": "no lab data yet: run lab/world.sh base"})
        if u.path == "/jamf/api/oauth/token":
            form = urllib.parse.parse_qs(self.body())
            if form.get("client_id", [""])[0] != JAMF_CLIENT or form.get("client_secret", [""])[0] != JAMF_SECRET:
                return self.send(401, {"error": "invalid_client"})
            return self.send(200, {"access_token": JAMF_TOKEN, "token_type": "Bearer", "expires_in": 1199})
        if u.path == f"/login/{TENANT}/oauth2/v2.0/token":
            form = urllib.parse.parse_qs(self.body())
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
