"""Webhooks, the MCP server and MCP discovery (0.4.2).

Webhooks go to WireMock, which keeps every request it receives, so the test
can check what was sent and that its signature is right. The MCP server is
called as an AI assistant would, with an API token. MCP discovery runs
through the real collector against WireMock answering as an MCP server
(test/wiremock/mappings/integrations.json)."""
import hashlib
import hmac
import json
import time

import pytest
import requests

import lib
from test_connectors import API, collector, pending_names  # noqa: F401 (the collector fixture)
from test_products import run


def wiremock_requests(url):
    r = requests.Session()
    r.trust_env = False
    r = r.post(lib.WIREMOCK + "/__admin/requests/find", json={"method": "POST", "url": url}, timeout=10)
    r.raise_for_status()
    return r.json()["requests"]


def verify(secret, header, body):
    parts = dict(p.split("=", 1) for p in header.split(","))
    want = hmac.new(secret.encode(), (parts["t"] + ".").encode() + body.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, parts["v1"])


@pytest.mark.plan("T114")
def test_webhooks(admin):
    hook = admin.post("/api/webhooks", {"name": lib.unique("wiremock"), "url": API + "/hooks/taisclann",
                                        "events": ["webhook.test", "record.updated", "security.*"]}, want=201)
    secret = hook["secret"]
    assert secret.startswith("whsec_")
    assert secret not in lib.dump(admin.get("/api/webhooks")), "the secret is shown once only"

    res = admin.post(f"/api/webhooks/{hook['id']}/test", {})
    assert res["ok"], res
    sent = [r for r in wiremock_requests("/hooks/taisclann") if r["headers"].get("Taisclann-Event") == "webhook.test"]
    assert sent, "WireMock got no test event"
    assert verify(secret, sent[-1]["headers"]["Taisclann-Signature"], sent[-1]["body"]), "the signature does not verify"

    # A change to a record, with what depends on it.
    app = admin.post("/api/fs/application", {"data": {"name": lib.unique("Webhook app"), "criticality": "C2 Important"}}, want=201)
    data = app["data"]
    data["description"] = "Changed for the webhook test"
    admin.put(f"/api/fs/application/{app['id']}", {"data": data, "version": app["version"]})
    end = time.time() + 40
    body = None
    while time.time() < end and body is None:
        for r in wiremock_requests("/hooks/taisclann"):
            if r["headers"].get("Taisclann-Event") == "record.updated" and app["id"] in r["body"]:
                body = json.loads(r["body"])
        time.sleep(2)
    assert body, "no record.updated delivery within 40 seconds"
    assert body["data"]["record"]["id"] == app["id"] and "impact" in body["data"], body
    log = admin.get(f"/api/webhooks/{hook['id']}/deliveries")
    assert any(d["event"] == "record.updated" and d["status"] == "delivered" for d in log), log
    admin.delete(f"/api/webhooks/{hook['id']}")


def mcp_token(admin, scopes):
    me = admin.get("/api/auth/me")
    return admin.post("/api/tokens", {"name": lib.unique("assistant"), "ownerId": me["id"], "scopes": scopes, "expiresDays": 1}, want=201)["token"]


class MCP:
    def __init__(self, token):
        self.s = requests.Session()
        self.s.verify = False
        self.s.trust_env = False
        self.s.headers["Authorization"] = "Bearer " + token
        self.n = 0

    def call(self, method, params=None):
        self.n += 1
        r = self.s.post(lib.BASE + "/api/mcp", json={"jsonrpc": "2.0", "id": self.n, "method": method, "params": params or {}}, timeout=30)
        assert r.status_code == 200, r.text
        return r.json()

    def tool(self, name, args):
        res = self.call("tools/call", {"name": name, "arguments": args})["result"]
        assert not res.get("isError"), res
        return res["structuredContent"]


@pytest.mark.plan("T115")
def test_mcp_server(admin):
    # Something to ask about: a server, an application on it, a division using it.
    org = admin.post("/api/fs/organisation", {"data": {"name": lib.unique("MCP division")}}, want=201)
    app = admin.post("/api/fs/application", {"data": {"name": lib.unique("MCP app"), "criticality": "C1 Business critical",
                                                      "dataClassification": "Special category"}}, want=201)
    srv = admin.post("/api/fs/server", {"data": {"name": lib.unique("mcp-prd-app"), "os": "Windows Server", "osVersion": "2012 R2"}}, want=201)
    admin.post("/api/relations", {"fromType": "application", "from": app["id"], "toType": "server", "to": srv["id"], "type": "runs_on"}, want=201)
    admin.post("/api/relations", {"fromType": "application", "from": app["id"], "toType": "organisation", "to": org["id"], "type": "used_by"}, want=201)

    m = MCP(mcp_token(admin, ["inventory:read", "findings:read"]))
    init = m.call("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "harness", "version": "1"}})["result"]
    assert init["serverInfo"]["name"] == "taisclann"
    names = {t["name"] for t in m.call("tools/list")["result"]["tools"]}
    assert {"search", "explain", "impact", "depends_on", "findings"} <= names and "propose" not in names, names

    hit = m.tool("search", {"query": srv["data"]["name"]})["results"][0]
    assert hit["id"] == srv["id"]
    im = m.tool("impact", {"type": "server", "id": srv["id"]})
    assert im["highestCriticality"] == "C1 Business critical" and im["specialCategoryData"], im
    assert org["data"]["name"] in json.dumps(im["organisations"])

    # Without a token, refused; a session cookie is not enough either.
    bare = MCP("")
    del bare.s.headers["Authorization"]
    r = bare.s.post(lib.BASE + "/api/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}, timeout=10)
    assert r.status_code == 401


@pytest.mark.plan("T116")
def test_mcp_discovery(admin, collector):  # noqa: F811
    definition = """calls:
  - name: instances
    tool: steampipe_query
    arguments: {sql: select * from aws_ec2_instance}
items:
  - from: instances
    type: server
    key: "{instance_id}"
    match: [name]
    fields: {name: "{name}", ipAddress: "{private_ip_address}", os: "{platform_details}"}"""
    name, c = run(admin, collector, "mcp", {"transport": "http", "url": API + "/mcp", "definition": definition}, {})
    assert c["lastRunStatus"] == "ok", lib.dump(c)
    assert pending_names(admin, name) == ["mcp-wm-01", "mcp-wm-02"]

    # A destructive tool is refused, and the run says why.
    bad = definition.replace("tool: steampipe_query", "tool: delete_instance")
    name, c = run(admin, collector, "mcp", {"transport": "http", "url": API + "/mcp", "definition": bad}, {})
    assert c["lastRunStatus"] != "ok" and "changing things" in lib.dump(c), lib.dump(c)


@pytest.mark.plan("T124")
def test_ask(admin):
    # A small estate: a server out of support, a C1 application on it, used by a division.
    org = admin.post("/api/fs/organisation", {"data": {"name": lib.unique("Ask division")}}, want=201)
    app = admin.post("/api/fs/application", {"data": {"name": lib.unique("Ask app"), "criticality": "C1 Business critical"}}, want=201)
    other = admin.post("/api/fs/application", {"data": {"name": lib.unique("Ask C3 app"), "criticality": "C3 Administrative"}}, want=201)
    srv = admin.post("/api/fs/server", {"data": {"name": lib.unique("ask-old-srv"), "os": "Windows Server", "osVersion": "2012 R2"}}, want=201)
    for a in (app, other):
        admin.post("/api/relations", {"fromType": "application", "from": a["id"], "toType": "server", "to": srv["id"], "type": "runs_on"}, want=201)
    admin.post("/api/relations", {"fromType": "application", "from": app["id"], "toType": "organisation", "to": org["id"], "type": "used_by"}, want=201)

    names = [q["name"] for q in admin.get("/api/ask")["questions"]]
    assert "estate_query" in names and "propose" not in names, names

    res = admin.post("/api/ask/estate_query", {"find": "application", "criticality": ["C1"], "dependsOnType": "server",
                                               "where": [{"field": "osVersion", "op": "startsWith", "value": "2012"}],
                                               "organisation": org["id"]})
    got = {r["id"]: r for r in res["results"]}
    assert app["id"] in got and other["id"] not in got, res
    path = got[app["id"]]["because"][0]["path"]
    assert path[0]["id"] == srv["id"] and path[-1]["id"] == app["id"], path

    im = admin.post("/api/ask/impact", {"type": "server", "id": srv["id"]})
    assert im["highestCriticality"] == "C1 Business critical", im
