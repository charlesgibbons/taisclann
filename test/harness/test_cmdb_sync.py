"""Two-way sync with a ServiceNow CMDB table (0.5.6), against WireMock
answering as ServiceNow (test/wiremock/mappings/integrations.json). The Go
test TestCMDBSyncBothWays covers Jira Assets, creating CIs and loops."""
import json
import time

import pytest
import requests

import lib
from test_connectors import API


def wiremock_requests(method, path):
    s = requests.Session()
    s.trust_env = False
    r = s.post(lib.WIREMOCK + "/__admin/requests/find", json={"method": method, "url": path}, timeout=10)
    r.raise_for_status()
    return r.json()["requests"]


@pytest.mark.plan("T136")
def test_servicenow_cmdb_both_ways(admin):
    hook = admin.post("/api/webhooks", {"name": lib.unique("cmdb"), "kind": "servicenow-cmdb", "url": API, "events": ["record.created", "record.updated"],
                                        "settings": {"username": "svc", "table": "u_taisclann_apps", "pullEveryHours": "0"},
                                        "secrets": {"password": "harness"}}, want=201)
    try:
        assert admin.post(f"/api/webhooks/{hook['id']}/test")["ok"]
        # In: the table's CIs arrive in discovery.
        pulled = admin.post(f"/api/webhooks/{hook['id']}/pull")
        assert pulled["received"] == 2, pulled
        items = admin.get(f"/api/discovery/items?view=pending&source={pulled['source']}")
        assert {i["name"] for i in items} >= {"Harness PACS", "Harness Order Comms"}, items
        # Out: a change someone makes reaches the CI with that name.
        app = admin.post("/api/fs/application", {"data": {"name": "Harness PACS", "description": "Radiology images " + lib.unique("x")}}, want=201)
        end, sent = time.time() + 40, None
        while time.time() < end and not sent:
            sent = [r for r in wiremock_requests("PATCH", "/api/now/table/u_taisclann_apps/snc1") if app["data"]["description"] in r["body"]]
            time.sleep(2)
        assert sent, "no PATCH to the CI within 40 seconds"
        body = json.loads(sent[-1]["body"])
        assert body["short_description"] == app["data"]["description"] and body["name"] == "Harness PACS"
        assert sent[-1]["headers"].get("Authorization", "").startswith("Basic ")
    finally:
        admin.delete(f"/api/webhooks/{hook['id']}")
