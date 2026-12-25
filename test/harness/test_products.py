"""The product connections through a real collector agent, against WireMock:
the CMDBs (TOPdesk, Jira Service Management Assets, iTop, Freshservice, BMC
Helix) and the clouds (AWS, Azure). Each signs in as the product expects,
with its secrets sealed to the collector as the browser seals them, and its
servers arrive in the review queue. WireMock's stubs are in
test/wiremock/mappings/products.json."""
import time

import pytest

import lib
from test_connectors import API, collector, pending_names  # noqa: F401 (the collector fixture)


def run(admin, collector, adapter, config, secrets, timeout=150):
    name = lib.unique("wm-" + adapter)
    key = collector["sealingKey"]
    sealed = {k: lib.seal(key, f"conn:{name}/{k}", v) for k, v in secrets.items()}
    admin.post("/api/connections", {"name": name, "displayName": "WireMock " + adapter, "adapter": adapter, "managed": "agent",
                                    "collectorId": collector["id"], "config": {"allowHttp": True, **config}, "secrets": sealed, "run": True}, want=201)
    end = time.time() + timeout
    while time.time() < end:
        c = admin.get(f"/api/connections/{name}")
        if c.get("lastRunStatus") not in (None, "", "running", "requested", "never"):
            return name, c
        time.sleep(2)
    raise AssertionError(f"{name} never finished: {lib.dump(admin.get(f'/api/connections/{name}'))}")


CASES = [
    ("T105", "topdesk", {"url": API + "/topdesk", "username": "wm-operator", "serverTemplate": "Server", "applicationTemplate": ""},
     {"password": "wm-app-password"}, ["td-srv-01"]),
    ("T105", "itop", {"url": API + "/itop", "username": "wm-rest", "classes": ["Servers"]}, {"password": "wm-itop-password"}, ["itop-srv-01"]),
    ("T105", "freshservice", {"domain": API + "/fresh", "software": False}, {"apiKey": "wm-fs-key"}, ["fs-srv-07"]),
    ("T105", "bmc-helix", {"url": API + "/helix", "username": "wm-cmdb", "classes": ["Computer systems"]}, {"password": "wm-helix-password"}, ["helix-srv-09"]),
    ("T105", "jira-assets", {"workspaceId": "ws-h", "email": "wm@example.org", "applicationType": "", "apiUrl": API + "/jira"},
     {"apiToken": "wm-jira-token"}, ["jira-srv-21"]),
    ("T106", "aws", {"accessKeyId": "AKIAWIREMOCK", "endpointUrl": API + "/aws", "regions": ["eu-west-2"], "services": ["ec2"]},
     {"secretAccessKey": "wm-aws-secret"}, ["AWS 999988887777", "aws-wm-01"]),
    ("T106", "azure", {"tenantId": "tenant-wm", "clientId": "wm-client", "authorityUrl": API + "/azure", "managementUrl": API + "/azure"},
     {"clientSecret": "wm-azure-secret"}, ["WireMock subscription", "azure-wm-01"]),
]


@pytest.mark.parametrize("adapter,config,secrets,want", [pytest.param(*c[1:], marks=pytest.mark.plan(c[0]), id=c[1]) for c in CASES])
def test_product_connection(admin, collector, adapter, config, secrets, want):  # noqa: F811
    name, c = run(admin, collector, adapter, config, secrets)
    assert c["lastRunStatus"] == "ok", lib.dump(c)
    assert pending_names(admin, name) == sorted(want), lib.dump(admin.get(f"/api/discovery/items?view=pending&source={name}"))
    # The secrets are not readable back from Taisclann.
    for v in secrets.values():
        assert v not in lib.dump(admin.get(f"/api/connections/{name}"))
