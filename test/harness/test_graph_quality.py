"""0.5.7: redundancy in the intent graph, the review queue ranked by stake,
source trust order and splitting records, and the security checks' API."""
import pytest

import lib


def make(admin, typ, **data):
    return admin.post(f"/api/fs/{typ}", {"data": data}, want=201)["id"]


@pytest.mark.plan("T137")
def test_needs_one_of(admin):
    app = make(admin, "application", name=lib.unique("Redundant app"), criticality="C1 Mission critical")
    a, b = make(admin, "server", name=lib.unique("web-a")), make(admin, "server", name=lib.unique("web-b"))
    for s in (a, b):
        admin.post("/api/relations", {"fromType": "application", "from": app, "toType": "server", "to": s, "type": "runs_on", "redundancyGroup": "web"}, want=201)
    im = admin.get(f"/api/intent/server/{a}")["impact"]
    assert im["applications"] == [] and [r["id"] for r in im["atRisk"]] == [app], im
    deps = admin.get(f"/api/intent/application/{app}")["dependencies"]
    assert len(deps["oneOf"]) == 1 and len(deps["oneOf"][0]["members"]) == 2


@pytest.mark.plan("T138")
def test_trust_order_and_split(admin):
    name = lib.unique("trust-db")
    srv = make(admin, "server", name=name)
    a_src, b_src = lib.unique("srca").lower()[:30], lib.unique("srcb").lower()[:30]

    def send(src, os):
        admin.post(f"/api/ingest/{src}", {"items": [{"type": "server", "key": "k-" + name, "data": {"name": name, "os": os},
                                                     "match": [{"field": "name", "value": name}]}]})
        items = admin.get(f"/api/discovery/items?view=pending&source={src}")
        for it in items:
            admin.post(f"/api/discovery/items/{it['id']}/approve", {})

    send(a_src, "Linux")
    admin.put("/api/discovery/trust", {"trust": {"server": {"os": [b_src, a_src]}}})
    send(b_src, "Ubuntu 24.04")
    send(b_src, "Ubuntu 24.04")
    assert admin.get(f"/api/fs/server/{srv}")["doc"]["data"]["os"] == "Ubuntu 24.04"
    sources = admin.get(f"/api/fs/server/{srv}/sources")
    assert {s["source"] for s in sources} == {a_src, b_src}, sources
    split = next(s for s in sources if s["source"] == a_src)
    res = admin.post(f"/api/discovery/items/{split['id']}/split", {"action": "pending"})
    assert res["ok"] and len(admin.get(f"/api/fs/server/{srv}/sources")) == 1
    admin.put("/api/discovery/trust", {"trust": {}})


@pytest.mark.plan("T139")
def test_security_checks_api(admin):
    st = admin.get("/api/checks")
    assert st["settings"]["enabled"] is False, "the checks are off until turned on"
    admin.post("/api/checks/run", want=400)
    target = lib.unique("scan-target")
    make(admin, "server", name=target)
    trivy = {"ArtifactName": "registry/app:1", "Results": [{"Target": "x", "Vulnerabilities": [{"VulnerabilityID": "CVE-1", "Severity": "CRITICAL", "FixedVersion": "2"}]}]}
    assert admin.post("/api/checks/results", {"tool": "trivy", "type": "server", "target": target, "results": trivy})["severity"] == "high"
    found = [f for f in admin.get("/api/findings") if f["rule"] == "check-trivy" and f["docName"] == target]
    assert found and "1 critical" in found[0]["detail"]
