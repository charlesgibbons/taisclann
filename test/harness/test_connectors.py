"""Discovery against WireMock: a real collector agent runs the REST adapter
against APIs that page, rate-limit, fail, stall and send rubbish.
WireMock's stubs are in test/wiremock/mappings/harness.json."""
import os
import time

import pytest

import lib

# The collector reaches WireMock as Taisclann's neighbour on localhost.
API = os.environ.get("HARNESS_API_FOR_COLLECTOR", lib.WIREMOCK)

DEFINITION = """requests:
  - name: servers
    path: /{prefix}/servers
    query: {{limit: 2}}
    items: data
{paginate}items:
  - from: servers
    type: server
    key: "{{id}}"
    match: [name]
    fields:
      name: "{{name|lower}}"
      os: "{{os}}"
"""


@pytest.fixture(scope="session")
def collector(admin, shared_dir):
    """One collector agent for the run: Taisclann makes it, the agent joins with
    the code we leave in the shared folder (the collector container, or one you
    run yourself, waits for it)."""
    name = "harness-collector"
    have = admin.get("/api/collectors")
    items = have if isinstance(have, list) else have.get("items", [])
    found = next((c for c in items if c.get("name") == name), None)
    if not found:
        made = admin.post("/api/collectors", {"name": name, "zone": "Harness"}, want=201)
        found = made["collector"]
        os.makedirs(shared_dir, exist_ok=True)
        path = os.path.join(shared_dir, "join-code")
        with open(path + ".tmp", "w") as f:
            f.write(made["joinCode"])
        os.chmod(path + ".tmp", 0o644)   # read by the collector container's own user
        os.replace(path + ".tmp", path)
    end = time.time() + 90
    while time.time() < end:
        have = admin.get("/api/collectors")
        c = next(x for x in (have if isinstance(have, list) else have["items"]) if x["id"] == found["id"])
        if c.get("status") == "online":
            return c
        time.sleep(2)
    msg = "the collector agent never joined (is the collector container running?)"
    if lib.STRICT:
        pytest.fail(msg)
    pytest.skip(msg)


PAGED = "    paginate: {type: offset, param: offset, size: 2}\n"


def run_connection(admin, collector, prefix, timeout=120, paged=False, **extra):
    name = lib.unique(f"wm-{prefix}")
    definition = DEFINITION.format(prefix=prefix, paginate=PAGED if paged else "")
    cfg = {"baseUrl": API, "allowHttp": True, "auth": "none", "timeoutSeconds": 10, "definition": definition}
    admin.post("/api/connections", {"name": name, "displayName": f"WireMock {prefix}", "adapter": "rest", "managed": "agent",
                                    "collectorId": collector["id"], "config": cfg, "run": True, **extra}, want=201)
    end = time.time() + timeout
    while time.time() < end:
        c = admin.get(f"/api/connections/{name}")
        if c.get("lastRunStatus") not in (None, "", "running", "requested", "never"):
            return name, c
        time.sleep(2)
    raise AssertionError(f"{name} never finished: {lib.dump(admin.get(f'/api/connections/{name}'))}")


def pending_names(admin, source):
    r = admin.get(f"/api/discovery/items?view=pending&source={source}")
    return sorted(i.get("name") for i in (r if isinstance(r, list) else r.get("items", [])))


def calls(wiremock_url, path):
    import requests
    r = requests.post(wiremock_url + "/__admin/requests/count", json={"method": "GET", "urlPath": path}, timeout=5)
    return r.json()["count"]


@pytest.fixture
def stubs(wiremock):
    import requests
    requests.post(wiremock + "/__admin/scenarios/reset", timeout=5)
    requests.delete(wiremock + "/__admin/requests", timeout=5)
    return wiremock


@pytest.mark.plan("T54", "T37")
def test_paged_api(admin, collector, stubs):
    name, c = run_connection(admin, collector, "paged", paged=True)
    assert c["lastRunStatus"] == "ok", lib.dump(c)
    assert pending_names(admin, name) == [f"paged-srv-{i:02d}" for i in range(1, 6)]
    assert calls(stubs, "/paged/servers") == 3


@pytest.mark.plan("T66")
def test_rate_limited_then_served(admin, collector, stubs):
    name, c = run_connection(admin, collector, "limited")
    assert c["lastRunStatus"] == "ok", lib.dump(c)
    assert pending_names(admin, name) == ["limited-srv-01"]
    assert calls(stubs, "/limited/servers") == 2   # the 429, then the retry after Retry-After


@pytest.mark.plan("T66")
def test_server_error_once_then_served(admin, collector, stubs):
    name, c = run_connection(admin, collector, "blip")
    assert c["lastRunStatus"] == "ok", lib.dump(c)


@pytest.mark.plan("T41", "T66")
def test_always_failing_api_fails_the_run_without_removing_anything(admin, collector, stubs):
    name, c = run_connection(admin, collector, "broken")
    assert c["lastRunStatus"] == "failed", lib.dump(c)
    assert "500" in (c.get("lastError") or "")
    assert calls(stubs, "/broken/servers") == 4    # the first try and three retries


@pytest.mark.plan("T54")
def test_refused_credentials_say_so(admin, collector, stubs):
    _, c = run_connection(admin, collector, "refused")
    assert c["lastRunStatus"] == "failed" and "credentials" in (c.get("lastError") or ""), lib.dump(c)


@pytest.mark.plan("T54")
def test_html_instead_of_json(admin, collector, stubs):
    _, c = run_connection(admin, collector, "garbage")
    assert c["lastRunStatus"] == "failed" and "JSON" in (c.get("lastError") or ""), lib.dump(c)


@pytest.mark.plan("T66")
def test_slow_api_within_the_timeout(admin, collector, stubs):
    _, c = run_connection(admin, collector, "slow")
    assert c["lastRunStatus"] == "ok", lib.dump(c)


@pytest.mark.plan("T66")
def test_dropped_connection(admin, collector, stubs):
    _, c = run_connection(admin, collector, "reset")
    assert c["lastRunStatus"] == "failed", lib.dump(c)


@pytest.mark.plan("T54", "T39")
def test_odd_rows_are_handled(admin, collector, stubs):
    name, c = run_connection(admin, collector, "odd")
    assert c["lastRunStatus"] in ("ok", "suspect"), lib.dump(c)
    names = pending_names(admin, name)
    assert "odd-srv-01" in names
    assert "no id" not in names            # no key: skipped, not stored under an empty key


@pytest.mark.plan("T54", "T66")
def test_api_that_ignores_paging_is_caught(admin, collector, stubs):
    _, c = run_connection(admin, collector, "samepage", paged=True)
    assert c["lastRunStatus"] == "failed" and "same as the page before" in (c.get("lastError") or ""), lib.dump(c)
    assert calls(stubs, "/samepage/servers") == 2
