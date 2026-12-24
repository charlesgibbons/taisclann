"""End-to-end checks for the Taisclann lab, run by lab/e2e.sh.

Talks to a throwaway Taisclann at https://taisclann:8443 over the Docker
network, verifying its certificate. Standard library only.

  e2e.py setup              first-run set-up, a service account and its token
  e2e.py check <state>      check what discovery made of a lab state
"""
import http.cookiejar
import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.environ.get("LAB_DIR", "/lab"))
import world  # noqa: E402  the estate itself: the expected answers

BASE = os.environ.get("TAISCLANN_URL", "https://taisclann:8443")
WORK = os.environ.get("LAB_WORK", "/work")
SECRETS = os.path.join(WORK, "secrets")
COOKIES = os.path.join(WORK, "cookies")
STATE = os.path.join(WORK, "state.json")

ctx = ssl.create_default_context(cafile=os.path.join(SECRETS, "taisclann-ca.crt"))
jar = http.cookiejar.LWPCookieJar(COOKIES)
if os.path.exists(COOKIES):
    jar.load(ignore_discard=True)
opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPCookieProcessor(jar))
state = json.load(open(STATE)) if os.path.exists(STATE) else {}
failures = []


def call(method, path, body=None, want=200):
    headers = {"Content-Type": "application/json"}
    if state.get("csrf"):
        headers["X-CSRF-Token"] = state["csrf"]
    req = urllib.request.Request(BASE + path, method=method, headers=headers,
                                 data=json.dumps(body).encode() if body is not None else None)
    try:
        with opener.open(req) as r:
            code, raw = r.status, r.read()
    except urllib.error.HTTPError as e:
        code, raw = e.code, e.read()
    jar.save(ignore_discard=True)
    if code != want:
        sys.exit(f"FAIL {method} {path}: {code}, wanted {want}: {raw[:300]!r}")
    return json.loads(raw or b"{}")


def check(ok, what):
    print(("  ok   " if ok else "  FAIL ") + what)
    if not ok:
        failures.append(what)


def items(view, source=""):
    r = call("GET", f"/api/discovery/items?view={view}" + (f"&source={source}" if source else ""))
    return r if isinstance(r, list) else r.get("items", [])


def fact_sheets(typ):
    return call("GET", f"/api/fs/{typ}?limit=1000")["items"]


def by_name(typ, name):
    return [d for d in fact_sheets(typ) if d["data"].get("name") == name]


def connection(name):
    try:
        return call("GET", "/api/connections/" + name)
    except SystemExit as e:  # report it as a failed check, and carry on
        print("  ", e)
        return {"lastRunStatus": "missing"}


def profile(typ, name):
    docs = by_name(typ, name)
    return call("GET", f"/api/fs/{typ}/{docs[0]['id']}/profile") if docs else {}


SKIP = set(filter(None, os.environ.get("LAB_SKIP", "").split(",")))  # for running parts of the lab only
CONNECTIONS = [c for c in ["lab-assets", "lab-entra", "lab-steampipe", "lab-cartography", "lab-app-register", "lab-patch-report",
                            "lab-servicenow", "lab-lansweeper", "lab-intune", "lab-jamf",
                            "lab-okta", "lab-vcenter", "lab-hyperv", "lab-github", "lab-ods"] if c not in SKIP]
NETWORK = ["core-sw-01", "edge-fw-01", "ward-ap-01"]


def installs(state, name):
    """Devices with a product in Intune and Macs in Jamf, from the world itself."""
    graph, jamf = world.graph_and_jamf(world.APPS, state)
    pcs = sum(d["deviceCount"] for d in graph["detectedApps"] if d["displayName"] == name)
    macs = sum(1 for c in jamf["computers"] for a in c["applications"] if a["name"] == name + ".app")
    return pcs, macs
REMOVED = {"api-stg-app01", "rota-tst-app01", "Old Rota"}
# The asset tool lists applications by the servers they run on, so Rota
# Planner, which ran only on rota-tst-app01, rightly drops out of it too.
ALSO_GONE = {"Rota Planner"}


def setup():
    for _ in range(60):
        try:
            call("GET", "/api/health")
            break
        except Exception:
            time.sleep(2)
    call("POST", "/api/setup", {"organisationName": "Example NHS Trust", "email": "admin@example.org", "displayName": "Lab admin",
                                "password": "lab end-to-end test only", "loadSampleData": True}, want=201)
    state["csrf"] = call("GET", "/api/auth/me")["csrfToken"]
    sa = call("POST", "/api/service-accounts", {"name": "lab collector"}, want=201)
    tok = call("POST", "/api/tokens", {"name": "lab e2e", "ownerId": sa["id"], "scopes": ["ingest:write"]}, want=201)["token"]
    path = os.path.join(SECRETS, "collector_token")
    with open(path, "w") as f:
        f.write(tok)
    # Readable by the collector's own user: a throwaway token for a throwaway instance.
    os.chmod(path, 0o644)
    print("  ok   set up Taisclann and a collector token")


def check_base():
    for name in CONNECTIONS:
        c = connection(name)
        check(c.get("lastRunStatus") == "ok", f"{name} ran ({c.get('lastRunStatus')}: {c.get('lastError') or ''})")
    pending = items("pending")
    check(len(pending) >= 50, f"{len(pending)} items to review (50 or more)")
    links = {x["name"] for x in pending if x.get("proposal") == "link"}
    check("epr-prd-app01" in links, "epr-prd-app01 proposes linking to the sample fact sheet")
    if "lab-servicenow" in CONNECTIONS:
        sn = {x["name"]: x.get("proposal") for x in pending if x["source"] == "lab-servicenow"}
        check(sn.get("Electronic Patient Record") == "link", "the CMDB's Electronic Patient Record proposes linking to the sample fact sheet")
        check("mail-prd-01" not in sn, "the CMDB's retired server is left out")
    r = call("POST", "/api/discovery/bulk", {"ids": [x["id"] for x in pending], "action": "approve"})
    check(not r["failed"], f"approved {r['done']} (failed: {r['failed'][:3]})")

    names = [d["data"].get("name") for d in fact_sheets("server")]
    for s in world.SERVERS:
        n = s["name"] or s["id"]
        check(names.count(n) == 1, f"server {n} exists once (found {names.count(n)})")

    if "lab-lansweeper" in CONNECTIONS:
        for n in NETWORK:
            check(len(by_name("network_device", n)) == 1, f"network device {n} exists once")
        check(not any(x.lower().startswith("ward-pc") for x in names), "PCs scanned by Lansweeper are not servers")
    if "lab-servicenow" in CONNECTIONS:
        infra = {i["name"] for i in (profile("application", "EPR application server").get("patching") or {}).get("infrastructure") or []}
        check("epr-prd-app01" in infra, f"the CMDB's runs-on relation came through ({sorted(infra)})")
    if "lab-intune" in CONNECTIONS and "lab-jamf" in CONNECTIONS:
        pcs, macs = installs("base", "Board Reporting")
        inst = (profile("application", "Board Reporting").get("usage") or {}).get("installed") or {}
        check(inst.get("total") == pcs + macs and pcs and macs, f"Board Reporting is installed on {pcs} PCs and {macs} Macs ({inst})")
        for junk in ["Microsoft Visual C++ 2015-2022 Redistributable (x64)", "Rare Tool", "Safari"]:
            check(not by_name("application", junk), f"{junk} is left out of the register")

    check_new_sources("base")
    found = {(f["rule"], f["docName"], f["severity"]) for f in call("GET", "/api/findings")}
    if "lab-steampipe" in CONNECTIONS or "lab-cartography" in CONNECTIONS:
        check(("db-public", "pharmacy-db", "high") in found, "the public pharmacy-db is a finding")
    check(("server-patch-age", "fs-prd-file01", "high") in found, "fs-prd-file01, patched 240 days ago, is a finding")
    check(not any(r == "server-patch-age" and n == "portal-prd-web01" for r, n, _ in found), "a server patched last week is not")

    p = profile("application", "Patient Portal")
    state["portalUsers"] = (p.get("usage") or {}).get("activeUsers") or 0
    check(state["portalUsers"] > 0, f"Patient Portal has active users ({state['portalUsers']})")
    check(len(p.get("departments") or []) >= 2, "Patient Portal has departments")
    check(bool((p.get("patching") or {}).get("lastPatched")), "Patient Portal has a patch date")
    check(len((p.get("patching") or {}).get("infrastructure") or []) >= 2, "Patient Portal lists the servers it runs on")
    sources = {s["source"] for s in p.get("sources") or []}
    check({"lab-entra", "lab-app-register", "lab-assets"} <= sources, f"Patient Portal combines three sources ({sorted(sources)})")
    check(not items("missing"), "nothing is flagged as no longer seen")


def check_new_sources(st):
    """The 0.2.1 sources: Okta, vCenter, Hyper-V, GitHub and NHS ODS."""
    if "lab-vcenter" in CONNECTIONS:
        check(len(by_name("cluster", "Production")) == 1, "vCenter's Production cluster exists")
        check(len(by_name("server", "esx01")) == 1, "the ESXi host esx01 is a server")
    if "lab-hyperv" in CONNECTIONS:
        check(len(by_name("cluster", "hvclus01")) == 1, "the Hyper-V cluster exists")
        check(len(by_name("server", "hv01")) == 1, "the Hyper-V host hv01 is a server")
    if "lab-okta" in CONNECTIONS:
        lh = by_name("saas", "Learning Hub")
        want = 24 if st == "base" else 28
        got = lh[0]["data"].get("activeUsers") if lh else None
        check(got == want, f"Okta's Learning Hub has {want} active users ({got})")
        check(not by_name("saas", "Okta Dashboard"), "Okta's own dashboard is left out")
    if "lab-github" in CONNECTIONS:
        repos = sorted(d["data"].get("name") for d in fact_sheets("repository"))
        check(repos == ["estate-scripts", "integration-mappings", "patient-portal-api", "patient-portal-web"],
              f"GitHub's repositories, without the archived one ({repos})")
        check(len(by_name("application", "Patient Portal")) == 1, "the repositories' Patient Portal is the existing application")
    if "lab-ods" in CONNECTIONS:
        site = by_name("organisation", "Example General Hospital")
        check(len(site) == 1 and site[0]["data"].get("kind") == "Site" and site[0]["data"].get("code") == "RZZ01",
              f"the ODS site came through ({[d['data'] for d in site]})")


def check_changed():
    for name in CONNECTIONS:
        check(connection(name).get("lastRunStatus") == "ok", f"{name} ran")
    conflicts = items("conflicts")
    check(len(conflicts) > 0, f"{len(conflicts)} changes to review")
    p = profile("application", "Patient Portal")
    users = (p.get("usage") or {}).get("activeUsers") or 0
    check(users > state.get("portalUsers", 0), f"Patient Portal usage rose ({state.get('portalUsers')} to {users})")
    # The sample data's Payroll was entered by a person, so the new supplier
    # is a change to review rather than an update.
    payroll = by_name("application", "Payroll") + by_name("saas", "Payroll")
    renamed = any(d["data"].get("vendor") == "Example Payroll Group" for d in payroll) or any(
        x["name"] == "Payroll" and "vendor" in (x.get("conflicts") or {}) for x in conflicts)
    check(renamed, "Payroll's renamed supplier came through")
    if "lab-intune" in CONNECTIONS:
        pcs, _ = installs("changed", "Electronic Patient Record Client")
        epr = by_name("application", "Electronic Patient Record Client")
        v = epr[0]["data"].get("installedVersions") if epr else None
        check(v == f"2026.3 ({pcs})", f"the EPR client's upgrade shows in its installed versions ({v})")
    if "lab-jamf" in CONNECTIONS:
        br = by_name("application", "Board Reporting")
        v = br[0]["data"].get("installedMacVersions") if br else None
        check(v == "3.2 (6)", f"Board Reporting's Mac update came through ({v})")
    check_new_sources("changed")
    check(not items("missing"), "nothing is flagged as no longer seen")


def check_removed():
    for name in CONNECTIONS:
        check(connection(name).get("lastRunStatus") == "ok", f"{name} ran")
    missing = {x["name"] for x in items("missing")}
    check(REMOVED <= missing, f"the retired items are no longer seen ({sorted(missing)})")
    check(missing <= REMOVED | ALSO_GONE, f"only the retired items are flagged ({sorted(missing - REMOVED - ALSO_GONE)} unexpected)")
    state["missing"] = sorted(missing)


def check_broken():
    broken = [c for c in ["lab-assets", "lab-steampipe", "lab-cartography", "lab-lansweeper"] if c not in SKIP]
    for name in broken:
        c = connection(name)
        warned = bool((c.get("runs") or [{}])[0].get("warnings"))
        check(c.get("lastRunStatus") == "suspect" and warned, f"{name} is marked suspect, with a warning ({c.get('lastRunStatus')})")
    found = {f["docId"] for f in call("GET", "/api/findings") if f["rule"] == "discovery-run-suspect"}
    check(found == set(broken), f"Findings lists each broken source ({sorted(found)})")
    for name in [c for c in ["lab-entra", "lab-app-register", "lab-patch-report", "lab-servicenow", "lab-intune", "lab-jamf",
                             "lab-okta", "lab-vcenter", "lab-hyperv", "lab-github", "lab-ods"] if c not in SKIP]:
        check(connection(name).get("lastRunStatus") == "ok", f"{name} still ran normally")
    missing = sorted({x["name"] for x in items("missing")})
    check(missing == state.get("missing"), f"the broken runs flagged nothing more ({missing})")


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "setup":
        setup()
    elif cmd == "check" and len(sys.argv) == 3:
        print(f"Checking the '{sys.argv[2]}' state")
        {"base": check_base, "changed": check_changed, "removed": check_removed, "broken": check_broken}[sys.argv[2]]()
    else:
        sys.exit(__doc__)
    json.dump(state, open(STATE, "w"))
    if failures:
        sys.exit(f"{len(failures)} check(s) failed")


if __name__ == "__main__":
    main()
