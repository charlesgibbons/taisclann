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
    return call("GET", "/api/connections/" + name)


def profile(typ, name):
    docs = by_name(typ, name)
    return call("GET", f"/api/fs/{typ}/{docs[0]['id']}/profile") if docs else {}


SKIP = set(filter(None, os.environ.get("LAB_SKIP", "").split(",")))  # for running parts of the lab only
CONNECTIONS = [c for c in ["lab-assets", "lab-entra", "lab-steampipe", "lab-cartography", "lab-app-register", "lab-patch-report"] if c not in SKIP]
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
    r = call("POST", "/api/discovery/bulk", {"ids": [x["id"] for x in pending], "action": "approve"})
    check(not r["failed"], f"approved {r['done']} (failed: {r['failed'][:3]})")

    names = [d["data"].get("name") for d in fact_sheets("server")]
    for s in world.SERVERS:
        n = s["name"] or s["id"]
        check(names.count(n) == 1, f"server {n} exists once (found {names.count(n)})")

    p = profile("application", "Patient Portal")
    state["portalUsers"] = (p.get("usage") or {}).get("activeUsers") or 0
    check(state["portalUsers"] > 0, f"Patient Portal has active users ({state['portalUsers']})")
    check(len(p.get("departments") or []) >= 2, "Patient Portal has departments")
    check(bool((p.get("patching") or {}).get("lastPatched")), "Patient Portal has a patch date")
    check(len((p.get("patching") or {}).get("infrastructure") or []) >= 2, "Patient Portal lists the servers it runs on")
    sources = {s["source"] for s in p.get("sources") or []}
    check({"lab-entra", "lab-app-register", "lab-assets"} <= sources, f"Patient Portal combines three sources ({sorted(sources)})")
    check(not items("missing"), "nothing is flagged as no longer seen")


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
    check(not items("missing"), "nothing is flagged as no longer seen")


def check_removed():
    for name in CONNECTIONS:
        check(connection(name).get("lastRunStatus") == "ok", f"{name} ran")
    missing = {x["name"] for x in items("missing")}
    check(REMOVED <= missing, f"the retired items are no longer seen ({sorted(missing)})")
    check(missing <= REMOVED | ALSO_GONE, f"only the retired items are flagged ({sorted(missing - REMOVED - ALSO_GONE)} unexpected)")
    state["missing"] = sorted(missing)


def check_broken():
    for name in [c for c in ["lab-assets", "lab-steampipe", "lab-cartography"] if c not in SKIP]:
        c = connection(name)
        warned = bool((c.get("runs") or [{}])[0].get("warnings"))
        check(c.get("lastRunStatus") == "suspect" and warned, f"{name} is marked suspect, with a warning ({c.get('lastRunStatus')})")
    for name in [c for c in ["lab-entra", "lab-app-register", "lab-patch-report"] if c not in SKIP]:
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
