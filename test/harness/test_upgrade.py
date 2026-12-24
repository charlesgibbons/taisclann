"""Upgrade, restart, backup and restore checks, driven by upgrade.sh.

test/upgrade/upgrade.sh starts Taisclann images in turn on one data volume and runs this
file once per stage with UPGRADE_STAGE set:
  seed      on the old release: set up, then add records to look for later
  check     on the new release (after upgrade, restart and restore): all still there
"""
import json
import os

import pytest

import lib

STAGE = os.environ.get("UPGRADE_STAGE", "")
STATE = os.environ.get("UPGRADE_STATE", "/tmp/taisclann-upgrade-state.json")
PLAN = os.environ.get("UPGRADE_PLAN", "T03").split(",")


@pytest.mark.skipif(STAGE != "seed", reason="seed stage only")
@pytest.mark.plan("T03")
def test_seed_the_old_release():
    admin = lib.admin_client()
    app = admin.post("/api/fs/application", {"data": {"name": "Upgrade check app", "description": "made before the upgrade"}}, want=201)
    user = admin.post("/api/users", {"email": "upgrade.viewer@example.org", "displayName": "Upgrade viewer", "roles": ["viewer"],
                                     "password": "upgrade viewer passphrase"}, want=201)
    sa = admin.post("/api/service-accounts", {"name": "upgrade robot"}, want=201)
    tok = admin.post("/api/tokens", {"name": "upgrade read", "ownerId": sa["id"], "scopes": ["ingest:write"]}, want=201)
    version = lib.Client().get("/api/health").get("version")
    with open(STATE, "w") as f:
        json.dump({"app": app["id"], "user": user["id"], "token": tok["token"], "oldVersion": version}, f)


@pytest.mark.skipif(STAGE != "check", reason="check stage only")
def test_everything_is_still_there(request):
    for pid in PLAN:
        request.node.add_marker(pytest.mark.plan(pid))
    with open(STATE) as f:
        st = json.load(f)
    c = lib.Client()
    lib.wait_until_up(lib.BASE)
    assert c.get("/api/auth/config")["needsSetup"] is False, "the upgrade lost the users"
    admin = lib.Client()
    admin.login(lib.ADMIN_EMAIL, lib.ADMIN_PASSWORD)
    app = admin.get(f"/api/fs/application/{st['app']}")
    app = app.get("doc", app)
    assert app["data"]["name"] == "Upgrade check app"
    viewer = lib.Client()
    viewer.login("upgrade.viewer@example.org", "upgrade viewer passphrase")
    viewer.post("/api/fs/application", {"data": {"name": "x"}}, want=403)
    robot = lib.Client()
    robot.token = st["token"]
    robot.post("/api/ingest/upgrade-check", {"items": []}, want=[200, 201, 202, 400])
    robot.get("/api/users", want=403)
    want = os.environ.get("UPGRADE_NEW_VERSION")
    if want:
        assert c.get("/api/health")["version"].lstrip("v") == want.lstrip("v")
    audit = admin.get("/api/audit?limit=5")
    assert audit


@pytest.mark.skipif(STAGE != "check", reason="check stage only")
def test_sessions_need_signing_in_again_or_survive(request):
    for pid in PLAN:
        request.node.add_marker(pytest.mark.plan(pid))
    c = lib.Client()
    c.login(lib.ADMIN_EMAIL, lib.ADMIN_PASSWORD)
    assert c.get("/api/auth/me")["email"] == lib.ADMIN_EMAIL
