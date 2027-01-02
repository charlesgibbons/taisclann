"""Backups and sensitive attributes against the real server (DuckDB 2.0)."""
import pytest

import lib

PASS = "a long harness passphrase 42"


@pytest.mark.plan("T130")
def test_backup_now(admin):
    """A backup is written while the server runs, checked, and listed."""
    state = admin.get("/api/backups")
    assert state["configured"] and not state.get("unavailable"), state
    info = admin.post("/api/backups", {}, want=201)
    assert info["verified"] and info["documents"] > 0 and info["engine"].startswith("v2."), info
    listed = admin.get("/api/backups")
    assert listed["backups"][0]["file"] == info["file"]


@pytest.mark.plan("T131")
def test_sensitive_field(admin):
    """A sensitive field is shown to administrators and masked for a viewer."""
    mm = admin.get("/api/metamodel")
    app = [t for t in mm["types"] if t["key"] == "application"][0]
    key = "harnessSecret"
    if not any(f["key"] == key for f in app["fields"]):
        app["fields"].append({"key": key, "label": "Harness secret", "type": "text", "sensitive": True})
        admin.put("/api/metamodel/types/application", app)
    d = admin.post("/api/fs/application", {"data": {"name": lib.unique("Sensitive app"), key: "only-admins-see-this"}}, want=201)
    assert d["data"][key] == "only-admins-see-this"
    email = lib.unique("sensitive-viewer") + "@example.org"
    admin.post("/api/users", {"email": email, "displayName": "Viewer", "roles": ["viewer"], "password": PASS}, want=201)
    viewer = lib.Client(lib.BASE)
    viewer.login(email, PASS)
    seen = viewer.get(f"/api/fs/application/{d['id']}")["doc"]["data"]
    assert seen[key] == "[restricted]", seen
    assert "only-admins-see-this" not in lib.dump(viewer.get("/api/fs/application?limit=1000"))
