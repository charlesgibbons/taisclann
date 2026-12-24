"""First run and health (runs first: the rest of the harness signs in as the
administrator this makes)."""
import pytest

import lib


@pytest.mark.plan("T09")
def test_health_answers_without_signing_in():
    lib.wait_until_up(lib.BASE)
    c = lib.Client()
    assert c.get("/api/health").get("status") in ("ok", "healthy", None)
    c.get("/api/stats", want=401)


@pytest.mark.plan("T10")
def test_set_up_needs_the_set_up_token():
    c = lib.Client()
    cfg = c.get("/api/auth/config")
    if not cfg.get("needsSetup"):
        pytest.skip("this instance was set up before the harness ran")
    assert cfg.get("setupTokenRequired") is True
    c.post("/api/setup", {"organisationName": "Wrong", "email": "x@example.org", "displayName": "X",
                          "password": "wrong token passphrase", "setupToken": "not-the-token"}, want=403)
    c.post("/api/setup", {"organisationName": "Wrong", "email": "x@example.org", "displayName": "X",
                          "password": "wrong token passphrase"}, want=403)


@pytest.mark.plan("T10")
def test_set_up_happens_once(admin):
    c = lib.Client()
    assert c.get("/api/auth/config").get("needsSetup") is False
    c.post("/api/setup", {"organisationName": "Again", "email": "y@example.org", "displayName": "Y",
                          "password": "second set-up passphrase", "setupToken": lib.SETUP_TOKEN}, want=409)
    me = admin.get("/api/auth/me")
    assert me.get("email") == lib.ADMIN_EMAIL
