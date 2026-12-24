"""Accounts, roles, tokens and request forgery, through the API."""
import time

import pytest

import lib

PASS = "harness user passphrase 1"


def make_user(admin, roles, prefix="user"):
    email = lib.unique(prefix) + "@example.org"
    u = admin.post("/api/users", {"email": email, "displayName": prefix.title(), "roles": roles, "password": PASS}, want=201)
    return u, email


def signed_in(email, password=PASS, base=lib.BASE):
    c = lib.Client(base)
    c.login(email, password)
    return c


@pytest.mark.plan("T11")
def test_wrong_password_is_refused_and_then_locked_out(admin):
    _, email = make_user(admin, ["viewer"], "lockout")
    c = lib.Client()
    codes = [c.post("/api/auth/login", {"email": email, "password": "wrong passphrase here"}, want=None, raw=True).status_code
             for _ in range(12)]
    assert codes[0] == 401
    assert 429 in codes, f"never locked out: {codes}"
    # Locked even with the right password, and the message names no account detail.
    r = c.post("/api/auth/login", {"email": email, "password": PASS}, want=429, raw=True)
    assert email not in r.text


@pytest.mark.plan("T11")
def test_unknown_and_wrong_password_look_the_same(admin):
    _, email = make_user(admin, ["viewer"], "same")
    c = lib.Client()
    a = c.post("/api/auth/login", {"email": "nobody-" + email, "password": "wrong passphrase here"}, want=401)
    b = c.post("/api/auth/login", {"email": email, "password": "wrong passphrase here"}, want=401)
    assert a == b


@pytest.mark.plan("T12")
def test_password_change_and_admin_reset(admin):
    u, email = make_user(admin, ["viewer"], "pwchange")
    c = signed_in(email)
    c.post("/api/auth/password", {"currentPassword": "not my password", "newPassword": "a brand new passphrase"}, want=[400, 401, 403])
    c.post("/api/auth/password", {"currentPassword": PASS, "newPassword": "short"}, want=400)
    c.post("/api/auth/password", {"currentPassword": PASS, "newPassword": "a brand new passphrase"})
    signed_in(email, "a brand new passphrase")
    lib.Client().post("/api/auth/login", {"email": email, "password": PASS}, want=401)
    admin.post(f"/api/users/{u['id']}/password", {"password": "reset by the admin passphrase"})
    signed_in(email, "reset by the admin passphrase")


@pytest.mark.plan("T13")
def test_sign_out_ends_the_session(admin):
    _, email = make_user(admin, ["viewer"], "signout")
    c = signed_in(email)
    c.get("/api/auth/me")
    c.post("/api/auth/logout")
    c.get("/api/auth/me", want=401)


@pytest.mark.plan("T13")
@pytest.mark.slow
def test_idle_and_absolute_session_limits():
    """The second instance runs with a 30-second idle limit and a 75-second lifetime."""
    if not lib.reachable(lib.SHORT + "/api/health"):
        if lib.STRICT:
            pytest.fail("the short-session instance is not running")
        pytest.skip("the short-session instance is not running")
    admin = lib.admin_client(lib.SHORT)
    idle = signed_in(lib.ADMIN_EMAIL, lib.ADMIN_PASSWORD, lib.SHORT)
    busy = signed_in(lib.ADMIN_EMAIL, lib.ADMIN_PASSWORD, lib.SHORT)
    start = time.time()
    while time.time() - start < 40:      # one kept busy, one left idle
        busy.get("/api/auth/me")
        time.sleep(10)
    idle.get("/api/auth/me", want=401)
    busy.get("/api/auth/me")
    while time.time() - start < 80:      # busy or not, the lifetime ends it
        busy.get("/api/auth/me", want=None)
        time.sleep(10)
    busy.get("/api/auth/me", want=401)
    assert admin  # set up


ROLE_CHECKS = {
    # role: (allowed, refused) as (method, path)
    "viewer": ([("GET", "/api/fs/application")], [("POST", "/api/fs/application"), ("GET", "/api/audit"), ("GET", "/api/users"), ("GET", "/api/export/json")]),
    "editor": ([("GET", "/api/fs/application"), ("GET", "/api/export/json")], [("GET", "/api/audit"), ("GET", "/api/users"), ("PUT", "/api/settings")]),
    "auditor": ([("GET", "/api/audit"), ("GET", "/api/export/json")], [("POST", "/api/fs/application"), ("GET", "/api/users")]),
    "architect": ([("GET", "/api/discovery/items"), ("GET", "/api/metamodel")], [("GET", "/api/users"), ("GET", "/api/audit")]),
}


@pytest.mark.plan("T25")
@pytest.mark.parametrize("role", list(ROLE_CHECKS))
def test_built_in_role(admin, role):
    _, email = make_user(admin, [role], role)
    c = signed_in(email)
    allowed, refused = ROLE_CHECKS[role]
    for method, path in allowed:
        c.call(method, path, {} if method != "GET" else None, want=200)
    for method, path in refused:
        c.call(method, path, {} if method != "GET" else None, want=403)


@pytest.mark.plan("T26")
def test_custom_role(admin):
    key = lib.unique("reader-auditor").replace("-", "")[:30]
    admin.put(f"/api/roles/{key}", {"name": "Reader and auditor", "description": "harness", "permissions": ["inventory:read", "audit:read"]}, want=[200, 201])
    _, email = make_user(admin, [key], "custom")
    c = signed_in(email)
    c.get("/api/audit")
    c.get("/api/fs/application")
    c.get("/api/findings", want=403)


@pytest.mark.plan("T27")
def test_audit_log_records_changes(admin):
    u, email = make_user(admin, ["viewer"], "audited")
    admin.put(f"/api/users/{u['id']}", {"status": "disabled"})
    log = admin.get("/api/audit?limit=200")
    entries = log if isinstance(log, list) else log.get("items", [])
    text = str(entries)
    assert u["id"] in text or email in text
    assert PASS not in text


@pytest.mark.plan("T24")
def test_disabled_user_cannot_sign_in_and_loses_sessions(admin):
    u, email = make_user(admin, ["viewer"], "disabled")
    c = signed_in(email)
    admin.put(f"/api/users/{u['id']}", {"status": "disabled"})
    c.get("/api/auth/me", want=401)
    lib.Client().post("/api/auth/login", {"email": email, "password": PASS}, want=401)


@pytest.mark.plan("T28")
def test_api_tokens_have_their_scopes_and_can_be_revoked(admin):
    u, _ = make_user(admin, ["editor"], "tokenowner")
    admin.post("/api/tokens", {"name": "too much", "ownerId": u["id"], "scopes": ["users:manage"]}, want=400)
    admin.post("/api/tokens", {"name": "everything", "ownerId": u["id"], "scopes": ["*"]}, want=400)
    t = admin.post("/api/tokens", {"name": "read only", "ownerId": u["id"], "scopes": ["inventory:read"], "expiresDays": 1}, want=201)
    lib.issued(t["token"])
    c = lib.Client()
    c.token = t["token"]
    c.get("/api/fs/application")
    c.post("/api/fs/application", {"data": {"name": "x"}}, want=403)
    c.post("/api/auth/password", {"currentPassword": "x", "newPassword": "y" * 14}, want=403)
    listed = admin.get("/api/tokens")
    assert t["token"] not in str(listed)
    tid = t.get("id") or next(x["id"] for x in (listed if isinstance(listed, list) else listed["items"]) if x["name"] == "read only")
    admin.delete(f"/api/tokens/{tid}")
    c.get("/api/fs/application", want=401)


@pytest.mark.plan("T29")
def test_changes_need_the_csrf_token(admin):
    c = signed_in(lib.ADMIN_EMAIL, lib.ADMIN_PASSWORD)
    good = c.csrf
    c.csrf = ""
    c.post("/api/fs/application", {"data": {"name": "csrf-missing"}}, want=403)
    c.csrf = "not-the-token"
    c.post("/api/fs/application", {"data": {"name": "csrf-wrong"}}, want=403)
    # A cross-site form post (no JSON, another origin) is refused too.
    r = c.s.post(c.base + "/api/fs/application", data={"name": "csrf-form"}, headers={"Origin": "https://evil.example"},
                 verify=False, timeout=10, allow_redirects=False)
    assert r.status_code in (400, 403, 415)
    c.csrf = good
    c.post("/api/fs/application", {"data": {"name": lib.unique("csrf-ok")}}, want=[200, 201])
