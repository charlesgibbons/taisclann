"""Single sign-on against the mock identity provider (test/mocks/idp.py), in a
real browser: Taisclann's redirects, the provider's sign-in page, the code
exchange with PKCE, then the session. Real tenants stay manual (T14-T16)."""
import re

import pytest
from playwright.sync_api import expect

import lib

pytestmark = [pytest.mark.browser]


@pytest.fixture
def provider(admin, idp):
    """Make identity providers on fresh mock tenants; delete them afterwards."""
    made = []

    def make(**over):
        tenant = lib.unique("tenant")
        body = {"name": over.pop("name", "Mock " + tenant), "issuer": f"{idp}/{tenant}", "clientId": lib.IDP_CLIENT_ID,
                "clientSecret": lib.IDP_CLIENT_SECRET, "autoProvision": True, "defaultRole": "viewer", "groupsClaim": "groups"}
        body.update(over)
        p = admin.post("/api/identity-providers", body, want=201)
        made.append(p["id"])
        return p

    yield make
    pol = admin.get("/api/sign-in-policy")
    if pol.get("ssoOnly"):
        admin.put("/api/sign-in-policy", {"ssoOnly": False, "emergencyUserId": ""})
    for pid in made:
        admin.delete(f"/api/identity-providers/{pid}", want=None)


def sso(ctx, p, user="alice", groups="", amr="pwd", acr=None, groups_string=False, refuse=False, email=None):
    """Sign in through the provider's button; returns the page where it ends."""
    page = lib.open_page(ctx, lib.BASE + "/login")
    page.get_by_role("link", name=f"Sign in with {p['name']}").click()
    page.wait_for_url(re.compile(re.escape(p["issuer"]) + "/authorize"))
    page.get_by_label("User name").fill(user)
    if email:
        page.get_by_label("Email").fill(email)
    page.get_by_label("Groups (comma-separated)").fill(groups)
    if groups_string:
        page.get_by_label("Groups as one string").check()
    page.get_by_label("How they signed in (amr)").fill(amr)
    if acr is not None:
        page.get_by_label("Assurance (acr)").fill(acr)
    page.get_by_role("button", name="Refuse" if refuse else "Sign in").click()
    page.wait_for_url(lambda u: u.startswith(lib.BASE) and "/api/auth/oidc/" not in u)
    page.wait_for_load_state("networkidle")
    return page


def me(page):
    r = page.request.get(lib.BASE + "/api/auth/me")
    return r.json() if r.ok else None


def error_of(page):
    m = re.search(r"[?&]error=([a-z_]+)", page.url)
    return m.group(1) if m else None


@pytest.mark.plan("T18")
def test_two_providers_side_by_side(provider, context_for):
    okta = provider(name=lib.unique("Okta mock"))
    entra = provider(name=lib.unique("Entra mock"))
    ctx = context_for()
    page = lib.open_page(ctx, lib.BASE + "/login")
    for p in (okta, entra):
        expect(page.get_by_role("link", name=f"Sign in with {p['name']}")).to_be_visible()
    page.close()
    for p, user in ((okta, lib.unique("okuser")), (entra, lib.unique("enuser"))):
        ctx.clear_cookies()
        page = sso(ctx, p, user=user)
        who = me(page)
        assert who and who["email"] == f"{user}@example.org" and who["authVia"] == "oidc", page.url
        assert who["roles"] == ["viewer"]


@pytest.mark.plan("T18")
def test_refused_at_the_provider(provider, context_for):
    p = provider()
    page = sso(context_for(), p, user=lib.unique("refused"), refuse=True)
    assert error_of(page) == "sso_refused"
    assert me(page) is None


@pytest.mark.plan("T19")
def test_roles_follow_group_changes(provider, context_for, admin):
    p = provider(roleMappings=[{"group": "it-admins", "roles": ["admin"]}, {"group": "architects", "roles": ["architect"]},
                               {"group": "auditors", "roles": ["auditor"]}], syncRoles=True, unmappedAction="default")
    user = lib.unique("groupie")
    ctx = context_for()
    assert me(sso(ctx, p, user=user, groups="architects"))["roles"] == ["architect"]
    ctx.clear_cookies()
    assert sorted(me(sso(ctx, p, user=user, groups="architects,auditors"))["roles"]) == ["architect", "auditor"]
    ctx.clear_cookies()
    assert me(sso(ctx, p, user=user, groups="cleaners"))["roles"] == ["viewer"]      # unmapped: the default role
    ctx.clear_cookies()
    # Some providers send one group as a plain string rather than a list.
    assert me(sso(ctx, p, user=user, groups="auditors", groups_string=True))["roles"] == ["auditor"]
    log = admin.get("/api/audit?limit=200")
    assert "identity provider groups" in str(log)


@pytest.mark.plan("T19")
def test_unmapped_users_can_be_refused(provider, context_for):
    p = provider(roleMappings=[{"group": "staff", "roles": ["viewer"]}], syncRoles=True, unmappedAction="deny")
    ctx = context_for()
    page = sso(ctx, p, user=lib.unique("outsider"), groups="contractors")
    assert error_of(page) == "no_role" and me(page) is None
    ctx.clear_cookies()
    assert me(sso(ctx, p, user=lib.unique("insider"), groups="staff"))["roles"] == ["viewer"]


@pytest.mark.plan("T17")
def test_mfa_required_by_amr(provider, context_for):
    p = provider(requireMfa=True, mfaAmr=["mfa", "otp", "hwk"])
    ctx = context_for()
    page = sso(ctx, p, user=lib.unique("pwonly"), amr="pwd")
    assert error_of(page) == "mfa_required" and me(page) is None
    ctx.clear_cookies()
    assert me(sso(ctx, p, user=lib.unique("twofactor"), amr="pwd,otp"))


@pytest.mark.plan("T17")
def test_mfa_by_acr_values(provider, context_for, idp):
    p = provider(requireMfa=True, mfaAmr=[], acrValues="urn:harness:mfa")
    ctx = context_for()
    page = sso(ctx, p, user=lib.unique("acrless"), acr="")
    assert error_of(page) == "mfa_required"
    ctx.clear_cookies()
    page = sso(ctx, p, user=lib.unique("acrful"), acr="urn:harness:mfa")
    assert me(page)
    sent = [r for r in page.request.get(idp + "/_log").json() if r.get("tenant") == p["issuer"].rsplit("/", 1)[1]]
    assert sent and all(r.get("acr_values") == "urn:harness:mfa" for r in sent), "acr_values not sent to the provider"


@pytest.mark.plan("T23")
def test_account_linking_by_email(provider, context_for, admin):
    p = provider(autoProvision=False)
    email = lib.unique("prelinked") + "@example.org"
    u = admin.post("/api/users", {"email": email, "displayName": "Pre-made", "roles": ["editor"], "authSource": "oidc",
                                  "provider": p["id"]}, want=201)
    ctx = context_for()
    page = sso(ctx, p, user="someone-else", email=email)
    who = me(page)
    assert who and who["id"] == u["id"] and who["roles"] == ["editor"]
    # A password account is never linked by email, even with a matching address.
    pw = lib.unique("pwaccount") + "@example.org"
    admin.post("/api/users", {"email": pw, "displayName": "Password", "roles": ["viewer"], "password": "harness user passphrase 1"}, want=201)
    ctx.clear_cookies()
    page = sso(ctx, p, user="impostor", email=pw)
    assert error_of(page) == "not_registered" and me(page) is None


@pytest.mark.plan("T24")
def test_disabled_sso_user_is_refused(provider, context_for, admin):
    p = provider()
    user = lib.unique("leaver")
    ctx = context_for()
    who = me(sso(ctx, p, user=user))
    admin.put(f"/api/users/{who['id']}", {"status": "disabled"})
    ctx.clear_cookies()
    page = sso(ctx, p, user=user)
    assert error_of(page) == "account_disabled" and me(page) is None


@pytest.mark.plan("T21", "T22")
def test_single_sign_on_only_with_an_emergency_administrator(provider, context_for, admin):
    p = provider(roleMappings=[{"group": "it-admins", "roles": ["admin"]}], syncRoles=True)
    ctx = context_for()
    assert me(sso(ctx, p, user=lib.unique("ssoadmin"), groups="it-admins"))["roles"] == ["admin"]
    other = lib.unique("pwuser") + "@example.org"
    admin.post("/api/users", {"email": other, "displayName": "Other", "roles": ["viewer"], "password": "harness user passphrase 1"}, want=201)
    admin_id = admin.get("/api/auth/me")["id"]
    admin.put("/api/sign-in-policy", {"ssoOnly": True, "emergencyUserId": admin_id})
    try:
        assert lib.Client().get("/api/auth/config")["ssoOnly"] is True
        lib.Client().post("/api/auth/login", {"email": other, "password": "harness user passphrase 1"}, want=403)
        emergency = lib.Client()
        emergency.login(lib.ADMIN_EMAIL, lib.ADMIN_PASSWORD)
        assert emergency.get("/api/auth/me")["authVia"] == "emergency"
        # The emergency administrator must set up a second step first (0.5.6).
        assert emergency.get("/api/auth/me")["mfaSetupRequired"] is True
        emergency.get("/api/users", want=403)
        # The page offers single sign-on first, with the emergency route behind a link.
        ctx.clear_cookies()
        page = lib.open_page(ctx, lib.BASE + "/login")
        expect(page.get_by_role("link", name=f"Sign in with {p['name']}")).to_be_visible()
        expect(page.get_by_label("Password")).to_have_count(0)
        page.get_by_role("button", name="Emergency sign-in with a password").click()
        page.get_by_label("Email").fill(lib.ADMIN_EMAIL)
        page.get_by_label("Password").fill(lib.ADMIN_PASSWORD)
        page.get_by_role("button", name="Sign in", exact=True).click()
        page.wait_for_url(lambda u: "/login" not in u)
        assert me(page)["authVia"] == "emergency"
        expect(page.get_by_role("heading", name="Set up two-step sign-in")).to_be_visible()
    finally:
        admin.put("/api/sign-in-policy", {"ssoOnly": False, "emergencyUserId": ""})
    lib.Client().login(other, "harness user passphrase 1")
