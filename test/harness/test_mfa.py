"""Two-step sign-in for password accounts (0.5.6): an authenticator app and
recovery codes through the API and the sign-in page, and the rule that
administrators must use it. Passkeys are covered by the Go tests with a
virtual authenticator: browsers refuse WebAuthn on the test server's
self-signed certificate."""
import base64
import hashlib
import hmac
import struct
import time

import pytest
from playwright.sync_api import expect

import lib

PASS = "two step harness passphrase"


def totp(secret, step=None):
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    step = int(time.time()) // 30 if step is None else step
    h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def person(admin, roles, prefix):
    email = lib.unique(prefix) + "@example.org"
    admin.post("/api/users", {"email": email, "displayName": prefix.title(), "roles": roles, "password": PASS}, want=201)
    c = lib.Client()
    c.login(email, PASS)
    return c, email


def with_app(c):
    """Sets up the authenticator app; returns the secret and recovery codes."""
    secret = c.post("/api/auth/mfa/totp")["secret"]
    done = c.post("/api/auth/mfa/totp/confirm", {"code": totp(secret)})
    assert done["totp"] is True and len(done["recoveryCodes"]) == 10
    return secret, done["recoveryCodes"]


def next_code(secret):
    """A code for the next step, so it is not the one just used."""
    return totp(secret, int(time.time()) // 30 + 1)


@pytest.mark.plan("T132")
def test_authenticator_app_and_recovery_codes(admin):
    c, email = person(admin, ["editor"], "twostep")
    secret, codes = with_app(c)

    fresh = lib.Client()
    res = fresh.post("/api/auth/login", {"email": email, "password": PASS})
    assert res["mfaRequired"] is True and "totp" in res["methods"] and "recovery" in res["methods"]
    fresh.get("/api/auth/me", want=401)
    fresh.post("/api/auth/login/mfa", {"challenge": res["challenge"], "code": "000000"}, want=401)
    fresh.post("/api/auth/login/mfa", {"challenge": res["challenge"], "code": next_code(secret)})
    assert fresh.get("/api/auth/me")["mfa"] == "totp"

    # A recovery code works once.
    r = lib.Client()
    res = r.post("/api/auth/login", {"email": email, "password": PASS})
    assert r.post("/api/auth/login/mfa", {"challenge": res["challenge"], "recoveryCode": codes[0]})["recoveryCodesLeft"] == 9
    r2 = lib.Client()
    res = r2.post("/api/auth/login", {"email": email, "password": PASS})
    r2.post("/api/auth/login/mfa", {"challenge": res["challenge"], "recoveryCode": codes[0]}, want=401)

    # An administrator can clear it (a lost phone); then the password alone works again.
    users = admin.get("/api/users")
    uid = next(u["id"] for u in users if u["email"] == email)
    assert next(u for u in users if u["email"] == email)["mfa"] is True
    admin.post(f"/api/users/{uid}/mfa/reset")
    assert "mfaRequired" not in lib.Client().post("/api/auth/login", {"email": email, "password": PASS})


@pytest.mark.plan("T133")
def test_administrators_must_use_it(admin):
    policy = admin.get("/api/sign-in-policy")
    try:
        admin.put("/api/sign-in-policy", {**policy, "mfaForAdmins": True})
        c = lib.Client()
        email = lib.unique("twostep-admin") + "@example.org"
        admin.post("/api/users", {"email": email, "displayName": "Admin Two", "roles": ["admin"], "password": PASS}, want=201)
        res = c.post("/api/auth/login", {"email": email, "password": PASS})
        assert res["mfaSetupRequired"] is True
        c.csrf = c.get("/api/auth/me")["csrfToken"]
        c.get("/api/fs/application", want=403)
        secret, _ = with_app(c)
        c.get("/api/fs/application")
        # They cannot remove their only factor while the rule is on.
        c.post("/api/auth/mfa/totp/remove", {"password": PASS}, want=409)
    finally:
        admin.put("/api/sign-in-policy", {**policy, "mfaForAdmins": False})


@pytest.mark.browser
@pytest.mark.plan("T134")
def test_sign_in_page_asks_for_the_code(admin, context_for, browser_name):
    if browser_name != "chromium":
        pytest.skip("the sign-in flow is checked on Chromium; every engine loads the pages in T67")
    c, email = person(admin, ["viewer"], "twostep-ui")
    secret, codes = with_app(c)
    ctx = context_for("desktop")
    page = lib.open_page(ctx, lib.BASE + "/login")
    page.get_by_label("Email").fill(email)
    page.get_by_label("Password").fill(PASS)
    page.get_by_role("button", name="Sign in").click()
    expect(page.get_by_text("Two-step sign-in")).to_be_visible()
    page.get_by_label("Code from your authenticator app").fill("111111")
    page.get_by_role("button", name="Sign in").click()
    expect(page.locator(".note.error")).to_be_visible()
    page.get_by_role("button", name="Lost your phone or key? Use a recovery code").click()
    page.get_by_label("Recovery code").fill(codes[1])
    page.get_by_role("button", name="Sign in").click()
    expect(page.locator("main")).to_be_visible()
    page.goto(lib.BASE + "/account")
    expect(page.get_by_role("heading", name="Two-step sign-in")).to_be_visible()
    expect(page.get_by_text("9 of 10 left")).to_be_visible()
