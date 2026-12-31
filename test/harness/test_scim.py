"""SCIM 2.0 provisioning, as an identity provider would use it, then single
sign-on into the provisioned account in a real browser, and deprovisioning
that signs the person out at once."""
import requests
import pytest

import lib
from test_sso import me, provider, sso  # noqa: F401  (provider is a fixture)


class Scim:
    def __init__(self, base, token):
        self.base, self.s = base, requests.Session()
        self.s.verify, self.s.trust_env = False, False
        self.s.headers.update({"Authorization": f"Bearer {token}", "Content-Type": "application/scim+json"})

    def call(self, method, path, body=None, want=200):
        r = self.s.request(method, self.base + path, json=body, timeout=20)
        assert r.status_code == want, f"{method} {path}: {r.status_code} {r.text[:300]}"
        return r.json() if r.content else None


@pytest.mark.plan("T128")
@pytest.mark.browser
def test_scim_provisioning(provider, context_for, admin):  # noqa: F811
    p = provider(autoProvision=False, syncRoles=True, roleMappings=[{"group": "Taisclann Architects", "roles": ["architect"]}])
    tok = admin.post(f"/api/identity-providers/{p['id']}/scim/token", {})
    assert tok["baseUrl"].endswith("/scim/v2")
    scim = Scim(lib.BASE + "/scim/v2", tok["token"])
    bad = Scim(lib.BASE + "/scim/v2", "tcscim_wrong")
    bad.call("GET", "/Users", want=401)

    assert scim.call("GET", "/ServiceProviderConfig")["patch"]["supported"] is True
    user = lib.unique("scimmer").lower()
    email = f"{user}@example.org"
    assert scim.call("GET", f'/Users?filter=userName eq "{email}"')["totalResults"] == 0
    u = scim.call("POST", "/Users", {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": email,
                                      "name": {"givenName": "Scim", "familyName": "Mer"}, "active": True,
                                      "emails": [{"value": email, "type": "work", "primary": True}]}, want=201)
    g = scim.call("POST", "/Groups", {"displayName": "Taisclann Architects", "members": [{"value": u["id"]}]}, want=201)

    # The provisioned person signs in, though the provider does not create accounts.
    ctx = context_for()
    page = sso(ctx, p, user=user, email=email)
    who = me(page)
    assert who and who["roles"] == ["architect"], page.url

    # Disabled at the provider: signed out of Taisclann at once.
    scim.call("PATCH", f"/Users/{u['id']}", {"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                                             "Operations": [{"op": "Replace", "path": "active", "value": "False"}]})
    assert me(page) is None
    users = admin.get("/api/users")
    mine = [x for x in users if x["id"] == u["id"]][0]
    assert mine["status"] == "disabled" and mine["scimProvider"] == p["id"]

    scim.call("DELETE", f"/Groups/{g['id']}", want=204)
    scim.call("DELETE", f"/Users/{u['id']}", want=204)
    assert not [x for x in admin.get("/api/users") if x["id"] == u["id"]]
    admin.delete(f"/api/identity-providers/{p['id']}/scim", want=204)
    scim.call("GET", "/Users", want=401)
