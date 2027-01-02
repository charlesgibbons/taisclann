package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// scimClient calls /scim/v2 with a provider's token, as an identity provider would.
type scimClient struct {
	t     *testing.T
	ts    *httptest.Server
	token string
}

func (c scimClient) call(method, path string, body any, want int) map[string]any {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.ts.URL+"/scim/v2"+path, rd)
	req.Header.Set("Authorization", "Bearer "+c.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/scim+json")
	}
	resp, err := c.ts.Client().Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		c.t.Fatalf("%s %s: got %d, want %d: %s", method, path, resp.StatusCode, want, out)
	}
	if len(out) > 0 && !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/scim+json") {
		c.t.Fatalf("%s %s: content type %s", method, path, resp.Header.Get("Content-Type"))
	}
	var m map[string]any
	_ = json.Unmarshal(out, &m)
	return m
}

func resources(m map[string]any) []map[string]any {
	var out []map[string]any
	for _, x := range m["Resources"].([]any) {
		out = append(out, x.(map[string]any))
	}
	return out
}

func TestSCIM(t *testing.T) {
	ts, srv := newServer(t)
	admin := setupAdmin(t, ts)
	idp := newTestIdP(t, "taisclann-entra")
	p := admin.json("POST", "/api/identity-providers", map[string]any{
		"name": "Entra ID", "issuer": idp.srv.URL, "clientId": "taisclann-entra", "syncRoles": true,
		"roleMappings": []map[string]any{{"group": "Taisclann Architects", "roles": []string{"architect"}},
			{"group": "grp-admins-ext", "roles": []string{"admin"}}},
	}, 201)
	pid := p["id"].(string)

	// Off until a token is made; a bad token is refused.
	if s := admin.json("GET", "/api/identity-providers/"+pid+"/scim", nil, 200); s["enabled"] != false {
		t.Fatal(s)
	}
	bad := scimClient{t, ts, "tcscim_nope"}
	bad.call("GET", "/Users", nil, 401)
	tok := admin.json("POST", "/api/identity-providers/"+pid+"/scim/token", map[string]any{}, 200)
	sc := scimClient{t, ts, tok["token"].(string)}
	if !strings.HasSuffix(tok["baseUrl"].(string), "/scim/v2") {
		t.Fatal(tok)
	}

	// Discovery.
	if c := sc.call("GET", "/ServiceProviderConfig", nil, 200); c["patch"].(map[string]any)["supported"] != true {
		t.Fatal(c)
	}
	if rt := sc.call("GET", "/ResourceTypes", nil, 200); rt["totalResults"].(float64) != 2 {
		t.Fatal(rt)
	}
	sc.call("GET", "/Schemas/urn:ietf:params:scim:schemas:core:2.0:User", nil, 200)

	// Entra ID looks for the person first, then creates them.
	if l := sc.call("GET", `/Users?filter=userName+eq+"pat@example.org"`, nil, 200); l["totalResults"].(float64) != 0 {
		t.Fatal(l)
	}
	u := sc.call("POST", "/Users", map[string]any{
		"schemas": []string{scimSchemaUser}, "userName": "Pat@Example.org", "externalId": "entra-oid-1", "active": true,
		"name":   map[string]any{"givenName": "Pat", "familyName": "Example"},
		"emails": []any{map[string]any{"value": "Pat@Example.org", "type": "work", "primary": true}},
	}, 201)
	uid := u["id"].(string)
	if u["displayName"] != "Pat Example" || u["active"] != true || u["externalId"] != "entra-oid-1" {
		t.Fatal(u)
	}
	// The same person again is a conflict; a password account's email too.
	sc.call("POST", "/Users", map[string]any{"userName": "pat@example.org"}, 409)
	sc.call("POST", "/Users", map[string]any{"userName": "admin@example.org"}, 409)
	sc.call("POST", "/Users", map[string]any{"userName": "not-an-email"}, 400)
	// Found by userName, email and externalId; the password account never is.
	for _, f := range []string{`userName eq "pat@example.org"`, `emails[type eq "work"].value eq "pat@example.org"`, `externalId eq "entra-oid-1"`} {
		if l := sc.call("GET", "/Users?filter="+strings.ReplaceAll(f, " ", "+"), nil, 200); l["totalResults"].(float64) != 1 {
			t.Fatalf("%s: %v", f, l)
		}
	}
	if l := sc.call("GET", "/Users", nil, 200); l["totalResults"].(float64) != 1 {
		t.Fatalf("list shows only this provider's accounts: %v", l)
	}
	sc.call("GET", `/Users?filter=title+sw+"x"`, nil, 400)

	// Viewer until a group says otherwise (the provider's default role).
	pat := userByID(t, admin, uid)
	if r := pat["roles"].([]any); len(r) != 1 || r[0] != "viewer" || pat["scimProvider"] != pid {
		t.Fatalf("new user: %v", pat)
	}

	// Groups: membership gives roles through the mapping, by name or external ID.
	g := sc.call("POST", "/Groups", map[string]any{"schemas": []string{scimSchemaGroup}, "displayName": "Taisclann Architects",
		"members": []any{map[string]any{"value": uid}}}, 201)
	gid := g["id"].(string)
	if roles(t, admin, uid) != "architect" {
		t.Fatal("architect from the group")
	}
	ga := sc.call("POST", "/Groups", map[string]any{"displayName": "Admins", "externalId": "grp-admins-ext"}, 201)
	sc.call("PATCH", "/Groups/"+ga["id"].(string), map[string]any{"schemas": []string{scimSchemaPatch},
		"Operations": []any{map[string]any{"op": "add", "path": "members", "value": []any{map[string]any{"value": uid}}}}}, 200)
	if roles(t, admin, uid) != "admin,architect" {
		t.Fatalf("both groups: %s", roles(t, admin, uid))
	}
	// Entra ID's remove form.
	sc.call("PATCH", "/Groups/"+ga["id"].(string), map[string]any{"schemas": []string{scimSchemaPatch},
		"Operations": []any{map[string]any{"op": "Remove", "path": "members", "value": []any{map[string]any{"value": uid}}}}}, 200)
	if roles(t, admin, uid) != "architect" {
		t.Fatal("admin removed")
	}
	if l := sc.call("GET", `/Groups?filter=displayName+eq+"Taisclann+Architects"&excludedAttributes=members`, nil, 200); len(resources(l)) != 1 || resources(l)[0]["members"] != nil {
		t.Fatalf("group filter: %v", l)
	}
	if u := sc.call("GET", "/Users/"+uid, nil, 200); u["groups"] == nil {
		t.Fatal("user's groups")
	}

	// They sign in with single sign-on: the provisioned account is linked by email.
	loc, pc := signIn(t, ts, idp, pid, map[string]any{"sub": "entra-1", "email": "pat@example.org", "name": "Pat"})
	if loc != "/" {
		t.Fatalf("sign-in: %s", loc)
	}
	pc.json("GET", "/api/auth/me", nil, 200)
	// Signing in with no groups in the token keeps the roles SCIM's groups give.
	if roles(t, admin, uid) != "architect" {
		t.Fatalf("roles after sign-in: %s", roles(t, admin, uid))
	}
	admin.json("POST", "/api/tokens", map[string]any{"name": "pat's script", "ownerId": uid, "expiresDays": 30, "scopes": []string{"inventory:read"}}, 201)

	// Updates, the way Entra ID sends them.
	u = sc.call("PATCH", "/Users/"+uid, map[string]any{"schemas": []string{scimSchemaPatch}, "Operations": []any{
		map[string]any{"op": "Replace", "path": "displayName", "value": "Pat Q. Example"},
		map[string]any{"op": "Replace", "path": `emails[type eq "work"].value`, "value": "pat.example@example.org"},
		map[string]any{"op": "Add", "path": "title", "value": "Architect"},
	}}, 200)
	if u["displayName"] != "Pat Q. Example" || u["userName"] != "Pat@Example.org" ||
		u["emails"].([]any)[0].(map[string]any)["value"] != "pat.example@example.org" {
		t.Fatal(u)
	}

	// Disabled ("False", as Entra ID sends it): sessions end at once.
	u = sc.call("PATCH", "/Users/"+uid, map[string]any{"schemas": []string{scimSchemaPatch}, "Operations": []any{
		map[string]any{"op": "Replace", "path": "active", "value": "False"}}}, 200)
	if u["active"] != false {
		t.Fatal(u)
	}
	if code, _ := pc.do("GET", "/api/auth/me", nil); code != 401 {
		t.Fatalf("session after disabling: %d", code)
	}
	toks, _ := store.ListAll(t.Context(), srv.Store, model.CollTokens, store.ListOptions{Filter: map[string]string{"ownerId": uid}})
	if len(toks) != 1 || toks[0].Data["revoked"] != true {
		t.Fatalf("API tokens after disabling: %v", toks)
	}
	if loc, _ := signIn(t, ts, idp, pid, map[string]any{"sub": "entra-1", "email": "pat@example.org"}); loc != "/login?error=account_disabled" {
		t.Fatalf("sign-in when disabled: %s", loc)
	}
	// Okta's form re-enables.
	u = sc.call("PATCH", "/Users/"+uid, map[string]any{"schemas": []string{scimSchemaPatch}, "Operations": []any{
		map[string]any{"op": "replace", "value": map[string]any{"active": true}}}}, 200)
	if u["active"] != true {
		t.Fatal(u)
	}
	// PUT replaces the whole user.
	u = sc.call("PUT", "/Users/"+uid, map[string]any{"schemas": []string{scimSchemaUser}, "userName": "pat.example@example.org",
		"displayName": "Pat Example", "active": true}, 200)
	if u["displayName"] != "Pat Example" {
		t.Fatal(u)
	}

	// Another provider cannot see or change this one's accounts.
	o := admin.json("POST", "/api/identity-providers", map[string]any{"name": "Okta", "issuer": newTestIdP(t, "o").srv.URL, "clientId": "o"}, 201)
	ot := admin.json("POST", "/api/identity-providers/"+o["id"].(string)+"/scim/token", map[string]any{}, 200)
	osc := scimClient{t, ts, ot["token"].(string)}
	osc.call("GET", "/Users/"+uid, nil, 404)
	osc.call("GET", "/Groups/"+gid, nil, 404)
	if l := osc.call("GET", `/Users?filter=userName+eq+"pat.example@example.org"`, nil, 200); l["totalResults"].(float64) != 0 {
		t.Fatal(l)
	}

	// An account an administrator made for "any provider" is adopted, not duplicated.
	admin.json("POST", "/api/users", map[string]any{"email": "sam@example.org", "displayName": "Sam", "roles": []string{"viewer"}, "authSource": "oidc"}, 201)
	l := sc.call("GET", `/Users?filter=userName+eq+"sam@example.org"`, nil, 200)
	if l["totalResults"].(float64) != 1 {
		t.Fatalf("adoptable account: %v", l)
	}
	sam := resources(l)[0]["id"].(string)
	sc.call("PATCH", "/Users/"+sam, map[string]any{"Operations": []any{map[string]any{"op": "replace", "path": "externalId", "value": "entra-oid-2"}}}, 200)
	osc.call("GET", "/Users/"+sam, nil, 404)

	// Deleting the group takes away its role.
	sc.call("DELETE", "/Groups/"+gid, nil, 204)
	if roles(t, admin, uid) != "viewer" {
		t.Fatalf("after group deleted: %s", roles(t, admin, uid))
	}
	// Deleting the user removes the account.
	sc.call("DELETE", "/Users/"+uid, nil, 204)
	sc.call("GET", "/Users/"+uid, nil, 404)
	if userByID(t, admin, uid) != nil {
		t.Fatal("account still there")
	}

	// Turning SCIM off stops the token; a new token replaces the old one.
	tok2 := admin.json("POST", "/api/identity-providers/"+pid+"/scim/token", map[string]any{}, 200)
	sc.call("GET", "/Users", nil, 401)
	sc2 := scimClient{t, ts, tok2["token"].(string)}
	sc2.call("GET", "/Users", nil, 200)
	admin.json("DELETE", "/api/identity-providers/"+pid+"/scim", nil, 204)
	sc2.call("GET", "/Users", nil, 401)
}

func userByID(t *testing.T, admin *client, id string) map[string]any {
	t.Helper()
	_, b := admin.do("GET", "/api/users", nil)
	var list []map[string]any
	if err := json.Unmarshal(b, &list); err != nil {
		var wrap map[string][]map[string]any
		_ = json.Unmarshal(b, &wrap)
		list = wrap["users"]
	}
	for _, u := range list {
		if u["id"] == id {
			return u
		}
	}
	return nil
}

func roles(t *testing.T, admin *client, id string) string {
	t.Helper()
	u := userByID(t, admin, id)
	var out []string
	for _, r := range u["roles"].([]any) {
		out = append(out, r.(string))
	}
	return strings.Join(out, ",")
}

func TestSCIMLastAdmin(t *testing.T) {
	ts, srv := newServer(t)
	admin := setupAdmin(t, ts)
	p := admin.json("POST", "/api/identity-providers", map[string]any{"name": "Entra ID", "issuer": newTestIdP(t, "e").srv.URL, "clientId": "e"}, 201)
	pid := p["id"].(string)
	sc := scimClient{t, ts, admin.json("POST", "/api/identity-providers/"+pid+"/scim/token", map[string]any{}, 200)["token"].(string)}
	u := sc.call("POST", "/Users", map[string]any{"userName": "boss@example.org"}, 201)
	// Make the provisioned person the only administrator.
	admin.json("PUT", "/api/users/"+u["id"].(string), map[string]any{"roles": []string{"admin"}}, 200)
	me := admin.json("GET", "/api/auth/me", nil, 200)
	srvAdmin, _ := srv.Store.Get(t.Context(), "_user", me["id"].(string))
	srvAdmin.Data["status"] = "disabled"
	_, _ = srv.Store.Update(t.Context(), "_user", srvAdmin.ID, srvAdmin.Data, 0, "test")
	sc.call("PATCH", "/Users/"+u["id"].(string), map[string]any{"Operations": []any{map[string]any{"op": "replace", "path": "active", "value": false}}}, 409)
	sc.call("DELETE", "/Users/"+u["id"].(string), nil, 409)
}
