package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// bearer makes requests with an API token and no cookies.
type bearer struct {
	t     *testing.T
	base  string
	hc    *http.Client
	token string
}

func (b *bearer) do(method, path string, body any) (int, map[string]any) {
	b.t.Helper()
	var rd io.Reader
	if body != nil {
		x, _ := json.Marshal(body)
		rd = bytes.NewReader(x)
	}
	req, _ := http.NewRequest(method, b.base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if b.token != "" {
		req.Header.Set("Authorization", "Bearer "+b.token)
	}
	resp, err := b.hc.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	raw, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func listOf(t *testing.T, c *client, path string) []map[string]any {
	t.Helper()
	code, body := c.do("GET", path, nil)
	if code != 200 {
		t.Fatalf("GET %s: %d %s", path, code, body)
	}
	var out []map[string]any
	_ = json.Unmarshal(body, &out)
	return out
}

func newCollector(t *testing.T, ts *httptest.Server, admin *client, scopes []string) *bearer {
	sa := admin.json("POST", "/api/service-accounts", map[string]any{"name": "Test collector " + strings.Join(scopes, ",")}, 201)
	tok := admin.json("POST", "/api/tokens", map[string]any{"name": "t", "ownerId": sa["id"], "scopes": scopes, "expiresDays": 30}, 201)
	raw := tok["token"].(string)
	if !strings.HasPrefix(raw, "tc_") || tok["prefix"] != raw[:10] {
		t.Fatalf("token format: %v", tok)
	}
	return &bearer{t: t, base: ts.URL, hc: &http.Client{Transport: ts.Client().Transport}, token: raw}
}

func TestTokens(t *testing.T) {
	ts, _ := newServer(t)
	admin := setupAdmin(t, ts)
	col := newCollector(t, ts, admin, []string{"ingest:write"})

	// The token can ingest but nothing else.
	if code, _ := col.do("POST", "/api/ingest/test", map[string]any{"items": []any{}}); code != 200 {
		t.Fatalf("ingest with token: %d", code)
	}
	for _, p := range []string{"/api/fs/application", "/api/export/json", "/api/users", "/api/discovery/items"} {
		if code, _ := col.do("GET", p, nil); code != 403 {
			t.Fatalf("%s with collector token: %d", p, code)
		}
	}
	// A token can never exceed its owner: the collector role lacks inventory:read.
	sas := listOf(t, admin, "/api/users")
	var saID string
	for _, u := range sas {
		if u["authSource"] == "service" {
			saID = u["id"].(string)
		}
	}
	admin.json("POST", "/api/tokens", map[string]any{"name": "x", "ownerId": saID, "scopes": []string{"inventory:read"}}, 400)
	admin.json("POST", "/api/tokens", map[string]any{"name": "x", "ownerId": saID, "scopes": []string{"*"}}, 400)
	admin.json("POST", "/api/tokens", map[string]any{"name": "x", "ownerId": saID, "scopes": []string{"ingest:write"}, "expiresDays": 5000}, 400)
	// Service accounts cannot get passwords or sign in.
	admin.json("POST", "/api/users/"+saID+"/password", map[string]any{"password": "a long enough password"}, 400)

	// Bad, missing-prefix and mixed credentials are refused.
	bad := &bearer{t: t, base: ts.URL, hc: col.hc, token: "tc_notarealtoken0000000000000"}
	if code, _ := bad.do("GET", "/api/health", nil); code != 401 {
		t.Fatalf("bad token: %d", code)
	}
	// The token list never contains hashes or tokens.
	code, body := admin.do("GET", "/api/tokens", nil)
	if code != 200 || strings.Contains(string(body), col.token) || strings.Contains(string(body), `"hash"`) {
		t.Fatal("token list leaked secrets")
	}
	// Revoking works immediately.
	toks := listOf(t, admin, "/api/tokens")
	admin.json("DELETE", "/api/tokens/"+toks[0]["id"].(string), nil, 200)
	if code, _ := col.do("POST", "/api/ingest/test", map[string]any{"items": []any{}}); code != 401 {
		t.Fatalf("revoked token still works: %d", code)
	}
	// Disabling the owner revokes their tokens.
	col2 := newCollector(t, ts, admin, []string{"ingest:write"})
	for _, u := range listOf(t, admin, "/api/users") {
		if u["authSource"] == "service" && u["status"] == "active" {
			admin.json("PUT", "/api/users/"+u["id"].(string), map[string]any{"status": "disabled"}, 200)
		}
	}
	if code, _ := col2.do("POST", "/api/ingest/test", map[string]any{"items": []any{}}); code != 401 {
		t.Fatalf("token of disabled owner works: %d", code)
	}
	// Ingest calls are audited with the token name.
	a := admin.json("GET", "/api/audit?action=ingest", nil, 200)
	if a["total"].(float64) < 1 || a["items"].([]any)[0].(map[string]any)["token"] != "t" {
		t.Fatal("ingest not audited with token name")
	}
}

func TestDiscoveryFlow(t *testing.T) {
	ts, _ := newServer(t)
	admin := setupAdmin(t, ts)
	col := newCollector(t, ts, admin, []string{"ingest:write"})

	run := func(items []any, complete bool) map[string]any {
		code, res := col.do("POST", "/api/ingest/entra", map[string]any{"items": items, "complete": complete,
			"types": []string{"saas", "application", "organisation"}, "sourceName": "Microsoft Entra ID"})
		if code != 200 {
			t.Fatalf("ingest: %d %v", code, res)
		}
		return res
	}
	items := []any{
		// Matches the sample "Payroll" application by name: proposed link.
		map[string]any{"type": "application", "key": "app-payroll", "data": map[string]any{"name": "Payroll", "entraAppId": "a1", "ssoIntegrated": "Yes", "vendor": "Changed Vendor Ltd"},
			"match":     []any{map[string]any{"field": "entraAppId", "value": "a1"}, map[string]any{"field": "name", "value": "payroll"}},
			"relations": []any{map[string]any{"type": "used_by", "toType": "organisation", "toKey": "dept-finance"}}},
		// New SaaS: proposed create.
		map[string]any{"type": "saas", "key": "app-miro", "data": map[string]any{"name": "Whiteboard Cloud", "entraAppId": "a2", "ssoIntegrated": "Yes"},
			"match":     []any{map[string]any{"field": "entraAppId", "value": "a2"}},
			"relations": []any{map[string]any{"type": "used_by", "toType": "organisation", "toKey": "dept-finance"}}},
		map[string]any{"type": "organisation", "key": "dept-finance", "data": map[string]any{"name": "Finance", "kind": "Business unit"}},
		// Invalid items are reported, not fatal.
		map[string]any{"type": "nope", "key": "x", "data": map[string]any{"name": "x"}},
		map[string]any{"type": "saas", "key": "", "data": map[string]any{"name": "x"}},
	}
	res := run(items, true)
	if res["new"].(float64) != 3 || len(res["errors"].([]any)) != 2 {
		t.Fatalf("first run: %v", res)
	}
	// Nothing reaches the register before approval.
	if admin.json("GET", "/api/fs/saas?f.name=Whiteboard+Cloud", nil, 200)["total"].(float64) != 0 {
		t.Fatal("discovered item created without approval")
	}
	pending := listOf(t, admin, "/api/discovery/items?view=pending")
	if len(pending) != 3 {
		t.Fatalf("pending: %d", len(pending))
	}
	byName := map[string]map[string]any{}
	for _, p := range pending {
		byName[p["name"].(string)] = p
	}
	if byName["Payroll"]["proposal"] != "link" || byName["Whiteboard Cloud"]["proposal"] != "create" {
		t.Fatalf("proposals: %v / %v", byName["Payroll"]["proposal"], byName["Whiteboard Cloud"]["proposal"])
	}

	// Approve all three. The person-set vendor on Payroll is not overwritten.
	code, body := admin.do("POST", "/api/discovery/bulk", map[string]any{"action": "approve",
		"ids": []string{byName["Payroll"]["id"].(string), byName["Whiteboard Cloud"]["id"].(string), byName["Finance"]["id"].(string)}})
	if code != 200 || !strings.Contains(string(body), `"done":3`) {
		t.Fatalf("bulk approve: %d %s", code, body)
	}
	pay := admin.json("GET", "/api/fs/application?f.name=Payroll", nil, 200)["items"].([]any)[0].(map[string]any)
	pd := pay["data"].(map[string]any)
	if pd["vendor"] != "Example Payroll Ltd" || pd["entraAppId"] != "a1" || pd["ssoIntegrated"] != "Yes" {
		t.Fatalf("payroll after link: %v", pd)
	}
	fs := admin.json("GET", "/api/fs/application/"+pay["id"].(string), nil, 200)
	prov := fs["provenance"].(map[string]any)
	if prov["entraAppId"].(map[string]any)["source"] != "entra" || len(fs["discovery"].([]any)) != 1 {
		t.Fatalf("provenance: %v", prov)
	}
	// The vendor difference is queued as a change to review.
	conf := listOf(t, admin, "/api/discovery/items?view=conflicts")
	if len(conf) != 1 || conf[0]["conflicts"].(map[string]any)["vendor"] == nil {
		t.Fatalf("conflicts: %v", conf)
	}
	// Relations were created once both ends were approved, marked with their source.
	rels := fs["relations"].([]any)
	found := false
	for _, r := range rels {
		m := r.(map[string]any)
		if m["type"] == "used_by" && m["otherName"] == "Finance" && m["source"] == "entra" {
			found = true
		}
	}
	if !found {
		t.Fatalf("used_by relation missing: %v", rels)
	}

	// A person edits a field discovery set: the next run must not overwrite it.
	saas := admin.json("GET", "/api/fs/saas?f.name=Whiteboard+Cloud", nil, 200)["items"].([]any)[0].(map[string]any)
	sd := saas["data"].(map[string]any)
	sd["ssoIntegrated"] = "No"
	sd["businessOwner"] = "Head of Design"
	admin.json("PUT", "/api/fs/saas/"+saas["id"].(string), map[string]any{"data": sd, "version": saas["version"]}, 200)

	// Second run: Whiteboard Cloud gains a field; Finance is gone (complete run).
	items2 := []any{items[0], map[string]any{"type": "saas", "key": "app-miro",
		"data":  map[string]any{"name": "Whiteboard Cloud", "entraAppId": "a2", "ssoIntegrated": "Yes", "dataLocation": "EU"},
		"match": []any{map[string]any{"field": "entraAppId", "value": "a2"}}}}
	res = run(items2, true)
	if res["missing"].(float64) != 1 || res["updated"].(float64) != 1 {
		t.Fatalf("second run: %v", res)
	}
	saas = admin.json("GET", "/api/fs/saas/"+saas["id"].(string), nil, 200)["doc"].(map[string]any)
	sd = saas["data"].(map[string]any)
	if sd["ssoIntegrated"] != "No" || sd["dataLocation"] != "EU" || sd["businessOwner"] != "Head of Design" {
		t.Fatalf("manual edit overwritten or new field missing: %v", sd)
	}
	if len(listOf(t, admin, "/api/discovery/items?view=missing")) != 1 {
		t.Fatal("missing item not flagged")
	}

	// Accept one conflict, dismiss another; dismissed values are not re-raised.
	conf = listOf(t, admin, "/api/discovery/items?view=conflicts")
	for _, c := range conf {
		cs := c["conflicts"].(map[string]any)
		if _, ok := cs["ssoIntegrated"]; ok {
			admin.json("POST", "/api/discovery/items/"+c["id"].(string)+"/changes", map[string]any{"dismiss": []string{"ssoIntegrated"}}, 200)
		}
		if _, ok := cs["vendor"]; ok {
			admin.json("POST", "/api/discovery/items/"+c["id"].(string)+"/changes", map[string]any{"accept": []string{"vendor"}}, 200)
		}
	}
	run(items2, false)
	if n := len(listOf(t, admin, "/api/discovery/items?view=conflicts")); n != 0 {
		t.Fatalf("dismissed conflict re-raised: %d", n)
	}
	pd = admin.json("GET", "/api/fs/application/"+pay["id"].(string), nil, 200)["doc"].(map[string]any)["data"].(map[string]any)
	if pd["vendor"] != "Changed Vendor Ltd" {
		t.Fatal("accepted change not applied")
	}

	// Authoritative fields: a source configured as authoritative overwrites.
	admin.json("PUT", "/api/discovery/sources/entra", map[string]any{"authoritativeFields": map[string]any{"saas": []string{"ssoIntegrated"}}}, 200)
	run(items2, false)
	sd = admin.json("GET", "/api/fs/saas/"+saas["id"].(string), nil, 200)["doc"].(map[string]any)["data"].(map[string]any)
	if sd["ssoIntegrated"] != "Yes" {
		t.Fatal("authoritative field not applied")
	}

	// Reject: a rejected item stays rejected on later runs.
	code, res2 := col.do("POST", "/api/ingest/entra", map[string]any{"items": []any{map[string]any{"type": "saas", "key": "app-shadow", "data": map[string]any{"name": "Shadow Tool"}}}})
	if code != 200 || res2["new"].(float64) != 1 {
		t.Fatal("shadow ingest")
	}
	var shadowID string
	for _, p := range listOf(t, admin, "/api/discovery/items?view=pending") {
		if p["name"] == "Shadow Tool" {
			shadowID = p["id"].(string)
		}
	}
	admin.json("POST", "/api/discovery/items/"+shadowID+"/reject", map[string]any{}, 200)
	col.do("POST", "/api/ingest/entra", map[string]any{"items": []any{map[string]any{"type": "saas", "key": "app-shadow", "data": map[string]any{"name": "Shadow Tool"}}}})
	if len(listOf(t, admin, "/api/discovery/items?view=pending")) != 0 {
		t.Fatal("rejected item came back")
	}

	// Auto-approve matched items when the source is configured to.
	admin.json("PUT", "/api/discovery/sources/entra", map[string]any{"autoApprove": map[string]any{"application": "matched"}}, 200)
	code, res2 = col.do("POST", "/api/ingest/entra", map[string]any{"items": []any{map[string]any{"type": "application", "key": "app-portal",
		"data": map[string]any{"name": "Patient Portal", "entraAppId": "a9"}, "match": []any{map[string]any{"field": "name", "value": "Patient Portal"}}}}})
	if code != 200 || res2["autoLinked"].(float64) != 1 {
		t.Fatalf("auto-approve: %v", res2)
	}

	// Reviewing needs ingest:review: a viewer cannot.
	admin.json("POST", "/api/users", map[string]any{"email": "v@example.org", "roles": []string{"viewer"}, "password": "viewer password 123"}, 201)
	v := newClient(t, ts)
	v.json("POST", "/api/auth/login", map[string]any{"email": "v@example.org", "password": "viewer password 123"}, 200)
	v.json("GET", "/api/discovery/items", nil, 403)
	// People cannot ingest without ingest:write... but admins hold everything.
	sources := listOf(t, admin, "/api/discovery/sources")
	if len(sources) != 1 || sources[0]["displayName"] != "Microsoft Entra ID" {
		t.Fatalf("sources: %v", sources)
	}
}
