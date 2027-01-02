package api

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/config"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

type client struct {
	t    *testing.T
	base string
	hc   *http.Client
	csrf string
}

func newServer(t *testing.T) (*httptest.Server, *Server) {
	t.Helper()
	cfg := config.Config{PublicURL: "https://example.test", SessionTTL: time.Hour, SessionIdle: time.Hour, StoreEngine: "memory", TLSMode: config.TLSSelfSigned}
	srv := New(cfg, store.NewMemory())
	ts := httptest.NewTLSServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, srv
}

func newClient(t *testing.T, ts *httptest.Server) *client {
	jar, _ := cookiejar.New(nil)
	base := ts.Client()
	hc := &http.Client{Transport: base.Transport, Jar: jar}
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &client{t: t, base: ts.URL, hc: hc}
}

func (c *client) do(method, path string, body any) (int, []byte) {
	c.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.csrf != "" {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func (c *client) json(method, path string, body any, want int) map[string]any {
	c.t.Helper()
	code, out := c.do(method, path, body)
	if code != want {
		c.t.Fatalf("%s %s: got %d want %d: %s", method, path, code, want, out)
	}
	m := map[string]any{}
	_ = json.Unmarshal(out, &m)
	return m
}

func (c *client) refreshCSRF() {
	me := c.json("GET", "/api/auth/me", nil, 200)
	c.csrf = me["csrfToken"].(string)
}

func setupAdmin(t *testing.T, ts *httptest.Server) *client {
	c := newClient(t, ts)
	cfg := c.json("GET", "/api/auth/config", nil, 200)
	if cfg["needsSetup"] != true {
		t.Fatal("expected needsSetup")
	}
	c.json("POST", "/api/setup", map[string]any{"organisationName": "Test Trust", "email": "Admin@Example.org",
		"displayName": "Admin", "password": "correct horse battery", "loadSampleData": true}, 201)
	c.refreshCSRF()
	return c
}

func TestEndToEnd(t *testing.T) {
	ts, _ := newServer(t)
	admin := setupAdmin(t, ts)

	// Setup cannot run twice.
	other := newClient(t, ts)
	other.json("POST", "/api/setup", map[string]any{"organisationName": "X", "email": "x@example.org", "password": "another long password"}, 409)

	// Unauthenticated access is refused.
	other.json("GET", "/api/fs/application", nil, 401)

	// Sample data and metamodel are present.
	mm := admin.json("GET", "/api/metamodel", nil, 200)
	if len(mm["types"].([]any)) < 10 {
		t.Fatal("metamodel not seeded")
	}
	apps := admin.json("GET", "/api/fs/application?sort=name", nil, 200)
	if apps["total"].(float64) != 5 {
		t.Fatalf("want 5 sample applications, got %v", apps["total"])
	}

	// Create a free-form fact sheet with attributes outside the metamodel.
	created := admin.json("POST", "/api/fs/application", map[string]any{"data": map[string]any{
		"name": "Rostering", "criticality": "C2 Important", "customAttribute": "anything", "tags": []string{"hr"}}}, 201)
	id := created["id"].(string)

	// Filter and search.
	got := admin.json("GET", "/api/fs/application?f.customAttribute=anything", nil, 200)
	if got["total"].(float64) != 1 {
		t.Fatal("filter failed")
	}
	// Optimistic concurrency.
	admin.json("PUT", "/api/fs/application/"+id, map[string]any{"version": 1, "data": map[string]any{"name": "Rostering", "lifecycle": "Active"}}, 200)
	admin.json("PUT", "/api/fs/application/"+id, map[string]any{"version": 1, "data": map[string]any{"name": "Rostering v2"}}, 409)

	// Validation: name required, unknown types refused, system collections refused.
	admin.json("POST", "/api/fs/application", map[string]any{"data": map[string]any{"criticality": "C1"}}, 400)
	admin.json("POST", "/api/fs/not_a_type", map[string]any{"data": map[string]any{"name": "x"}}, 404)
	admin.json("POST", "/api/fs/_user", map[string]any{"data": map[string]any{"name": "x"}}, 400)
	admin.json("POST", "/api/fs/application", map[string]any{"data": map[string]any{"name": "x", "bad key": 1}}, 400)

	// Relations and graph.
	srvs := admin.json("GET", "/api/fs/server?f.name=epr-prd-app01", nil, 200)
	srvID := srvs["items"].([]any)[0].(map[string]any)["id"].(string)
	admin.json("POST", "/api/relations", map[string]any{"fromType": "application", "from": id, "toType": "server", "to": srvID, "type": "runs_on"}, 201)
	admin.json("POST", "/api/relations", map[string]any{"fromType": "application", "from": id, "toType": "server", "to": srvID, "type": "runs_on"}, 409)
	admin.json("POST", "/api/relations", map[string]any{"fromType": "application", "from": id, "toType": "server", "to": "missing", "type": "runs_on"}, 400)
	fs := admin.json("GET", "/api/fs/application/"+id, nil, 200)
	if len(fs["relations"].([]any)) != 1 {
		t.Fatal("relation not listed on fact sheet")
	}
	g := admin.json("GET", "/api/graph?root=application/"+id+"&depth=2", nil, 200)
	if len(g["nodes"].([]any)) < 3 || len(g["edges"].([]any)) < 2 {
		t.Fatalf("graph too small: %v", g)
	}
	whole := admin.json("GET", "/api/graph", nil, 200)
	if len(whole["edges"].([]any)) < 20 {
		t.Fatal("whole-estate graph missing edges")
	}

	// Naming convention.
	envs := admin.json("GET", "/api/fs/environment?f.code=prd", nil, 200)
	envID := envs["items"].([]any)[0].(map[string]any)["id"].(string)
	n := admin.json("POST", "/api/naming/suggest", map[string]any{"environmentId": envID, "app": "EPR", "role": "app"}, 200)
	if n["hostname"] != "epr-prd-app02" || n["fqdn"] != "epr-prd-app02.prod.example.org" {
		t.Fatalf("naming: %v", n)
	}

	// Findings include the seeded problems.
	code, body := admin.do("GET", "/api/findings", nil)
	if code != 200 || !strings.Contains(string(body), "licence-over-deployed") || !strings.Contains(string(body), "dns-unknown-target") {
		t.Fatalf("findings: %d %s", code, body)
	}

	// Exports.
	code, body = admin.do("GET", "/api/export/servicenow", nil)
	if code != 200 {
		t.Fatalf("servicenow export %d", code)
	}
	zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range zr.File {
		names[f.Name] = true
	}
	for _, want := range []string{"cmdb_ci_business_app.csv", "cmdb_ci_server.csv", "cmdb_rel_ci.csv", "README.txt"} {
		if !names[want] {
			t.Fatalf("servicenow zip missing %s: %v", want, names)
		}
	}
	code, body = admin.do("GET", "/api/export/csv/application", nil)
	if code != 200 || !strings.Contains(string(body), "Rostering") {
		t.Fatalf("csv export %d", code)
	}
	code, bundle := admin.do("GET", "/api/export/json", nil)
	if code != 200 {
		t.Fatal("json export")
	}
	code, body = admin.do("GET", "/api/export/graphml", nil)
	if code != 200 || !strings.Contains(string(body), "<graphml") {
		t.Fatal("graphml export")
	}

	// Import the bundle into a fresh instance and check relations survive.
	ts2, _ := newServer(t)
	admin2 := setupAdmin(t, ts2)
	res := admin2.json("POST", "/api/import", map[string]any{"format": "json", "content": string(bundle), "mode": "upsert"}, 200)
	if res["relations"].(float64) < 1 {
		t.Fatalf("import relations: %v", res)
	}
	// CSV import with formula guard and type coercion.
	res = admin.json("POST", "/api/import", map[string]any{"format": "csv", "type": "licence",
		"content": "name,entitlement,deployed,vendor\nOffice,100,120,'=Vendor\n"}, 200)
	if res["created"].(float64) != 1 {
		t.Fatalf("csv import: %v", res)
	}

	// Delete removes relations too.
	del := admin.json("DELETE", "/api/fs/application/"+id, nil, 200)
	if del["relationsRemoved"].(float64) != 1 {
		t.Fatal("relations not removed with fact sheet")
	}

	// Audit log recorded changes without values.
	audit := admin.json("GET", "/api/audit?collection=application", nil, 200)
	if audit["total"].(float64) < 3 {
		t.Fatal("audit missing")
	}
	if strings.Contains(string(mustJSON(audit)), "anything") {
		t.Fatal("audit log must not contain field values")
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func TestPermissionsAndSecurity(t *testing.T) {
	ts, _ := newServer(t)
	admin := setupAdmin(t, ts)

	// CSRF: a signed-in request without the token is refused.
	saved := admin.csrf
	admin.csrf = ""
	admin.json("POST", "/api/fs/application", map[string]any{"data": map[string]any{"name": "x"}}, 403)
	admin.csrf = saved

	// Cross-origin requests are refused.
	req, _ := http.NewRequest("POST", ts.URL+"/api/auth/login", strings.NewReader(`{"email":"a@b.c","password":"x"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://evil.example")
	resp, _ := admin.hc.Do(req)
	if resp.StatusCode != 403 {
		t.Fatalf("cross-origin login: %d", resp.StatusCode)
	}

	// Weak passwords are refused.
	admin.json("POST", "/api/users", map[string]any{"email": "v@example.org", "roles": []string{"viewer"}, "password": "short"}, 400)

	// A viewer can read but not write, export or manage users.
	admin.json("POST", "/api/users", map[string]any{"email": "viewer@example.org", "displayName": "Vee", "roles": []string{"viewer"}, "password": "viewer password 123"}, 201)
	viewer := newClient(t, ts)
	viewer.json("POST", "/api/auth/login", map[string]any{"email": "viewer@example.org", "password": "viewer password 123"}, 200)
	viewer.refreshCSRF()
	viewer.json("GET", "/api/fs/application", nil, 200)
	viewer.json("POST", "/api/fs/application", map[string]any{"data": map[string]any{"name": "x"}}, 403)
	viewer.json("GET", "/api/export/json", nil, 403)
	viewer.json("GET", "/api/users", nil, 403)
	viewer.json("GET", "/api/audit", nil, 403)

	// Password hashes never leave the server.
	code, body := admin.do("GET", "/api/users", nil)
	if code != 200 || strings.Contains(string(body), "pbkdf2") || strings.Contains(string(body), "passwordHash") {
		t.Fatal("user list leaked password hashes")
	}

	// Disabling a user ends their sessions immediately.
	users := []map[string]any{}
	_ = json.Unmarshal(body, &users)
	var vid, aid string
	for _, u := range users {
		if u["email"] == "viewer@example.org" {
			vid = u["id"].(string)
		} else {
			aid = u["id"].(string)
		}
	}
	admin.json("PUT", "/api/users/"+vid, map[string]any{"status": "disabled"}, 200)
	viewer.json("GET", "/api/fs/application", nil, 401)
	viewer.json("POST", "/api/auth/login", map[string]any{"email": "viewer@example.org", "password": "viewer password 123"}, 401)

	// The last administrator cannot be demoted, disabled or deleted.
	admin.json("PUT", "/api/users/"+aid, map[string]any{"roles": []string{"viewer"}}, 400)
	admin.json("PUT", "/api/users/"+aid, map[string]any{"status": "disabled"}, 400)
	admin.json("DELETE", "/api/users/"+aid, nil, 400)

	// Session cookie flags.
	c := newClient(t, ts)
	req, _ = http.NewRequest("POST", ts.URL+"/api/auth/login", strings.NewReader(`{"email":"admin@example.org","password":"correct horse battery"}`))
	req.Header.Set("Content-Type", "application/json")
	resp, _ = c.hc.Do(req)
	if resp.StatusCode != 200 {
		t.Fatalf("login for cookie check: %d", resp.StatusCode)
	}
	sc := resp.Header.Get("Set-Cookie")
	for _, flag := range []string{"HttpOnly", "Secure", "SameSite=Strict"} {
		if !strings.Contains(sc, flag) {
			t.Fatalf("session cookie missing %s: %s", flag, sc)
		}
	}

	// Wrong password gives a generic message, and brute force is rate limited.
	bad := newClient(t, ts)
	for i := 0; i < 10; i++ {
		bad.json("POST", "/api/auth/login", map[string]any{"email": "admin@example.org", "password": "wrong password!!"}, 401)
	}
	bad.json("POST", "/api/auth/login", map[string]any{"email": "admin@example.org", "password": "correct horse battery"}, 429)

	// Custom role with chosen permissions.
	admin.json("PUT", "/api/roles/dns_admin", map[string]any{"name": "DNS admin", "permissions": []string{"inventory:read", "inventory:write"}}, 200)
	admin.json("PUT", "/api/roles/bad", map[string]any{"name": "Bad", "permissions": []string{"root:everything"}}, 400)
	admin.json("PUT", "/api/roles/admin", map[string]any{"name": "Administrator", "permissions": []string{"inventory:read"}}, 400)

	// Security headers.
	resp, _ = admin.hc.Get(ts.URL + "/api/health")
	for _, h := range []string{"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options"} {
		if resp.Header.Get(h) == "" {
			t.Fatalf("missing header %s", h)
		}
	}
	// HSTS only with a real certificate (TLSMode files, or a proxy with an
	// https address): never with a self-signed one.
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})
	for _, c := range []struct {
		mode config.TLSMode
		url  string
		want bool
	}{
		{config.TLSSelfSigned, "https://localhost:8443", false},
		{config.TLSFiles, "https://taisclann.example.org", true},
		{config.TLSProxy, "https://taisclann.example.org", true},
		{config.TLSProxy, "http://10.0.0.5:8080", false},
	} {
		s := &Server{Cfg: config.Config{TLSMode: c.mode, PublicURL: c.url}}
		rec := httptest.NewRecorder()
		withSecurityHeaders(ok, s.wantHSTS()).ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
		if got := rec.Header().Get("Strict-Transport-Security") != ""; got != c.want {
			t.Errorf("HSTS with %s at %s: got %v, want %v", c.mode, c.url, got, c.want)
		}
	}

	// SCIM needs its own token: a session cookie is not enough.
	resp, _ = admin.hc.Get(ts.URL + "/scim/v2/Users")
	if resp.StatusCode != 401 {
		t.Fatalf("scim: %d", resp.StatusCode)
	}
}

func TestSetupToken(t *testing.T) {
	// Setup token enforced when configured.
	cfg := config.Config{PublicURL: "https://example.test", SessionTTL: time.Hour, SessionIdle: time.Hour, SetupToken: "s3cret-token"}
	srv := New(cfg, store.NewMemory())
	ts := httptest.NewTLSServer(srv.Handler())
	defer ts.Close()
	c := newClient(t, ts)
	body := map[string]any{"organisationName": "T", "email": "a@example.org", "password": "correct horse battery"}
	c.json("POST", "/api/setup", body, 403)
	body["setupToken"] = "wrong"
	c.json("POST", "/api/setup", body, 403)
	body["setupToken"] = "s3cret-token"
	c.json("POST", "/api/setup", body, 201)
}

func TestMigrationAddsOrganisation(t *testing.T) {
	ctx := context.Background()
	st := store.NewMemory()
	srv := New(config.Config{PublicURL: "https://example.test", SessionTTL: time.Hour, SessionIdle: time.Hour}, st)
	// Simulate an instance set up before the organisation type existed.
	if _, err := st.Create(ctx, model.CollSettings, "global", map[string]any{"organisationName": "Old"}, "setup"); err != nil {
		t.Fatal(err)
	}
	if err := srv.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get(ctx, model.CollFactSheetTypes, "organisation"); err != nil {
		t.Fatal("organisation type not added")
	}
	if _, err := st.Get(ctx, model.CollRelationTypes, "used_by"); err != nil {
		t.Fatal("used_by relation not added")
	}
	// An administrator's later edit is not overwritten by running again.
	d, _ := st.Get(ctx, model.CollFactSheetTypes, "organisation")
	d.Data["label"] = "Department"
	_, _ = st.Update(ctx, model.CollFactSheetTypes, "organisation", d.Data, 0, "admin")
	_ = srv.Migrate(ctx)
	d, _ = st.Get(ctx, model.CollFactSheetTypes, "organisation")
	if d.Data["label"] != "Department" {
		t.Fatal("migration overwrote an edit")
	}
	// Running on a fresh, not-yet-set-up store does nothing.
	fresh := New(config.Config{}, store.NewMemory())
	if err := fresh.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestReports(t *testing.T) {
	ts, _ := newServer(t)
	c := setupAdmin(t, ts)

	// Capability map: three L1 capabilities, with applications rolled up from L2.
	code, body := c.do("GET", "/api/reports/capabilities", nil)
	var caps []map[string]any
	_ = json.Unmarshal(body, &caps)
	if code != 200 || len(caps) != 3 {
		t.Fatalf("capabilities: %d %s", code, body)
	}
	for _, cp := range caps {
		if cp["name"] == "Patient care" && cp["appCount"].(float64) != 3 {
			t.Fatalf("Patient care should roll up 3 applications: %v", cp["appCount"])
		}
	}

	// Matrix: rollup gives the trust inherited usage.
	m := c.json("GET", "/api/reports/app-org?rollup=true", nil, 200)
	inherited := 0
	for _, x := range m["cells"].([]any) {
		if x.(map[string]any)["inherited"] == true {
			inherited++
		}
	}
	if len(m["orgs"].([]any)) != 4 || inherited == 0 {
		t.Fatalf("matrix: %d orgs, %d inherited", len(m["orgs"].([]any)), inherited)
	}
	m = c.json("GET", "/api/reports/app-org?kind=Business+unit", nil, 200)
	if len(m["orgs"].([]any)) != 3 {
		t.Fatal("kind filter")
	}

	// Roadmap and lifecycle status derived from dates.
	rm := c.json("GET", "/api/reports/roadmap?types=application,server", nil, 200)
	if len(rm["items"].([]any)) < 8 {
		t.Fatalf("roadmap items: %d", len(rm["items"].([]any)))
	}
	c.json("GET", "/api/reports/roadmap?types=_user", nil, 400)
	c.json("GET", "/api/reports/roadmap?from=2030-01-01&to=2020-01-01", nil, 400)
	pay := c.json("GET", "/api/fs/application?f.name=Payroll", nil, 200)
	if pay["items"].([]any)[0].(map[string]any)["data"].(map[string]any)["lifecycle"] != "Phase out" {
		t.Fatal("lifecycle status not derived from dates")
	}
	// Editing dates updates the status.
	srvs := c.json("GET", "/api/fs/server?f.name=int-prd-app01", nil, 200)
	doc := srvs["items"].([]any)[0].(map[string]any)
	data := doc["data"].(map[string]any)
	data["lifecycleEndOfLife"] = "2000-01-01"
	data["lifecycleActive"] = "1999-01-01"
	data["lifecyclePhaseOut"] = "1999-06-01"
	upd := c.json("PUT", "/api/fs/server/"+doc["id"].(string), map[string]any{"data": data, "version": doc["version"]}, 200)
	if upd["data"].(map[string]any)["lifecycle"] != "End of life" {
		t.Fatalf("status after edit: %v", upd["data"].(map[string]any)["lifecycle"])
	}

	// Technology risk: applications depending on end-of-life technology appear.
	tr := c.json("GET", "/api/reports/tech-risk", nil, 200)
	periods := tr["periods"].([]any)
	if len(periods) < 16 {
		t.Fatalf("periods: %d", len(periods))
	}
	last := periods[len(periods)-1].(map[string]any)
	if last["atRisk"].(float64) < 1 || len(tr["risks"].([]any)) < 1 {
		t.Fatalf("tech risk: %v", last)
	}

	// Reports need sign-in.
	newClient(t, ts).json("GET", "/api/reports/capabilities", nil, 401)
}
