package api

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
)

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// An uploaded spreadsheet, run by Taisclann itself, through review into an
// application profile with functions, owner and usage.
func TestUploadedFileConnection(t *testing.T) {
	ts, _ := newServer(t)
	admin := setupAdmin(t, ts)
	csv := "App ID,Application,Supplier,Last patched,Active users,Departments\n" +
		"A1,Payroll,Acme Ltd,05/11/2026,120,Finance;HR\n" +
		"A2,Rota Planner,Rota Co,01/10/2026,45,Estates\n"
	mapping := `items:
  - type: application
    key: "{App ID}"
    match: [name]
    fields:
      name: "{Application}"
      vendor: "{Supplier}"
      lastPatched: "{Last patched|date}"
      activeUsers: "{Active users|number}"
    relations:
      - {type: used_by, toType: organisation, toKey: "{Departments}", split: ";"}
  - type: organisation
    key: "{Departments}"
    when: Departments
    fields: {name: "{Departments}", kind: Business unit}
complete: false`
	// The organisation rule makes one record per row's whole Departments
	// value, so map departments from a second sheet in real use; here the
	// relation targets that exist are enough.
	cfg := map[string]any{"source": "upload", "fileName": "apps.csv", "content": csv, "mapping": mapping}

	// A test runs in Taisclann and returns a preview.
	test := admin.json("POST", "/api/connection-tests", map[string]any{"adapter": "file", "connection": "apps", "managed": "server", "config": cfg}, 200)
	if test["status"] != "done" || len(test["preview"].([]any)) != 4 {
		t.Fatalf("test: %v", test)
	}
	// Collector-only adapters cannot run in Taisclann.
	admin.json("POST", "/api/connection-tests", map[string]any{"adapter": "rest", "connection": "x", "managed": "server", "config": map[string]any{}}, 400)

	admin.json("POST", "/api/connections", map[string]any{"name": "apps", "displayName": "Applications register", "adapter": "file",
		"managed": "server", "config": cfg, "run": true}, 201)
	waitUntil(t, "the run", func() bool {
		return admin.json("GET", "/api/connections/apps", nil, 200)["lastRunStatus"] == "ok"
	})
	view := admin.json("GET", "/api/connections/apps", nil, 200)
	if c := view["config"].(map[string]any); c["content"] != nil || c["contentBytes"] == nil {
		t.Fatalf("the connection view should not return the file: %v", c)
	}

	var pending []map[string]any
	_, raw := admin.do("GET", "/api/discovery/items?view=pending&source=apps", nil)
	_ = json.Unmarshal(raw, &pending)
	byName := map[string]map[string]any{}
	for _, p := range pending {
		byName[p["name"].(string)] = p
	}
	payroll := byName["Payroll"]
	if payroll == nil {
		t.Fatalf("pending: %s", raw)
	}

	// Review the discovered application as a fact sheet.
	prof := admin.json("GET", "/api/discovery/items/"+payroll["id"].(string)+"/profile", nil, 200)
	if prof["patching"].(map[string]any)["lastPatched"] != "2026-11-05" || prof["usage"].(map[string]any)["activeUsers"] != 120.0 {
		t.Fatalf("profile: %v", prof)
	}

	// Approve it with an owner, a capability and a criticality.
	caps := admin.json("GET", "/api/fs/business_capability?limit=1", nil, 200)["items"].([]any)
	orgs := admin.json("GET", "/api/fs/organisation?limit=1", nil, 200)["items"].([]any)
	capID, orgID := caps[0].(map[string]any)["id"].(string), orgs[0].(map[string]any)["id"].(string)
	admin.json("POST", "/api/discovery/items/"+payroll["id"].(string)+"/approve", map[string]any{
		"action": "create", "fields": map[string]any{"criticality": "C2 Important"},
		"relations": []any{map[string]any{"type": "supports_capability", "toType": "business_capability", "toId": capID},
			map[string]any{"type": "owned_by", "toType": "organisation", "toId": orgID}}}, 200)
	rec := admin.json("GET", "/api/discovery/items/"+payroll["id"].(string), nil, 200)
	fsID := rec["factSheetId"].(string)
	fp := admin.json("GET", "/api/fs/application/"+fsID+"/profile", nil, 200)
	if len(fp["functions"].([]any)) != 1 || len(fp["owners"].([]any)) != 1 || fp["summary"].(map[string]any)["criticality"] != "C2 Important" {
		t.Fatalf("fact sheet profile: %v", fp)
	}
	if fp["provenance"].(map[string]any)["criticality"].(map[string]any)["kind"] != "manual" ||
		fp["provenance"].(map[string]any)["vendor"].(map[string]any)["kind"] != "discovered" {
		t.Fatalf("provenance: %v", fp["provenance"])
	}
	// Bad extras are refused before anything changes.
	admin.json("POST", "/api/discovery/items/"+byName["Rota Planner"]["id"].(string)+"/approve", map[string]any{
		"relations": []any{map[string]any{"type": "nope", "toType": "organisation", "toId": orgID}}}, 400)

	// Deleting the connection keeps approved fact sheets, drops the queue.
	admin.json("DELETE", "/api/connections/apps", nil, 204)
	admin.json("GET", "/api/fs/application/"+fsID, nil, 200)
	_, raw = admin.do("GET", "/api/discovery/items?view=pending&source=apps", nil)
	if strings.TrimSpace(string(raw)) != "[]" {
		t.Fatalf("queue not cleared: %s", raw)
	}
}

// A run that suddenly sees far fewer items flags nothing as missing.
func TestBrokenRunGuard(t *testing.T) {
	ts, _ := newServer(t)
	admin := setupAdmin(t, ts)
	items := func(n int) []any {
		out := []any{}
		for i := 0; i < n; i++ {
			out = append(out, map[string]any{"type": "server", "key": fmt.Sprint(i), "data": map[string]any{"name": fmt.Sprintf("srv-%02d", i)}})
		}
		return out
	}
	send := func(run string, n int) map[string]any {
		return admin.json("POST", "/api/ingest/vcenter", map[string]any{"runId": run, "items": items(n), "complete": true, "types": []string{"server"}}, 200)
	}
	send("r1", 20)
	var pending []map[string]any
	_, raw := admin.do("GET", "/api/discovery/items?view=pending&source=vcenter", nil)
	_ = json.Unmarshal(raw, &pending)
	ids := []string{}
	for _, p := range pending {
		ids = append(ids, p["id"].(string))
	}
	admin.json("POST", "/api/discovery/bulk", map[string]any{"ids": ids, "action": "approve"}, 200)

	// 5 of 20: suspect, nothing flagged.
	if r := send("r2", 5); r["missing"] != 0.0 {
		t.Fatalf("broken run flagged items: %v", r)
	}
	conn := admin.json("GET", "/api/connections/vcenter", nil, 200)
	if conn["lastRunStatus"] != "suspect" {
		t.Fatalf("status: %v", conn["lastRunStatus"])
	}
	runs := conn["runs"].([]any)
	if w, _ := runs[0].(map[string]any)["warnings"].([]any); len(w) == 0 {
		t.Fatalf("no warning recorded: %v", runs[0])
	}
	// 18 of 20: normal, two flagged.
	if r := send("r3", 18); r["missing"] != 2.0 {
		t.Fatalf("normal run: %v", r)
	}
	// Small estates too: 8 servers dropping to 3 is suspect, 8 to 6 is not.
	small := func(run string, n int) map[string]any {
		out := []any{}
		for i := 0; i < n; i++ {
			out = append(out, map[string]any{"type": "server", "key": fmt.Sprint(i), "data": map[string]any{"name": fmt.Sprintf("small-%02d", i)}})
		}
		return admin.json("POST", "/api/ingest/small", map[string]any{"runId": run, "items": out, "complete": true, "types": []string{"server"}}, 200)
	}
	small("s1", 8)
	_, raw = admin.do("GET", "/api/discovery/items?view=pending&source=small", nil)
	pending = nil
	_ = json.Unmarshal(raw, &pending)
	ids = nil
	for _, p := range pending {
		ids = append(ids, p["id"].(string))
	}
	admin.json("POST", "/api/discovery/bulk", map[string]any{"ids": ids, "action": "approve"}, 200)
	if r := small("s2", 3); r["missing"] != 0.0 {
		t.Fatalf("8 to 3 should be suspect: %v", r)
	}
	if r := small("s3", 6); r["missing"] != 2.0 {
		t.Fatalf("8 to 6 is a normal change: %v", r)
	}
	// One broken type makes the whole run suspect: a database too few to
	// judge on its own is not flagged either.
	mixed := func(run string, servers, dbs int) map[string]any {
		out := []any{}
		for i := 0; i < servers; i++ {
			out = append(out, map[string]any{"type": "server", "key": fmt.Sprint(i), "data": map[string]any{"name": fmt.Sprintf("mixed-%02d", i)}})
		}
		for i := 0; i < dbs; i++ {
			out = append(out, map[string]any{"type": "database", "key": "db" + fmt.Sprint(i), "data": map[string]any{"name": fmt.Sprintf("mixed-db-%d", i)}})
		}
		return admin.json("POST", "/api/ingest/mixed", map[string]any{"runId": run, "items": out, "complete": true, "types": []string{"server", "database"}}, 200)
	}
	mixed("m1", 7, 2)
	_, raw = admin.do("GET", "/api/discovery/items?view=pending&source=mixed", nil)
	pending = nil
	_ = json.Unmarshal(raw, &pending)
	ids = nil
	for _, p := range pending {
		ids = append(ids, p["id"].(string))
	}
	admin.json("POST", "/api/discovery/bulk", map[string]any{"ids": ids, "action": "approve"}, 200)
	if r := mixed("m2", 3, 1); r["missing"] != 0.0 {
		t.Fatalf("a broken run flagged items: %v", r)
	}
	if c := admin.json("GET", "/api/connections/mixed", nil, 200); c["lastRunStatus"] != "suspect" {
		t.Fatalf("status %v", c["lastRunStatus"])
	}
	// The next good run is compared with the last good one, not the broken one.
	if r := mixed("m3", 7, 1); r["missing"] != 1.0 {
		t.Fatalf("after a broken run: %v", r)
	}
	// Manually configured sources cannot have their settings changed here.
	admin.json("PUT", "/api/connections/vcenter", map[string]any{"config": map[string]any{"x": 1}}, 409)
	admin.json("PUT", "/api/connections/vcenter", map[string]any{"autoApprove": map[string]any{"server": "matched"}}, 200)
}

func TestCollectorPermissionsAndJoin(t *testing.T) {
	ts, srv := newServer(t)
	admin := setupAdmin(t, ts)
	srv.TLSPin = "sha256-test"
	viewer := newClient(t, ts)
	admin.json("POST", "/api/users", map[string]any{"email": "v@example.org", "displayName": "V", "password": "correct horse battery", "roles": []string{"viewer"}}, 201)
	viewer.json("POST", "/api/auth/login", map[string]any{"email": "v@example.org", "password": "correct horse battery"}, 200)
	viewer.refreshCSRF()
	viewer.json("POST", "/api/collectors", map[string]any{"name": "x"}, 403)
	viewer.json("GET", "/api/connections", nil, 403)

	c := admin.json("POST", "/api/collectors", map[string]any{"name": "london-dc"}, 201)
	code := c["joinCode"].(string)
	if !strings.HasSuffix(code, ".sha256-test") {
		t.Fatalf("code %s", code)
	}
	// The secret is stored only as a hash.
	d, _ := srv.Store.Get(t.Context(), "_collector", c["collector"].(map[string]any)["id"].(string))
	if strings.Contains(jsonText(d.Data), strings.Split(code, ".")[1]) {
		t.Fatal("join secret stored in plain text")
	}
	if strings.Contains(jsonText(c["collector"]), "joinHash") {
		t.Fatal("join hash returned")
	}
	// Collector endpoints refuse people, and bad sign-ins.
	admin.json("GET", "/api/collector/config", nil, 403)
	anon := newClient(t, ts)
	anon.json("POST", "/api/collector/token", map[string]any{"collectorId": "x", "nonce": "n", "signature": "s"}, 401)
	anon.json("POST", "/api/collector/join", map[string]any{"code": "tcj_nope.nope", "signingKey": "AAAA", "sealingKey": "AAAA"}, 400)
	// Repeated bad join attempts are rate-limited.
	valid := map[string]any{"signingKey": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo", "sealingKey": "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}
	last := 0
	for i := 0; i < 12; i++ {
		valid["code"] = "tcj_" + c["collector"].(map[string]any)["id"].(string) + ".wrong" + fmt.Sprint(i)
		last, _ = anon.do("POST", "/api/collector/join", valid)
	}
	if last != 429 {
		t.Fatalf("join attempts not limited: %d", last)
	}
	// A collector with connections cannot be deleted.
	admin.json("POST", "/api/connections", map[string]any{"name": "steampipe", "adapter": "steampipe", "managed": "agent",
		"collectorId": c["collector"].(map[string]any)["id"], "config": map[string]any{"host": "sp", "presets": []string{"aws_ec2_instance"}}}, 400) // password required
}

func jsonText(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// Approving the same thing from several sources makes one fact sheet.
func TestApprovalAcrossSourcesMakesOneFactSheet(t *testing.T) {
	ts, _ := newServer(t)
	admin := setupAdmin(t, ts)
	for _, src := range []string{"cloud", "assets", "patches"} {
		admin.json("POST", "/api/ingest/"+src, map[string]any{"items": []any{map[string]any{"type": "server", "key": src + "-1",
			"data": map[string]any{"name": "new-prd-web09"}, "match": []any{map[string]any{"field": "name", "value": "new-prd-web09"}}}}}, 200)
	}
	var pending []map[string]any
	_, raw := admin.do("GET", "/api/discovery/items?view=pending", nil)
	_ = json.Unmarshal(raw, &pending)
	ids := []string{}
	for _, p := range pending {
		if p["proposal"] != "create" {
			t.Fatalf("expected create proposals before anything is approved: %v", p)
		}
		ids = append(ids, p["id"].(string))
	}
	admin.json("POST", "/api/discovery/bulk", map[string]any{"ids": ids, "action": "approve"}, 200)
	list := admin.json("GET", "/api/fs/server?q=new-prd-web09", nil, 200)["items"].([]any)
	if len(list) != 1 {
		t.Fatalf("want one fact sheet, got %d", len(list))
	}
}

// Discovery health shows up under Findings, and clears when things recover.
func TestDiscoveryHealthFindings(t *testing.T) {
	ts, srv := newServer(t)
	admin := setupAdmin(t, ts)
	ctx := context.Background()
	rules := func() map[string]string {
		var f []map[string]any
		_, raw := admin.do("GET", "/api/findings", nil)
		if err := json.Unmarshal(raw, &f); err != nil {
			t.Fatalf("findings: %v %s", err, raw)
		}
		out := map[string]string{}
		for _, x := range f {
			if r := x["rule"].(string); strings.HasPrefix(r, "discovery-run") || r == "discovery-overdue" || r == "collector-offline" {
				out[r] = x["docName"].(string)
			}
		}
		return out
	}
	if r := rules(); len(r) != 0 {
		t.Fatalf("no health findings to start with: %v", r)
	}

	// A suspect run, through the real ingest path.
	servers := func(n int) []any {
		out := []any{}
		for i := 0; i < n; i++ {
			out = append(out, map[string]any{"type": "server", "key": fmt.Sprint(i), "data": map[string]any{"name": fmt.Sprintf("h-%02d", i)}})
		}
		return out
	}
	send := func(run string, n int) {
		admin.json("POST", "/api/ingest/inventory", map[string]any{"runId": run, "sourceName": "Inventory", "items": servers(n), "complete": true, "types": []string{"server"}}, 200)
	}
	send("r1", 12)
	send("r2", 3)
	if r := rules(); r["discovery-run-suspect"] != "Inventory" {
		t.Fatalf("suspect run: %v", r)
	}
	send("r3", 12)
	if r := rules(); r["discovery-run-suspect"] != "" {
		t.Fatalf("a good run should clear it: %v", r)
	}

	// A failed run, a connection that has missed its schedule, and the
	// collector that should run it, offline.
	old := time.Now().Add(-72 * time.Hour).UTC().Format(time.RFC3339)
	if _, err := srv.Store.Create(ctx, model.CollCollectors, "c1", map[string]any{"name": "Data centre collector", "status": "active", "lastSeen": old}, "test"); err != nil {
		t.Fatal(err)
	}
	for id, data := range map[string]map[string]any{
		"cmdb":   {"displayName": "CMDB", "adapter": "servicenow", "managed": "agent", "collectorId": "c1", "schedule": "24h", "lastRunAt": old, "lastRunStatus": "ok"},
		"intune": {"displayName": "Intune", "adapter": "intune", "managed": "agent", "collectorId": "c1", "schedule": "24h", "lastRunAt": time.Now().UTC().Format(time.RFC3339), "lastRunStatus": "failed", "lastError": "Graph refused the request"},
	} {
		if _, err := srv.Store.Create(ctx, model.CollSources, id, data, "test"); err != nil {
			t.Fatal(err)
		}
	}
	r := rules()
	if r["discovery-run-failed"] != "Intune" || r["discovery-overdue"] != "CMDB" || r["collector-offline"] != "Data centre collector" {
		t.Fatalf("health findings: %v", r)
	}
	// A disabled connection is not reported, and its collector is not
	// counted as needed.
	for _, id := range []string{"cmdb", "intune"} {
		d, _ := srv.Store.Get(ctx, model.CollSources, id)
		d.Data["enabled"] = false
		if _, err := srv.Store.Update(ctx, model.CollSources, id, d.Data, 0, "test"); err != nil {
			t.Fatal(err)
		}
	}
	if r := rules(); len(r) != 0 {
		t.Fatalf("disabled connections: %v", r)
	}
}

// The set-up journey: a plan from the tools chosen, progress worked out from
// what is really set up.
func TestDiscoveryJourney(t *testing.T) {
	ts, srv := newServer(t)
	admin := setupAdmin(t, ts)
	ctx := context.Background()
	j := admin.json("GET", "/api/discovery/setup", nil, 200)
	for _, st := range j["steps"].([]any) {
		if st.(map[string]any)["done"] != false {
			t.Fatalf("fresh: no step is done: %v", j["steps"])
		}
	}
	admin.json("PUT", "/api/discovery/setup", map[string]any{"tools": []string{"nonsense"}}, 400)
	j = admin.json("PUT", "/api/discovery/setup", map[string]any{"tools": []string{"servicenow", "entra", "aws", "okta"}}, 200)
	var order []string
	for _, x := range j["plan"].([]any) {
		it := x.(map[string]any)
		order = append(order, it["tool"].(string)+":"+it["status"].(string))
	}
	if strings.Join(order, ",") != "entra:todo,okta:todo,aws:todo,servicenow:todo" {
		t.Fatalf("recommended order: %v", order)
	}
	if p := j["plan"].([]any)[2].(map[string]any)["prefill"].(map[string]any)["presets"]; p == nil {
		t.Fatal("AWS should prefill Steampipe's presets")
	}
	step := func(j map[string]any, key string) bool {
		for _, s := range j["steps"].([]any) {
			if m := s.(map[string]any); m["key"] == key {
				return m["done"] == true
			}
		}
		t.Fatalf("no step %s", key)
		return false
	}
	if !step(j, "tools") || step(j, "collectors") || step(j, "connect") {
		t.Fatalf("steps after choosing tools: %v", j["steps"])
	}
	// A connection and an online collector move the journey on.
	now := time.Now().UTC().Format(time.RFC3339)
	_, _ = srv.Store.Create(ctx, model.CollCollectors, "c1", map[string]any{"name": "Cloud", "status": "joined", "lastSeen": now}, "test")
	_, _ = srv.Store.Create(ctx, model.CollSources, "entra", map[string]any{"displayName": "Entra ID", "adapter": "entra", "managed": "agent", "lastRunStatus": "ok"}, "test")
	_, _ = srv.Store.Create(ctx, model.CollSources, "sp", map[string]any{"displayName": "Steampipe", "adapter": "steampipe", "managed": "agent", "lastRunStatus": "failed"}, "test")
	j = admin.json("PUT", "/api/discovery/setup", map[string]any{"tools": []string{"servicenow", "entra", "aws", "okta"}, "skipped": []string{"servicenow", "okta"}}, 200)
	order = nil
	for _, x := range j["plan"].([]any) {
		it := x.(map[string]any)
		order = append(order, it["tool"].(string)+":"+it["status"].(string))
	}
	if strings.Join(order, ",") != "entra:running,okta:skipped,aws:failed,servicenow:skipped" {
		t.Fatalf("statuses: %v", order)
	}
	if !step(j, "collectors") || !step(j, "connect") || step(j, "review") {
		t.Fatalf("steps: %v", j["steps"])
	}
	// Only people who manage collectors change the plan.
	admin.json("POST", "/api/users", map[string]any{"email": "rev@example.org", "displayName": "Reviewer", "password": "reviewer password 1", "roles": []string{"architect"}}, 201)
	rev := newClient(t, ts)
	rev.json("POST", "/api/auth/login", map[string]any{"email": "rev@example.org", "password": "reviewer password 1"}, 200)
	rev.refreshCSRF()
	rev.json("GET", "/api/discovery/setup", nil, 200)
	rev.json("PUT", "/api/discovery/setup", map[string]any{"tools": []string{}}, 403)
}

func TestJourneyToolsHaveAdapters(t *testing.T) {
	for _, tool := range journeyTools {
		if tool.Adapter == "" {
			continue
		}
		if _, ok := adapter.Get(tool.Adapter); !ok {
			t.Errorf("set-up guide tool %s names %q, which is not registered", tool.Key, tool.Adapter)
		}
	}
}
