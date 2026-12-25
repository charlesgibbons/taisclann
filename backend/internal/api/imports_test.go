package api

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The import wizard's calls, end to end: read an Excel workbook, suggest a
// mapping, preview it against the register, save it as a connection whose
// run fills the review queue, and recognise the columns next time.
func TestImportWizard(t *testing.T) {
	ts, _ := newServer(t)
	admin := setupAdmin(t, ts)
	b, err := os.ReadFile("../sheets/testdata/register.xlsx")
	if err != nil {
		t.Fatal(err)
	}
	file := map[string]any{"fileName": "register.xlsx", "content": "base64:" + base64.StdEncoding.EncodeToString(b)}
	with := func(extra map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range file {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}

	ins := admin.json("POST", "/api/imports/inspect", file, 200)
	sheets := ins["sheets"].([]any)
	first := sheets[0].(map[string]any)
	if ins["format"] != "xlsx" || len(sheets) != 2 || first["name"] != "Applications" || first["headerRow"] != 3.0 {
		t.Fatalf("inspect: %v", ins)
	}

	cols := admin.json("POST", "/api/imports/columns", with(map[string]any{"sheet": "Applications", "headerRow": 3, "type": "application"}), 200)
	if cols["key"] != "App ID" || cols["rowCount"] != 3.0 {
		t.Fatalf("key %v rows %v", cols["key"], cols["rowCount"])
	}
	sugg := map[string]map[string]any{}
	var planCols []any
	for _, c := range cols["columns"].([]any) {
		p := c.(map[string]any)
		s := p["suggestion"].(map[string]any)
		sugg[p["column"].(string)] = s
		planCols = append(planCols, s)
	}
	expect := func(col, target, field string) {
		t.Helper()
		s := sugg[col]
		if s["target"] != target || (field != "" && s["field"] != field && s["toType"] != field) {
			t.Errorf("%s: %v", col, s)
		}
	}
	expect("Application", "field", "name")
	expect("App Owner", "field", "businessOwner")
	expect("Criticality", "field", "criticality")
	expect("Servers", "relation", "server")
	expect("Go-live", "new", "goLive")
	expect("Cloud?", "new", "cloud")
	expect("App ID", "new", "appId")
	if sugg["Go-live"]["fieldType"] != "date" || sugg["Cloud?"]["kind"] != "bool" || sugg["Servers"]["split"] != ";" {
		t.Errorf("kinds: %v / %v / %v", sugg["Go-live"], sugg["Cloud?"], sugg["Servers"])
	}
	if vals, _ := sugg["Criticality"]["values"].(map[string]any); vals["High"] == nil || vals["low"] == nil {
		t.Errorf("criticality values: %v", sugg["Criticality"])
	}

	// The sample data already has Payroll and the Electronic Patient Record.
	plan := map[string]any{"type": "application", "sheet": "Applications", "headerRow": 3, "key": "App ID", "match": []any{"App ID"}, "columns": planCols}
	prev := admin.json("POST", "/api/imports/preview", with(map[string]any{"plan": plan}), 200)
	counts := prev["counts"].(map[string]any)
	if counts["create"] != 1.0 || counts["update"] != 2.0 {
		t.Fatalf("counts %v; sample %v", counts, prev["sample"])
	}
	var payroll map[string]any
	for _, r := range prev["sample"].([]any) {
		if r.(map[string]any)["name"] == "Payroll" {
			payroll = r.(map[string]any)
		}
	}
	if payroll == nil || payroll["existing"] == nil || !strings.Contains(strings.Join(toStrings(payroll["changes"]), ","), "appId") {
		t.Fatalf("payroll: %v", payroll)
	}
	rel := prev["related"].([]any)[0].(map[string]any)
	if rel["type"] != "server" || rel["total"] != 3.0 {
		t.Fatalf("related: %v", rel)
	}
	probs, _ := json.Marshal(prev["problems"])
	if !strings.Contains(string(probs), "not known") || !strings.Contains(string(probs), "can't read this as a date") {
		t.Fatalf("problems: %s", probs)
	}

	// Saving: the wizard adds the new fields, then a connection with the plan.
	mm := admin.json("GET", "/api/metamodel", nil, 200)
	for _, tt := range mm["types"].([]any) {
		ty := tt.(map[string]any)
		if ty["key"] != "application" {
			continue
		}
		fields := ty["fields"].([]any)
		for _, c := range planCols {
			if s := c.(map[string]any); s["target"] == "new" {
				fields = append(fields, map[string]any{"key": s["field"], "label": s["label"], "type": s["fieldType"], "options": s["options"]})
			}
		}
		ty["fields"] = fields
		admin.json("PUT", "/api/metamodel/types/application", ty, 200)
	}
	admin.json("POST", "/api/connections", map[string]any{"name": "app-register", "displayName": "Application register (import)", "adapter": "file",
		"managed": "server", "run": true, "config": map[string]any{"source": "upload", "fileName": "register.xlsx", "content": file["content"], "importPlan": plan}}, 201)
	waitUntil(t, "the import run", func() bool {
		return admin.json("GET", "/api/connections/app-register", nil, 200)["lastRunStatus"] != nil
	})
	if c := admin.json("GET", "/api/connections/app-register", nil, 200); c["lastRunStatus"] != "ok" {
		t.Fatalf("run: %v", c)
	}
	var pending []map[string]any
	_, raw := admin.do("GET", "/api/discovery/items?view=pending&source=app-register", nil)
	_ = json.Unmarshal(raw, &pending)
	names := map[string]map[string]any{}
	for _, p := range pending {
		names[p["name"].(string)] = p
	}
	if names["Electronic Patient Record"] == nil || names["srv-epr-01"] == nil {
		t.Fatalf("pending: %s", raw)
	}

	// Next month's file: its columns are recognised.
	ins = admin.json("POST", "/api/imports/inspect", file, 200)
	tpls, _ := ins["templates"].([]any)
	if len(tpls) != 1 || tpls[0].(map[string]any)["name"] != "app-register" {
		t.Fatalf("templates: %v", ins["templates"])
	}
	// And reusing its plan suggests the same mapping.
	cols = admin.json("POST", "/api/imports/columns", with(map[string]any{"sheet": "Applications", "headerRow": 3, "type": "application", "plan": plan}), 200)
	for _, c := range cols["columns"].([]any) {
		if p := c.(map[string]any); p["column"] == "App ID" && p["why"] != "as in the earlier import" {
			t.Fatalf("reuse: %v", p)
		}
	}

	// Files it can't read say so.
	admin.json("POST", "/api/imports/inspect", map[string]any{"fileName": "old.xls", "content": "x"}, 400)
	admin.json("POST", "/api/imports/inspect", map[string]any{"fileName": "a.csv", "content": ""}, 400)
}

func toStrings(v any) []string {
	var out []string
	l, _ := v.([]any)
	for _, x := range l {
		out = append(out, x.(string))
	}
	return out
}
