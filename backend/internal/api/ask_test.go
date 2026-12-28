package api

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestAsk(t *testing.T) {
	ts, _ := newServer(t)
	admin := setupAdmin(t, ts)
	admin.json("POST", "/api/packs/example-acute-trust/install", map[string]any{}, 200)

	meta := admin.json("GET", "/api/ask", nil, 200)
	var names []string
	for _, q := range meta["questions"].([]any) {
		names = append(names, q.(map[string]any)["name"].(string))
	}
	if strings.Join(names, ",") != "impact,depends_on,explain,who_owns,findings,organisation,estate_query" {
		t.Fatalf("questions %v", names)
	}
	rules := meta["findingRules"].([]any)
	if len(rules) == 0 {
		t.Fatal("no finding rules listed")
	}
	var osRule string
	for _, r := range rules {
		m := r.(map[string]any)
		if strings.Contains(strings.ToLower(m["title"].(string)), "operating system") {
			osRule = m["rule"].(string)
		}
	}
	if osRule == "" {
		t.Fatalf("no unsupported operating system rule in %v", rules)
	}

	// The same answers as the MCP tools.
	im := admin.json("POST", "/api/ask/impact", map[string]any{"type": "server", "name": "pacs-prd-db01"}, 200)
	if im["highestCriticality"] != "C1 Business critical" || im["specialCategoryData"] != true {
		t.Fatalf("impact %v", im)
	}
	org := admin.json("POST", "/api/ask/organisation", map[string]any{"name": "Clinical Support Services"}, 200)
	if len(org["openFindings"].([]any)) == 0 {
		t.Fatal("no findings reach Clinical Support Services")
	}

	// Across the estate: C1 applications that depend on a server running
	// Windows Server 2012, and through what.
	q := admin.json("POST", "/api/ask/estate_query", map[string]any{"find": "application", "criticality": []string{"C1"}, "dependsOnType": "server",
		"where": []map[string]any{{"field": "os", "op": "contains", "value": "Windows"}, {"field": "osVersion", "op": "startsWith", "value": "2012"}}}, 200)
	b, _ := json.Marshal(q)
	if !strings.Contains(string(b), `"name":"PACS"`) || !strings.Contains(string(b), "pacs-prd-db01") || strings.Contains(string(b), "epr-prd-app01") || strings.Contains(string(b), "Bed Management\",\"criticality\":\"C2") {
		t.Fatalf("estate query %s", b)
	}
	for _, r := range q["results"].([]any) {
		h := r.(map[string]any)
		if !strings.HasPrefix(h["criticality"].(string), "C1") {
			t.Fatalf("not C1: %v", h)
		}
		// Each answer says through what: a path from a matching server up to it.
		for _, bc := range h["because"].([]any) {
			path := bc.(map[string]any)["path"].([]any)
			first := path[0].(map[string]any)
			if first["type"] != "server" || first["name"] != bc.(map[string]any)["record"].(map[string]any)["name"] || path[len(path)-1].(map[string]any)["name"] != h["name"] {
				t.Fatalf("path %v", path)
			}
		}
	}
	// By finding, within a division.
	q2 := admin.json("POST", "/api/ask/estate_query", map[string]any{"finding": osRule, "organisation": "Clinical Support Services"}, 200)
	if q2["total"].(float64) == 0 {
		t.Fatalf("by finding: %v", q2)
	}
	// Nothing to depend on, or a bad pattern: explained.
	admin.json("POST", "/api/ask/estate_query", map[string]any{"find": "application"}, 422)
	admin.json("POST", "/api/ask/estate_query", map[string]any{"dependsOnType": "server", "where": []map[string]any{{"field": "os", "op": "matches", "value": "("}}}, 422)
	// Suggesting changes is not a question.
	admin.json("POST", "/api/ask/propose", map[string]any{"type": "server", "name": "x", "reason": "y"}, 404)
}

func TestAskPermissions(t *testing.T) {
	ts, _ := newServer(t)
	admin := setupAdmin(t, ts)
	admin.json("POST", "/api/packs/example-acute-trust/install", map[string]any{}, 200)
	// A role that can read the register but not findings.
	admin.json("PUT", "/api/roles/register_reader", map[string]any{"name": "Register reader", "permissions": []string{"inventory:read"}}, 200)
	admin.json("POST", "/api/users", map[string]any{"email": "reader@example.org", "displayName": "Reader", "password": "reader password 123", "roles": []string{"register_reader"}}, 201)
	reader := newClient(t, ts)
	reader.json("POST", "/api/auth/login", map[string]any{"email": "reader@example.org", "password": "reader password 123"}, 200)
	reader.refreshCSRF()
	meta := reader.json("GET", "/api/ask", nil, 200)
	for _, q := range meta["questions"].([]any) {
		if q.(map[string]any)["name"] == "findings" {
			t.Fatal("findings offered without findings:read")
		}
	}
	if len(meta["findingRules"].([]any)) != 0 {
		t.Fatal("finding rules shown without findings:read")
	}
	reader.json("POST", "/api/ask/findings", map[string]any{}, 404)
	org := reader.json("POST", "/api/ask/organisation", map[string]any{"name": "Clinical Support Services"}, 200)
	if len(org["openFindings"].([]any)) != 0 {
		t.Fatal("organisation answer showed findings without findings:read")
	}
	reader.json("POST", "/api/ask/estate_query", map[string]any{"finding": "os-unsupported"}, 422)
}
