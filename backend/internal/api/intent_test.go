package api

import (
	"testing"
)

// TestRedundancy: an application that needs one of two servers is at risk,
// not affected, when one fails; with one server left in the group, losing
// it affects the application again.
func TestRedundancy(t *testing.T) {
	ts, _ := newServer(t)
	c := setupAdmin(t, ts)
	mk := func(typ, name string, extra map[string]any) string {
		data := map[string]any{"name": name}
		for k, v := range extra {
			data[k] = v
		}
		return c.json("POST", "/api/fs/"+typ, map[string]any{"data": data}, 201)["id"].(string)
	}
	app := mk("application", "Redundant portal", map[string]any{"criticality": "C1 Mission critical"})
	web1 := mk("server", "portal-web-01", nil)
	web2 := mk("server", "portal-web-02", nil)
	db := mk("server", "portal-db-01", nil)
	rel := func(to, group string) string {
		return c.json("POST", "/api/relations", map[string]any{"fromType": "application", "from": app, "toType": "server", "to": to, "type": "runs_on", "redundancyGroup": group}, 201)["id"].(string)
	}
	r1 := rel(web1, "web")
	rel(web2, "web")
	rel(db, "")

	impact := func(id string) map[string]any {
		return c.json("GET", "/api/intent/server/"+id, nil, 200)["impact"].(map[string]any)
	}
	im := impact(web1)
	if len(im["applications"].([]any)) != 0 || len(im["atRisk"].([]any)) != 1 || im["atRisk"].([]any)[0].(map[string]any)["id"] != app {
		t.Fatalf("one web server: %v", im)
	}
	if im["stake"].(float64) != 1 {
		t.Fatalf("stake with nothing stopped: %v", im["stake"])
	}
	if im := impact(db); len(im["applications"].([]any)) != 1 || im["stake"].(float64) < 8 {
		t.Fatalf("the database server: %v", im)
	}
	deps := c.json("GET", "/api/intent/application/"+app, nil, 200)["dependencies"].(map[string]any)
	oneOf := deps["oneOf"].([]any)
	if len(oneOf) != 1 || len(oneOf[0].(map[string]any)["members"].([]any)) != 2 || oneOf[0].(map[string]any)["group"] != "web" {
		t.Fatalf("oneOf: %v", deps["oneOf"])
	}
	// Taking web-01 out of the group leaves web-02 alone in it: no spare.
	c.json("PUT", "/api/relations/"+r1, map[string]any{"redundancyGroup": ""}, 200)
	if im := impact(web2); len(im["applications"].([]any)) != 1 {
		t.Fatalf("a group of one is no redundancy: %v", im)
	}
	// Only relations that say what a record needs can be redundant.
	org := mk("organisation", "Radiology", nil)
	c.json("POST", "/api/relations", map[string]any{"fromType": "application", "from": app, "toType": "organisation", "to": org, "type": "used_by", "redundancyGroup": "x"}, 400)
}
