package api

import (
	"context"
	"encoding/json"
	"net/url"
	"slices"
	"testing"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
)

func findByName(t *testing.T, c *client, typ, name string) map[string]any {
	t.Helper()
	res := c.json("GET", "/api/fs/"+typ+"?limit=500&q="+url.QueryEscape(name), nil, 200)
	items, _ := res["items"].([]any)
	for _, it := range items {
		d := it.(map[string]any)
		if d["data"].(map[string]any)["name"] == name {
			return d
		}
	}
	return nil
}

func metaFields(t *testing.T, c *client, typ string) map[string]map[string]any {
	t.Helper()
	mm := c.json("GET", "/api/metamodel", nil, 200)
	out := map[string]map[string]any{}
	for _, ty := range mm["types"].([]any) {
		m := ty.(map[string]any)
		if m["key"] != typ {
			continue
		}
		for _, f := range m["fields"].([]any) {
			fm := f.(map[string]any)
			out[fm["key"].(string)] = fm
		}
	}
	return out
}

func TestStarterPacks(t *testing.T) {
	ts, srv := newServer(t)
	c := setupAdmin(t, ts) // with the sample estate, so some names clash

	_, body := c.do("GET", "/api/packs", nil)
	var list []map[string]any
	if err := json.Unmarshal(body, &list); err != nil || len(list) != 2 {
		t.Fatalf("packs: %s", body)
	}
	for _, p := range list {
		if p["installed"] != nil {
			t.Fatalf("%v installed already", p["key"])
		}
	}

	pre := c.json("GET", "/api/packs/example-acute-trust", nil, 200)
	clashes := map[string]bool{}
	for _, x := range pre["clashes"].([]any) {
		m := x.(map[string]any)
		clashes[m["type"].(string)+"|"+m["name"].(string)] = true
	}
	for _, want := range []string{"organisation|Example NHS Trust", "organisation|Clinical Services", "environment|Production", "server|epr-prd-app01"} {
		if !clashes[want] {
			t.Errorf("preview should list %s as already here: %v", want, clashes)
		}
	}
	if add := pre["fieldsToAdd"].(map[string]any); add["application"] == nil {
		t.Errorf("fields to add: %v", add)
	}

	// Install.
	res := c.json("POST", "/api/packs/example-acute-trust/install", map[string]any{}, 200)
	if res["records"].(float64) < 100 || res["matched"].(float64) < 4 || res["relations"].(float64) < 150 {
		t.Fatalf("install: %v", res)
	}
	c.json("POST", "/api/packs/example-acute-trust/install", map[string]any{}, 409)
	if code, _ := c.do("POST", "/api/packs/nonsense/install", map[string]any{}); code != 404 {
		t.Errorf("unknown pack: %d", code)
	}

	// The metamodel has the pack's fields and level names.
	appFields := metaFields(t, c, "application")
	if appFields["informationAssetOwner"] == nil || appFields["clinicalSafetyCase"] == nil {
		t.Errorf("application fields: %v", appFields)
	}
	orgFields := metaFields(t, c, "organisation")
	levels := strSlice(orgFields["level"]["options"])
	if !slices.Equal(levels, []string{"Trust", "Portfolio", "Division or directorate", "Specialty or team", "Site"}) {
		t.Errorf("levels: %v", levels)
	}
	ed := findByName(t, c, "application", "Electronic Patient Record")
	if ed == nil || ed["data"].(map[string]any)["informationAssetOwner"] != nil {
		t.Errorf("EPR (from the sample) should be reused, not given the pack's fields: %v", ed)
	}
	pas := findByName(t, c, "application", "Legacy PAS")
	if pas == nil || pas["data"].(map[string]any)["lifecycleEndOfLife"] == "" || pas["data"].(map[string]any)["lifecycle"] != "Phase out" {
		t.Errorf("Legacy PAS dates and lifecycle: %v", pas)
	}

	// The tree.
	tree := c.json("GET", "/api/organisation/tree", nil, 200)
	byName := map[string]map[string]any{}
	byID := map[string]map[string]any{}
	for _, n := range tree["nodes"].([]any) {
		m := n.(map[string]any)
		byName[m["name"].(string)], byID[m["id"].(string)] = m, m
	}
	edNode := byName["Emergency Department"]
	if edNode == nil || byID[edNode["parent"].(string)]["name"] != "Medicine and Emergency Care" {
		t.Errorf("Emergency Department's parent: %v", edNode)
	}
	if byName["Digital Services"]["owns"].(float64) < 3 {
		t.Errorf("Digital Services owns: %v", byName["Digital Services"])
	}

	// Discovered department names land on the pack's organisations.
	if d, ok := srv.findCandidate(context.Background(), "organisation", []ingestMatch{{Field: "name", Value: "hr"}}); !ok || d.Data["name"] != "People" {
		t.Errorf("HR should match People: %v %v", ok, d.Data["name"])
	}

	// Taisclann's own lifecycle refresh is not a change by a person.
	pasDoc, _ := srv.Store.Get(context.Background(), "application", pas["id"].(string))
	pasDoc.Data["lifecycle"] = "Active"
	_, _ = srv.Store.Update(context.Background(), "application", pasDoc.ID, pasDoc.Data, 0, "system")
	srv.RefreshLifecycles(context.Background())

	// Change one record, and link one of yours to another.
	cardio := findByName(t, c, "organisation", "Cardiology")
	cd := cardio["data"].(map[string]any)
	cd["head"] = "Clinical Lead for Cardiology"
	c.json("PUT", "/api/fs/organisation/"+cardio["id"].(string), map[string]any{"data": cd, "version": cardio["version"]}, 200)
	mine := c.json("POST", "/api/fs/application", map[string]any{"data": map[string]any{"name": "Our own app"}}, 201)
	pharm := findByName(t, c, "organisation", "Pharmacy")
	c.json("POST", "/api/relations", map[string]any{"fromType": "application", "from": mine["id"], "toType": "organisation", "to": pharm["id"], "type": "used_by"}, 201)

	plan := c.json("GET", "/api/packs/example-acute-trust/removal", nil, 200)
	if len(plan["changed"].([]any)) != 1 || len(plan["linked"].([]any)) != 1 || plan["remove"].(float64) < 100 {
		t.Fatalf("removal plan: changed %v linked %v remove %v", plan["changed"], plan["linked"], plan["remove"])
	}
	out := c.json("POST", "/api/packs/example-acute-trust/remove", map[string]any{}, 200)
	if out["levelsRestored"] != false {
		t.Errorf("levels should stay while records are kept: %v", out)
	}
	if findByName(t, c, "organisation", "Emergency Department") != nil || findByName(t, c, "organisation", "Cardiology") == nil ||
		findByName(t, c, "organisation", "Pharmacy") == nil || findByName(t, c, "organisation", "Example NHS Trust") == nil {
		t.Error("the wrong records went")
	}
	if findByName(t, c, "server", "epr-prd-app01") == nil {
		t.Error("the sample's server, which the pack matched, must stay")
	}
	list = nil
	_, body = c.do("GET", "/api/packs", nil)
	_ = json.Unmarshal(body, &list)
	if list[0]["key"] != "example-acute-trust" || list[0]["installed"] == nil {
		t.Errorf("the pack should still show as installed, with what is left: %v", list[0])
	}

	// Everything: the kept ones go too, with the links to them.
	out = c.json("POST", "/api/packs/example-acute-trust/remove", map[string]any{"everything": true}, 200)
	if out["removed"].(float64) != 2 || out["levelsRestored"] != true {
		t.Errorf("remove everything: %v", out)
	}
	if findByName(t, c, "organisation", "Cardiology") != nil || findByName(t, c, "application", "Our own app") == nil {
		t.Error("everything should take the kept pack records and leave yours")
	}
	if metaFields(t, c, "application")["clinicalSafetyCase"] != nil {
		t.Error("unused pack fields should go")
	}
	if l := strSlice(metaFields(t, c, "organisation")["level"]["options"]); !slices.Equal(l, model.OrganisationLevels) {
		t.Errorf("levels back to %v, got %v", model.OrganisationLevels, l)
	}
	if _, err := srv.Store.Get(context.Background(), model.CollPacks, "example-acute-trust"); err == nil {
		t.Error("the note of the install should be gone")
	}

	// The pet shop installs and removes cleanly, and needs no NHS fields.
	res = c.json("POST", "/api/packs/example-pet-shop/install", map[string]any{}, 200)
	if metaFields(t, c, "application")["pciScope"] == nil || metaFields(t, c, "application")["clinicalSafetyCase"] != nil {
		t.Error("pet shop fields")
	}
	out = c.json("POST", "/api/packs/example-pet-shop/remove", map[string]any{}, 200)
	if out["removed"].(float64) != res["records"].(float64) || len(out["changed"].([]any))+len(out["linked"].([]any)) != 0 {
		t.Errorf("pet shop removal: installed %v, removed %v", res, out)
	}
}

func TestStarterPackPermissions(t *testing.T) {
	ts, _ := newServer(t)
	admin := setupAdmin(t, ts)
	admin.json("POST", "/api/users", map[string]any{"email": "viewer@example.org", "displayName": "V", "password": "correct horse battery", "roles": []string{"viewer"}}, 201)
	v := newClient(t, ts)
	v.json("POST", "/api/auth/login", map[string]any{"email": "viewer@example.org", "password": "correct horse battery"}, 200)
	v.refreshCSRF()
	for _, p := range []string{"/api/packs", "/api/packs/example-pet-shop"} {
		if code, _ := v.do("GET", p, nil); code != 403 {
			t.Errorf("viewer GET %s: %d", p, code)
		}
	}
	if code, _ := v.do("POST", "/api/packs/example-pet-shop/install", map[string]any{}); code != 403 {
		t.Errorf("viewer install: %d", code)
	}
	if code, _ := v.do("GET", "/api/organisation/tree", nil); code != 200 {
		t.Errorf("viewer tree: %d", code)
	}
}
