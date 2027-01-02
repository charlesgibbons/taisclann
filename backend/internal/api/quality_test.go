package api

import (
	"encoding/json"
	"testing"
)

func TestDiscoveryQuality(t *testing.T) {
	ts, _ := newServer(t)
	admin := setupAdmin(t, ts)
	col := newCollector(t, ts, admin, []string{"ingest:write"})
	send := func(source string, items ...map[string]any) {
		list := []any{}
		for _, it := range items {
			list = append(list, it)
		}
		if code, res := col.do("POST", "/api/ingest/"+source, map[string]any{"items": list}); code != 200 {
			t.Fatalf("ingest %s: %d %s", source, code, res)
		}
	}
	// A C1 application on a server: the server matters more than a spare box.
	app := admin.json("POST", "/api/fs/application", map[string]any{"data": map[string]any{"name": "Theatre system", "criticality": "C1 Mission critical"}}, 201)["id"].(string)
	srv := admin.json("POST", "/api/fs/server", map[string]any{"data": map[string]any{"name": "theatre-db01"}}, 201)["id"].(string)
	admin.json("POST", "/api/relations", map[string]any{"fromType": "application", "from": app, "toType": "server", "to": srv, "type": "runs_on"}, 201)
	send("cmdb", map[string]any{"type": "server", "key": "spare", "data": map[string]any{"name": "spare-box01"}},
		map[string]any{"type": "server", "key": "theatre", "data": map[string]any{"name": "theatre-db01", "os": "Windows Server 2022"},
			"match": []any{map[string]any{"field": "name", "value": "theatre-db01"}}})
	_, body := admin.do("GET", "/api/discovery/items?view=pending", nil)
	var queue []map[string]any
	mustUnmarshal(t, body, &queue)
	if len(queue) != 2 || queue[0]["key"] != "theatre" || queue[0]["stake"].(float64) < 8 {
		t.Fatalf("queue order: %v", queue)
	}

	// Approve both sources' records for the same server, then set a trust order.
	admin.json("POST", "/api/discovery/items/"+queue[0]["id"].(string)+"/approve", map[string]any{}, 200)
	send("probe", map[string]any{"type": "server", "key": "theatre-p", "data": map[string]any{"name": "theatre-db01", "os": "Windows Server 2022 Datacenter"},
		"match": []any{map[string]any{"field": "name", "value": "theatre-db01"}}})
	_, body = admin.do("GET", "/api/discovery/items?view=pending&source=probe", nil)
	mustUnmarshal(t, body, &queue)
	probeItem := queue[0]["id"].(string)
	admin.json("POST", "/api/discovery/items/"+probeItem+"/approve", map[string]any{}, 200)
	// Without an order the probe's different OS is a change to review.
	_, body = admin.do("GET", "/api/discovery/items?view=conflicts", nil)
	mustUnmarshal(t, body, &queue)
	if len(queue) != 1 {
		t.Fatalf("conflicts before the order: %v", queue)
	}
	admin.json("PUT", "/api/discovery/trust", map[string]any{"trust": map[string]any{"server": map[string]any{"os": []string{"probe", "cmdb"}}}}, 200)
	send("probe", map[string]any{"type": "server", "key": "theatre-p", "data": map[string]any{"name": "theatre-db01", "os": "Windows Server 2022 Datacenter"}})
	fs := admin.json("GET", "/api/fs/server/"+srv, nil, 200)["doc"].(map[string]any)["data"].(map[string]any)
	if fs["os"] != "Windows Server 2022 Datacenter" {
		t.Fatalf("the probe is trusted first for os: %v", fs["os"])
	}
	// The CMDB, trusted second, no longer raises the difference.
	send("cmdb", map[string]any{"type": "server", "key": "theatre", "data": map[string]any{"name": "theatre-db01", "os": "Windows Server 2022"}})
	_, body = admin.do("GET", "/api/discovery/items?view=conflicts", nil)
	mustUnmarshal(t, body, &queue)
	if len(queue) != 0 {
		t.Fatalf("conflicts after the order: %v", queue)
	}

	// The fact sheet's sources, and splitting one off.
	var sources []map[string]any
	_, body = admin.do("GET", "/api/fs/server/"+srv+"/sources", nil)
	mustUnmarshal(t, body, &sources)
	if len(sources) != 2 {
		t.Fatalf("sources: %v", sources)
	}
	res := admin.json("POST", "/api/discovery/items/"+probeItem+"/split", map[string]any{"action": "new"}, 200)
	if res["factSheetId"] == "" || res["factSheetId"] == srv {
		t.Fatalf("split: %v", res)
	}
	_, body = admin.do("GET", "/api/fs/server/"+srv+"/sources", nil)
	mustUnmarshal(t, body, &sources)
	if len(sources) != 1 || sources[0]["source"] != "cmdb" {
		t.Fatalf("after the split: %v", sources)
	}
	admin.json("PUT", "/api/discovery/trust", map[string]any{"trust": map[string]any{"nope": map[string]any{"os": []string{"a", "b"}}}}, 400)
}

func mustUnmarshal(t *testing.T, b []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
}
