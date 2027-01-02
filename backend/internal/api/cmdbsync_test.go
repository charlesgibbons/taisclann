package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// fakeCMDB is a small ServiceNow table and Jira Assets object type.
type fakeCMDB struct {
	mu    sync.Mutex
	srv   *httptest.Server
	sn    map[string]map[string]any // sys_id -> fields
	objs  map[string]map[string]any // object id -> attribute id -> value
	calls []string                  // "METHOD path" of writes
	next  int
}

func newFakeCMDB(t *testing.T) *fakeCMDB {
	f := &fakeCMDB{sn: map[string]map[string]any{
		"sys1": {"sys_id": "sys1", "name": "PACS", "short_description": "Picture archive", "version": "7"},
		"sys2": {"sys_id": "sys2", "name": "Order Comms", "short_description": "Orders and results", "version": "3"},
	}, objs: map[string]map[string]any{
		"101": {"1": "Theatre system", "2": "Theatre scheduling"},
	}, next: 900}
	attrs := []map[string]any{{"id": "1", "name": "Name", "label": true}, {"id": "2", "name": "Description"}, {"id": "3", "name": "Key"}}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		var body map[string]any
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &body)
		if r.Method != http.MethodGet && !strings.HasSuffix(r.URL.Path, "/aql") {
			f.calls = append(f.calls, r.Method+" "+r.URL.Path+" "+string(b))
		}
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case p == "/api/now/table/cmdb_ci_appl" && r.Method == http.MethodGet:
			q := r.URL.Query().Get("sysparm_query")
			out := []map[string]any{}
			for _, id := range []string{"sys1", "sys2", "sys900", "sys901"} {
				rec, ok := f.sn[id]
				if !ok {
					continue
				}
				if name, isName := strings.CutPrefix(q, "name="); isName && rec["name"] != name {
					continue
				}
				out = append(out, rec)
			}
			if r.URL.Query().Get("sysparm_offset") != "0" && !strings.HasPrefix(q, "name=") {
				out = nil
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"result": out})
		case p == "/api/now/table/cmdb_ci_appl" && r.Method == http.MethodPost:
			id := fmt.Sprintf("sys%d", f.next)
			f.next++
			body["sys_id"] = id
			f.sn[id] = body
			_ = json.NewEncoder(w).Encode(map[string]any{"result": body})
		case strings.HasPrefix(p, "/api/now/table/cmdb_ci_appl/") && r.Method == http.MethodPatch:
			id := strings.TrimPrefix(p, "/api/now/table/cmdb_ci_appl/")
			for k, v := range body {
				f.sn[id][k] = v
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"result": f.sn[id]})
		case p == "/rest/servicedeskapi/assets/workspace":
			_ = json.NewEncoder(w).Encode(map[string]any{"values": []map[string]any{{"workspaceId": "W1"}}})
		case p == "/jsm/assets/workspace/W1/v1/objecttype/5/attributes":
			_ = json.NewEncoder(w).Encode(attrs)
		case p == "/jsm/assets/workspace/W1/v1/object/aql":
			q := str(body["qlQuery"])
			out := []map[string]any{}
			for id, o := range f.objs {
				if strings.Contains(q, `"Name" = `) && !strings.Contains(q, fmt.Sprintf("%q", o["1"])) {
					continue
				}
				var as []map[string]any
				for aid, v := range o {
					as = append(as, map[string]any{"objectTypeAttributeId": aid, "objectAttributeValues": []map[string]any{{"value": v, "displayValue": v}}})
				}
				out = append(out, map[string]any{"id": id, "attributes": as})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"values": out, "isLast": true})
		case p == "/jsm/assets/workspace/W1/v1/object/create" || strings.HasPrefix(p, "/jsm/assets/workspace/W1/v1/object/"):
			id := strings.TrimPrefix(p, "/jsm/assets/workspace/W1/v1/object/")
			if id == "create" {
				id = fmt.Sprint(f.next)
				f.next++
				f.objs[id] = map[string]any{}
			}
			for _, a := range body["attributes"].([]any) {
				am := a.(map[string]any)
				f.objs[id][str(am["objectTypeAttributeId"])] = am["objectAttributeValues"].([]any)[0].(map[string]any)["value"]
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id})
		default:
			http.Error(w, "no such thing: "+r.Method+" "+p, 404)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCMDB) writes(prefix string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			out = append(out, c)
		}
	}
	return out
}

func TestCMDBSyncBothWays(t *testing.T) {
	ts, srv := newServer(t)
	srv.Cfg.WebhookAllowHTTP = true
	c := setupAdmin(t, ts)
	ctx := context.Background()
	f := newFakeCMDB(t)
	srv.assetsAPI = f.srv.URL

	sn := c.json("POST", "/api/webhooks", map[string]any{"name": "CMDB", "kind": "servicenow-cmdb", "url": f.srv.URL,
		"events":   []string{"record.created", "record.updated"},
		"settings": map[string]any{"username": "svc", "fieldMap": "name <-> name\ndescription <-> short_description\nversion <- version"},
		"secrets":  map[string]any{"password": "pw"}}, 201)
	id := sn["id"].(string)
	if res := c.json("POST", "/api/webhooks/"+id+"/test", map[string]any{}, 200); res["ok"] != true || !strings.Contains(res["message"].(string), "2 fields go out, 3 come in") {
		t.Fatalf("test: %v", res)
	}
	if len(f.writes("")) != 0 {
		t.Fatal("the check wrote to the CMDB")
	}

	// In: the table arrives in discovery as its own source.
	pull := c.json("POST", "/api/webhooks/"+id+"/pull", map[string]any{}, 200)
	source := pull["source"].(string)
	if pull["received"] != 2.0 || pull["new"] != 2.0 || !strings.HasPrefix(source, "servicenow-cmdb-") {
		t.Fatalf("pull: %v", pull)
	}
	items, _ := store.ListAll(ctx, srv.Store, model.CollDiscovered, store.ListOptions{Filter: map[string]string{"source": source}})
	var orderComms string
	for _, it := range items {
		if it.Data["key"] == "sys2" {
			orderComms = it.ID
			if it.Data["data"].(map[string]any)["version"] != "3" {
				t.Fatalf("item: %v", it.Data)
			}
		}
	}
	// Approving it creates a fact sheet, which is not sent back.
	c.json("POST", "/api/discovery/items/"+orderComms+"/approve", map[string]any{}, 200)
	srv.DeliverDue(ctx)
	if w := f.writes(""); len(w) != 0 {
		t.Fatalf("discovery's change went back out: %v", w)
	}

	// Out: someone adds PACS in Taisclann; the CI with that name is updated.
	fs := c.json("POST", "/api/fs/application", map[string]any{"data": map[string]any{"name": "PACS", "description": "Radiology images", "version": "8"}}, 201)
	srv.DeliverDue(ctx)
	w := f.writes("PATCH /api/now/table/cmdb_ci_appl/sys1")
	if len(w) != 1 || !strings.Contains(w[0], `"short_description":"Radiology images"`) || strings.Contains(w[0], "version") {
		t.Fatalf("push: %v", w)
	}
	// A later change sends only what changed, through the saved link.
	doc := c.json("GET", "/api/fs/application/"+fs["id"].(string), nil, 200)["doc"].(map[string]any)
	data := doc["data"].(map[string]any)
	data["description"] = "Radiology images and reports"
	c.json("PUT", "/api/fs/application/"+fs["id"].(string), map[string]any{"data": data, "version": doc["version"]}, 200)
	srv.DeliverDue(ctx)
	w = f.writes("PATCH /api/now/table/cmdb_ci_appl/sys1")
	if len(w) != 2 || !strings.Contains(w[1], `{"short_description":"Radiology images and reports"}`) {
		t.Fatalf("second push: %v", w)
	}
	// Something not in the CMDB is left alone, unless creating is on.
	c.json("POST", "/api/fs/application", map[string]any{"data": map[string]any{"name": "Bed manager"}}, 201)
	srv.DeliverDue(ctx)
	if len(f.writes("POST /api/now/table/cmdb_ci_appl")) != 0 {
		t.Fatal("created a CI without being asked")
	}
	sn["settings"].(map[string]any)["create"] = "yes"
	c.json("PUT", "/api/webhooks/"+id, map[string]any{"name": "CMDB", "kind": "servicenow-cmdb", "url": f.srv.URL,
		"events": []string{"record.created", "record.updated"}, "settings": sn["settings"]}, 200)
	c.json("POST", "/api/fs/application", map[string]any{"data": map[string]any{"name": "Pharmacy", "description": "Dispensing"}}, 201)
	srv.DeliverDue(ctx)
	if w := f.writes("POST /api/now/table/cmdb_ci_appl"); len(w) != 1 || !strings.Contains(w[0], `"name":"Pharmacy"`) {
		t.Fatalf("create: %v", w)
	}

	// Jira Service Management Assets, on Atlassian Cloud.
	ja := c.json("POST", "/api/webhooks", map[string]any{"name": "Assets", "kind": "jira-assets", "url": f.srv.URL,
		"events":   []string{"record.created", "record.updated"},
		"settings": map[string]any{"email": "ops@example.org", "objectTypeId": "5"}, "secrets": map[string]any{"apiToken": "atok"}}, 201)
	jid := ja["id"].(string)
	c.json("POST", "/api/webhooks/"+jid+"/test", map[string]any{}, 200)
	pull = c.json("POST", "/api/webhooks/"+jid+"/pull", map[string]any{}, 200)
	if pull["received"] != 1.0 || !strings.HasPrefix(pull["source"].(string), "jira-assets-") {
		t.Fatalf("assets pull: %v", pull)
	}
	c.json("POST", "/api/fs/application", map[string]any{"data": map[string]any{"name": "Theatre system", "description": "Theatres and lists"}}, 201)
	srv.DeliverDue(ctx)
	f.mu.Lock()
	got := f.objs["101"]["2"]
	f.mu.Unlock()
	if got != "Theatres and lists" {
		t.Fatalf("assets object: %v (writes %v)", got, f.writes("PUT"))
	}
	// A field map naming an attribute the type lacks is refused at the check.
	bad := c.json("PUT", "/api/webhooks/"+jid, map[string]any{"name": "Assets", "kind": "jira-assets", "url": f.srv.URL,
		"events": []string{"record.created"}, "settings": map[string]any{"email": "ops@example.org", "objectTypeId": "5", "fieldMap": "name <-> Name\nowner -> Owner"}}, 200)
	_ = bad
	if res := c.json("POST", "/api/webhooks/"+jid+"/test", map[string]any{}, 200); res["ok"] != false || !strings.Contains(fmt.Sprint(res["error"]), "Owner") {
		t.Fatalf("bad map: %v", res)
	}
	if _, err := parseFieldMap("description <-> short_description", ""); err == nil {
		t.Fatal("a map without name was accepted")
	}
}
