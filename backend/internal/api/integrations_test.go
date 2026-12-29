package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// fakeSystem answers like the systems integrations talk to, and records
// every request by path.
type fakeSystem struct {
	srv  *httptest.Server
	mu   sync.Mutex
	reqs []fakeReq
	// state of fake tickets
	snState   map[string]string // sys_id -> active
	jiraState map[string]string // key -> status category
}

type fakeReq struct {
	Method, Path, Auth string
	Body               map[string]any
	List               []any
}

func newFakeSystem(t *testing.T) *fakeSystem {
	f := &fakeSystem{snState: map[string]string{}, jiraState: map[string]string{}}
	n := 0
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		req := fakeReq{Method: r.Method, Path: r.URL.Path, Auth: r.Header.Get("Authorization")}
		if strings.HasPrefix(strings.TrimSpace(string(b)), "[") {
			_ = json.Unmarshal(b, &req.List)
		} else {
			_ = json.Unmarshal(b, &req.Body)
		}
		f.mu.Lock()
		f.reqs = append(f.reqs, req)
		n++
		id := n
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		p := r.URL.Path
		switch {
		case strings.HasSuffix(p, "/oauth2/v2.0/token") || p == "/oauth_token.do":
			w.Write([]byte(`{"access_token":"tok-abc","expires_in":3600}`))
		case p == "/api/now/table/incident" && r.Method == "POST":
			f.mu.Lock()
			f.snState["sys1"] = "true"
			f.mu.Unlock()
			w.WriteHeader(201)
			w.Write([]byte(`{"result":{"sys_id":"sys1","number":"INC0010001"}}`))
		case strings.HasPrefix(p, "/api/now/table/incident/") && r.Method == "GET":
			f.mu.Lock()
			act := f.snState["sys1"]
			f.mu.Unlock()
			w.Write([]byte(`{"result":{"active":{"value":"` + act + `"},"state":{"display_value":"Closed"}}}`))
		case p == "/rest/api/2/issue" && r.Method == "POST":
			f.mu.Lock()
			f.jiraState["OPS-7"] = "indeterminate"
			f.mu.Unlock()
			w.WriteHeader(201)
			w.Write([]byte(`{"id":"10007","key":"OPS-7"}`))
		case p == "/rest/api/2/issue/OPS-7/transitions" && r.Method == "GET":
			w.Write([]byte(`{"transitions":[{"id":"11","to":{"statusCategory":{"key":"indeterminate"}}},{"id":"31","to":{"statusCategory":{"key":"done"}}}]}`))
		case p == "/rest/api/2/issue/OPS-7" && r.Method == "GET":
			f.mu.Lock()
			st := f.jiraState["OPS-7"]
			f.mu.Unlock()
			w.Write([]byte(`{"fields":{"status":{"name":"Done","statusCategory":{"key":"` + st + `"}}}}`))
		case p == "/rest/api/2/project/OPS":
			w.Write([]byte(`{"key":"OPS","name":"Operations"}`))
		default:
			_ = id
			w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeSystem) at(path string) []fakeReq {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []fakeReq
	for _, r := range f.reqs {
		if r.Path == path {
			out = append(out, r)
		}
	}
	return out
}

// sampleFinding is a finding event as CheckFindings builds it.
func sampleFinding(id string) map[string]any {
	return map[string]any{
		"finding": map[string]any{"id": id, "rule": "os-unsupported", "severity": "high", "title": "Unsupported operating system", "detail": "Windows Server 2012 R2"},
		"record":  map[string]any{"type": "server", "id": "s1", "name": "pacs-prd-db01"},
		"link":    "https://example.test/fs/server/s1",
		"impact": map[string]any{"highestCriticality": "C1 Business critical", "specialCategoryData": true, "stake": 9.0,
			"applications":  []any{map[string]any{"name": "PACS"}},
			"organisations": []any{map[string]any{"name": "Radiology"}, map[string]any{"name": "Clinical Support Services"}}},
	}
}

func TestIntegrationKinds(t *testing.T) {
	ts, srv := newServer(t)
	srv.Cfg.WebhookAllowHTTP = true
	c := setupAdmin(t, ts)
	ctx := context.Background()
	f := newFakeSystem(t)
	pagerDutyEndpoint, entraLogin = f.srv.URL+"/v2/enqueue", f.srv.URL
	t.Cleanup(func() { pagerDutyEndpoint, entraLogin = "", "" })

	// A missing secret is refused, naming it; secrets are never shown back.
	if code, body := c.do("POST", "/api/webhooks", map[string]any{"name": "Splunk", "kind": "splunk", "url": f.srv.URL, "events": []string{"*"}}); code != 400 || !strings.Contains(string(body), "HEC token") {
		t.Fatalf("%d %s", code, body)
	}
	// Ticket systems take findings only.
	if code, _ := c.do("POST", "/api/webhooks", map[string]any{"name": "SN", "kind": "servicenow", "url": f.srv.URL, "events": []string{"record.updated"},
		"settings": map[string]any{"username": "svc"}, "secrets": map[string]any{"password": "pw"}}); code != 400 {
		t.Fatalf("a ticket system took record events: %d", code)
	}
	mk := func(body map[string]any) string {
		if body["events"] == nil {
			body["events"] = []string{"finding.*", "record.*"}
		}
		return c.json("POST", "/api/webhooks", body, 201)["id"].(string)
	}
	mk(map[string]any{"name": "Teams", "kind": "teams", "url": f.srv.URL + "/teams"})
	mk(map[string]any{"name": "Slack", "kind": "slack", "url": f.srv.URL + "/slack"})
	mk(map[string]any{"name": "PagerDuty", "kind": "pagerduty", "secrets": map[string]any{"routingKey": "R0UTING"}, "events": []string{"*"}})
	mk(map[string]any{"name": "Splunk", "kind": "splunk", "url": f.srv.URL, "secrets": map[string]any{"token": "HEC-TOKEN"}, "settings": map[string]any{"index": "itops"}})
	mk(map[string]any{"name": "Sentinel", "kind": "sentinel", "url": f.srv.URL, "settings": map[string]any{"tenantId": "t1", "clientId": "c1", "dcrId": "dcr-1"},
		"secrets": map[string]any{"clientSecret": "s3"}})
	list := c.json("GET", "/api/webhooks", nil, 200)
	if b, _ := json.Marshal(list); strings.Contains(string(b), "R0UTING") || strings.Contains(string(b), "HEC-TOKEN") || !strings.Contains(string(b), "secretsSet") {
		t.Fatal("secrets shown, or not marked as set")
	}

	srv.emit(ctx, "finding.opened", "high", func() map[string]any { return sampleFinding("f1") })
	srv.emit(ctx, "record.updated", "", func() map[string]any {
		return map[string]any{"record": map[string]any{"type": "server", "id": "s1", "name": "pacs-prd-db01"}, "by": "Admin", "fields": []any{"os"}}
	})
	srv.DeliverDue(ctx)

	teams := f.at("/teams")
	if len(teams) != 2 {
		for _, x := range teams {
			b, _ := json.Marshal(x.Body)
			t.Log(string(b)[:300])
		}
		t.Fatalf("teams got %d", len(teams))
	}
	var cb []byte
	for _, x := range teams {
		if b, _ := json.Marshal(x.Body); strings.Contains(string(b), "Finding:") {
			cb = b
		}
	}
	if !strings.Contains(string(cb), "Unsupported operating system on pacs-prd-db01") || !strings.Contains(string(cb), "Radiology") || !strings.Contains(string(cb), "Open in Taisclann") {
		t.Fatalf("teams card %s", cb)
	}
	if sb, _ := json.Marshal(f.at("/slack")); !strings.Contains(string(sb), "PACS") || !strings.Contains(string(sb), ":red_circle:") {
		t.Fatalf("slack %s", sb)
	}
	ofFinding := func() []fakeReq {
		var out []fakeReq
		for _, r := range f.at("/v2/enqueue") {
			if r.Body["dedup_key"] == "taisclann:finding:f1" {
				out = append(out, r)
			}
		}
		return out
	}
	pd := ofFinding()
	if len(pd) != 1 { // record changes are not PagerDuty's
		t.Fatalf("pagerduty got %d", len(pd))
	}
	if pd[0].Body["routing_key"] != "R0UTING" || pd[0].Body["dedup_key"] != "taisclann:finding:f1" || pd[0].Body["payload"].(map[string]any)["severity"] != "critical" {
		t.Fatalf("pagerduty %v", pd[0].Body)
	}
	hec := f.at("/services/collector/event")
	if len(hec) != 2 || hec[0].Auth != "Splunk HEC-TOKEN" || hec[0].Body["index"] != "itops" || hec[0].Body["sourcetype"] != "taisclann:event" {
		t.Fatalf("hec %v", hec)
	}
	ing := f.at("/dataCollectionRules/dcr-1/streams/Custom-TaisclannEvents_CL")
	if len(ing) != 2 || ing[0].Auth != "Bearer tok-abc" {
		t.Fatalf("sentinel %v", ing)
	}
	var sent map[string]any
	for _, r := range ing {
		if r.List[0].(map[string]any)["EventType"] == "finding.opened" {
			sent = r.List[0].(map[string]any)
		}
	}
	if sent == nil || sent["HighestCriticality"] != "C1 Business critical" {
		t.Fatalf("sentinel row %v", sent)
	}
	// Resolving resolves the PagerDuty alert.
	srv.emit(ctx, "finding.resolved", "high", func() map[string]any { return sampleFinding("f1") })
	srv.DeliverDue(ctx)
	pd = ofFinding()
	if len(pd) != 2 || pd[1].Body["event_action"] != "resolve" || pd[1].Body["dedup_key"] != "taisclann:finding:f1" {
		t.Fatalf("resolve %v", pd)
	}
}

func TestTicketsBothWays(t *testing.T) {
	ts, srv := newServer(t)
	srv.Cfg.WebhookAllowHTTP = true
	c := setupAdmin(t, ts)
	ctx := context.Background()
	f := newFakeSystem(t)
	sn := c.json("POST", "/api/webhooks", map[string]any{"name": "ServiceNow", "kind": "servicenow", "url": f.srv.URL, "events": []string{"finding.*"},
		"settings": map[string]any{"username": "svc", "assignmentGroup": "Infrastructure"}, "secrets": map[string]any{"password": "pw"}}, 201)
	jr := c.json("POST", "/api/webhooks", map[string]any{"name": "Jira", "kind": "jira", "url": f.srv.URL, "events": []string{"finding.*"},
		"settings": map[string]any{"email": "ops@example.org", "project": "OPS"}, "secrets": map[string]any{"apiToken": "atok"}}, 201)

	// Test checks the sign-in without raising a ticket.
	if res := c.json("POST", "/api/webhooks/"+jr["id"].(string)+"/test", map[string]any{}, 200); res["ok"] != true || !strings.Contains(res["message"].(string), "OPS") {
		t.Fatal(res)
	}
	if len(f.at("/rest/api/2/issue")) != 0 {
		t.Fatal("test raised an issue")
	}

	srv.emit(ctx, "finding.opened", "high", func() map[string]any { return sampleFinding("f1") })
	srv.DeliverDue(ctx)
	created := f.at("/api/now/table/incident")
	if len(created) != 1 || created[0].Body["correlation_id"] != "taisclann:f1" || created[0].Body["urgency"] != "1" || created[0].Body["impact"] != "1" ||
		created[0].Body["assignment_group"] != "Infrastructure" || !strings.Contains(created[0].Body["description"].(string), "Radiology") {
		t.Fatalf("servicenow create %v", created)
	}
	issue := f.at("/rest/api/2/issue")
	if len(issue) != 1 || !strings.HasPrefix(issue[0].Auth, "Basic ") {
		t.Fatalf("jira create %v", issue)
	}
	// The Findings page shows both tickets.
	byF := srv.ticketsByFinding(ctx)
	if len(byF["f1"]) != 2 {
		t.Fatalf("tickets %v", byF)
	}

	// Opened again while the ticket is open: no second ticket.
	srv.emit(ctx, "finding.changed", "high", func() map[string]any { d := sampleFinding("f1"); d["previousSeverity"] = "medium"; return d })
	srv.DeliverDue(ctx)
	if len(f.at("/api/now/table/incident")) != 1 || len(f.at("/rest/api/2/issue/OPS-7/comment")) != 1 {
		t.Fatal("a change should add a note, not a ticket")
	}

	// Closed in ServiceNow while the finding remains: shown, and emitted.
	_, _ = srv.Store.Create(ctx, model.CollEventState, "findings", map[string]any{"findings": map[string]any{"f1": map[string]any{}}}, "test")
	f.mu.Lock()
	f.snState["sys1"] = "false"
	f.mu.Unlock()
	srv.SyncTickets(ctx)
	link, _ := srv.ticketFor(ctx, sn["id"].(string), "f1")
	if link.Data["state"] != "closed_unresolved" {
		t.Fatalf("link %v", link.Data)
	}
	evs, _ := store.ListAll(ctx, srv.Store, model.CollEvents, store.ListOptions{Filter: map[string]string{"type": "ticket.closed_unresolved"}})
	if len(evs) != 1 {
		t.Fatal("ticket.closed_unresolved not logged")
	}

	// Resolved in Taisclann: the Jira issue moves to done (ServiceNow's is
	// no longer open, so it is left alone).
	srv.emit(ctx, "finding.resolved", "high", func() map[string]any { return sampleFinding("f1") })
	srv.DeliverDue(ctx)
	tr := f.at("/rest/api/2/issue/OPS-7/transitions")
	if len(tr) != 2 || tr[1].Method != "POST" || tr[1].Body["transition"].(map[string]any)["id"] != "31" {
		t.Fatalf("jira transitions %v", tr)
	}
	jl, _ := srv.ticketFor(ctx, jr["id"].(string), "f1")
	if jl.Data["state"] != "resolved" {
		t.Fatal(jl.Data)
	}
	for _, r := range f.at("/api/now/table/incident/sys1") {
		if r.Method == "PATCH" && r.Body["state"] != nil {
			t.Fatal("resolved a ticket that was already closed")
		}
	}
}

func TestAlertsInAndHistory(t *testing.T) {
	ts, srv := newServer(t)
	c := setupAdmin(t, ts)
	ctx := context.Background()
	c.json("POST", "/api/packs/example-acute-trust/install", map[string]any{}, 200)

	src := c.json("POST", "/api/alert-sources", map[string]any{"name": "Splunk ES", "kind": "splunk"}, 201)
	addr := src["address"].(string)
	secretPath := addr[strings.Index(addr, "/api/alert-in/"):]
	list := c.json("GET", "/api/alert-sources", nil, 200)
	if b, _ := json.Marshal(list); strings.Contains(string(b), strings.TrimPrefix(secretPath, "/api/alert-in/")) {
		t.Fatal("the secret address is shown again")
	}
	post := func(path string, body any) (int, map[string]any) {
		b, _ := json.Marshal(body)
		resp, err := ts.Client().Post(ts.URL+path, "application/json", strings.NewReader(string(b)))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return resp.StatusCode, m
	}
	// Splunk's webhook alert action, no headers: matched by host name.
	code, res := post(secretPath, map[string]any{"search_name": "Threat - Malware on host", "sid": "1", "results_link": "https://splunk.example.org/r/1",
		"result": map[string]any{"dest": "pacs-prd-db01.trust.nhs.uk", "severity": "critical", "signature": "Trojan.X"}})
	if code != 202 || res["matched"] != true {
		t.Fatalf("%d %v", code, res)
	}
	if code, _ := post("/api/alert-in/tca_wrong", map[string]any{}); code != 404 {
		t.Fatal(code)
	}
	// An alert nobody's record matches is kept but is no finding.
	post(secretPath, map[string]any{"search_name": "Odd host", "result": map[string]any{"dest": "unknown-host-9"}})

	code, body := c.do("GET", "/api/findings?impact=true", nil)
	var fl []map[string]any
	_ = json.Unmarshal(body, &fl)
	var hit map[string]any
	for _, x := range fl {
		if x["rule"] == "external-alert" {
			if hit != nil {
				t.Fatal("the unmatched alert became a finding")
			}
			hit = x
		}
	}
	if code != 200 || hit == nil || hit["docName"] != "pacs-prd-db01" || hit["severity"] != "high" || hit["impact"].(map[string]any)["highestCriticality"] != "C1 Business critical" {
		t.Fatalf("alert finding %v", hit)
	}
	al := c.do2("GET", "/api/alerts")
	if len(al) != 2 {
		t.Fatalf("alerts %d", len(al))
	}
	// Resolved by Splunk: the finding goes.
	post(secretPath, map[string]any{"search_name": "Threat - Malware on host", "result": map[string]any{"dest": "pacs-prd-db01.trust.nhs.uk", "status": "resolved"}})
	if fs, _ := srv.findingsFor(ctx); func() bool {
		for _, x := range fs {
			if x.Rule == "external-alert" {
				return true
			}
		}
		return false
	}() {
		t.Fatal("a resolved alert is still a finding")
	}
	// With an API token's session: the generic form, matched by IP address.
	code, res = c.do3("POST", "/api/alerts", map[string]any{"source": "Nagios", "key": "disk", "title": "Disk 95% full", "severity": "warning",
		"record": map[string]any{"ip": "10.20.4.17"}})
	if code != 202 {
		t.Fatalf("%d %v", code, res)
	}

	// History and correlation: a change to a server, then a finding opens
	// on it. The event carries the change, and how often it has opened.
	srv.Cfg.WebhookAllowHTTP = true
	rc := newReceiver(t)
	c.json("POST", "/api/webhooks", map[string]any{"name": "rc", "url": rc.srv.URL, "events": []string{"finding.*"}}, 201)
	srv.CheckFindings(ctx) // the baseline
	pacs := c.do2("GET", "/api/search?q=pacs-prd-db01&type=server")[0]
	id := pacs["id"].(string)
	doc := c.json("GET", "/api/fs/server/"+id, nil, 200)["doc"].(map[string]any)
	data := doc["data"].(map[string]any)
	data["description"] = "Moved to the new storage array"
	c.json("PUT", "/api/fs/server/"+id, map[string]any{"data": data, "version": doc["version"]}, 200)
	raise := func() {
		post(secretPath, map[string]any{"search_name": "Threat - Malware on host", "result": map[string]any{"dest": "pacs-prd-db01", "severity": "high"}})
		srv.CheckFindings(ctx)
	}
	raise()
	post(secretPath, map[string]any{"search_name": "Threat - Malware on host", "result": map[string]any{"dest": "pacs-prd-db01", "status": "resolved"}})
	srv.CheckFindings(ctx)
	raise()
	srv.DeliverDue(ctx)
	opened := rc.ofType("finding.opened")
	if len(opened) < 2 {
		t.Fatalf("opened %d times", len(opened))
	}
	var last map[string]any
	for _, o := range opened {
		if d := o["data"].(map[string]any); last == nil || d["timesOpened"].(float64) > last["timesOpened"].(float64) {
			last = d
		}
	}
	rcs, _ := last["recentChanges"].([]any)
	if len(rcs) == 0 || last["timesOpened"].(float64) < 2 {
		t.Fatalf("no recent changes or times opened: %v", last)
	}
	hist := c.do2("GET", "/api/fs/server/"+id+"/history")
	kinds := map[string]bool{}
	for _, h := range hist {
		kinds[h["kind"].(string)] = true
	}
	if !kinds["change"] || !kinds["event"] {
		t.Fatalf("history kinds %v", kinds)
	}

	// The Splunk asset lookup: priority from what depends on it.
	code, body = c.do("GET", "/api/export/splunk-assets.csv", nil)
	rows, _ := csv.NewReader(strings.NewReader(string(body))).ReadAll()
	if code != 200 || rows[0][0] != "ip" || rows[0][5] != "priority" {
		t.Fatalf("%d %v", code, rows[:1])
	}
	found := false
	for _, r := range rows {
		if r[2] == "pacs-prd-db01" {
			found = r[5] == "critical" && r[10] != "" && strings.Contains(r[11], "server")
		}
	}
	if !found {
		t.Fatal("pacs-prd-db01 not critical in the lookup")
	}
}

// do2 GETs a JSON list.
func (c *client) do2(method, path string) []map[string]any {
	c.t.Helper()
	code, body := c.do(method, path, nil)
	if code != 200 {
		c.t.Fatalf("%s %s: %d %s", method, path, code, body)
	}
	var out []map[string]any
	_ = json.Unmarshal(body, &out)
	return out
}

// do3 sends JSON and returns the status and object.
func (c *client) do3(method, path string, in any) (int, map[string]any) {
	code, body := c.do(method, path, in)
	var out map[string]any
	_ = json.Unmarshal(body, &out)
	return code, out
}
