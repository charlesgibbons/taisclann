package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

type received struct {
	Event, Delivery, Signature, ContentType string
	Body                                    []byte
}

type receiver struct {
	mu     sync.Mutex
	got    []received
	status int
	srv    *httptest.Server
}

func newReceiver(t *testing.T) *receiver {
	rc := &receiver{status: 200}
	rc.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		rc.mu.Lock()
		rc.got = append(rc.got, received{r.Header.Get("Taisclann-Event"), r.Header.Get("Taisclann-Delivery"), r.Header.Get("Taisclann-Signature"), r.Header.Get("Content-Type"), b})
		st := rc.status
		rc.mu.Unlock()
		w.WriteHeader(st)
	}))
	t.Cleanup(rc.srv.Close)
	return rc
}

func (rc *receiver) events() []received {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return append([]received(nil), rc.got...)
}

func (rc *receiver) ofType(typ string) []map[string]any {
	var out []map[string]any
	for _, g := range rc.events() {
		if g.Event == typ {
			var m map[string]any
			_ = json.Unmarshal(g.Body, &m)
			out = append(out, m)
		}
	}
	return out
}

func verify(secret, header string, body []byte) bool {
	var ts, sig string
	for _, part := range strings.Split(header, ",") {
		k, v, _ := strings.Cut(part, "=")
		if k == "t" {
			ts = v
		} else if k == "v1" {
			sig = v
		}
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(ts + "."))
	m.Write(body)
	return ts != "" && hmac.Equal([]byte(hex.EncodeToString(m.Sum(nil))), []byte(sig))
}

func TestWebhooks(t *testing.T) {
	ts, srv := newServer(t)
	c := setupAdmin(t, ts)
	ctx := context.Background()
	rc := newReceiver(t)

	// https only, unless allowed; never link-local.
	bad := map[string]any{"name": "n8n", "url": rc.srv.URL, "events": []string{"finding.*"}}
	if code, body := c.do("POST", "/api/webhooks", bad); code != 400 || !strings.Contains(string(body), "https") {
		t.Fatalf("http should be refused: %d %s", code, body)
	}
	srv.Cfg.WebhookAllowHTTP = true
	bad["url"] = "http://169.254.169.254/latest/meta-data"
	if code, _ := c.do("POST", "/api/webhooks", bad); code != 400 {
		t.Fatalf("link-local should be refused: %d", code)
	}
	bad["url"], bad["events"] = rc.srv.URL, []string{"nonsense.thing"}
	if code, _ := c.do("POST", "/api/webhooks", bad); code != 400 {
		t.Fatal("unknown events should be refused")
	}

	hook := c.json("POST", "/api/webhooks", map[string]any{"name": "n8n", "url": rc.srv.URL + "/hook",
		"events": []string{"finding.*", "record.updated", "security.*", "webhook.test"}}, 201)
	secret := hook["secret"].(string)
	if !strings.HasPrefix(secret, "whsec_") {
		t.Fatalf("secret: %v", hook)
	}
	list := c.json("GET", "/api/webhooks", nil, 200)
	if b, _ := json.Marshal(list); strings.Contains(string(b), secret) {
		t.Fatal("the secret must be shown only once")
	}

	// The test button, signed.
	res := c.json("POST", "/api/webhooks/"+hook["id"].(string)+"/test", map[string]any{}, 200)
	if res["ok"] != true {
		t.Fatalf("test: %v", res)
	}
	got := rc.events()
	if len(got) != 1 || got[0].Event != "webhook.test" || !verify(secret, got[0].Signature, got[0].Body) {
		t.Fatalf("test delivery or signature: %+v", got)
	}
	if verify("whsec_wrong", got[0].Signature, got[0].Body) {
		t.Fatal("a wrong secret must not verify")
	}

	// Findings: the first check only records where things stand.
	srv.CheckFindings(ctx)
	srv.DeliverDue(ctx)
	if n := len(rc.ofType("finding.opened")); n != 0 {
		t.Fatalf("the first check should send nothing, sent %d", n)
	}
	// A new C1 application with no owners, used by a division.
	app := c.json("POST", "/api/fs/application", map[string]any{"data": map[string]any{"name": "Theatre Booking", "criticality": "C1 Business critical",
		"dataClassification": "Special category"}}, 201)
	orgs := c.json("GET", "/api/fs/organisation?limit=50", nil, 200)["items"].([]any)
	org := orgs[0].(map[string]any)
	c.json("POST", "/api/relations", map[string]any{"fromType": "application", "from": app["id"], "toType": "organisation", "to": org["id"], "type": "used_by"}, 201)
	srv.CheckFindings(ctx)
	srv.DeliverDue(ctx)
	opened := rc.ofType("finding.opened")
	var noOwner map[string]any
	for _, o := range opened {
		if f := o["data"].(map[string]any)["finding"].(map[string]any); f["rule"] == "app-critical-no-owner" {
			noOwner = o
		}
	}
	if noOwner == nil {
		t.Fatalf("no finding.opened for the unowned C1 application: %d events", len(opened))
	}
	im := noOwner["data"].(map[string]any)["impact"].(map[string]any)
	if im["highestCriticality"] != "C1 Business critical" || im["specialCategoryData"] != true || len(im["organisations"].([]any)) == 0 {
		t.Errorf("impact in the event: %v", im)
	}

	// Fixing it resolves it.
	ad := app["data"].(map[string]any)
	ad["businessOwner"], ad["technicalOwner"] = "Head of Surgery", "Clinical Systems Team"
	c.json("PUT", "/api/fs/application/"+app["id"].(string), map[string]any{"data": ad, "version": app["version"]}, 200)
	srv.CheckFindings(ctx)
	srv.DeliverDue(ctx)
	resolved := false
	for _, r := range rc.ofType("finding.resolved") {
		if r["data"].(map[string]any)["finding"].(map[string]any)["rule"] == "app-critical-no-owner" {
			resolved = true
		}
	}
	if !resolved {
		t.Error("no finding.resolved after adding owners")
	}
	// That edit was also a record.updated, with its impact.
	upd := rc.ofType("record.updated")
	if len(upd) == 0 || upd[len(upd)-1]["data"].(map[string]any)["impact"] == nil {
		t.Errorf("record.updated with impact: %v", upd)
	}

	// Retries: a failing receiver is tried again later, then given up on.
	rc.mu.Lock()
	rc.status = 500
	rc.mu.Unlock()
	c.json("POST", "/api/users", map[string]any{"email": "ops@example.org", "displayName": "Ops", "password": "correct horse battery", "roles": []string{"admin"}}, 201)
	srv.DeliverDue(ctx)
	deliveries := func() []store.Doc {
		ds, _ := store.ListAll(ctx, srv.Store, model.CollDeliveries, store.ListOptions{Filter: map[string]string{"event": "security.roles_changed"}})
		return ds
	}
	d := deliveries()
	if len(d) != 1 || d[0].Data["status"] != "pending" || d[0].Data["attempts"] != 1.0 {
		t.Fatalf("after one failure: %v", d)
	}
	for i := 0; i < 6; i++ {
		x := deliveries()[0]
		x.Data["nextAt"] = time.Now().UTC().Add(-time.Second).Format(time.RFC3339)
		_, _ = srv.Store.Update(ctx, model.CollDeliveries, x.ID, x.Data, 0, "test")
		srv.DeliverDue(ctx)
	}
	if x := deliveries()[0]; x.Data["status"] != "failed" || x.Data["attempts"] != 6.0 {
		t.Errorf("after six failures: %v %v", x.Data["status"], x.Data["attempts"])
	}
	// Resend puts it back.
	rc.mu.Lock()
	rc.status = 204
	rc.mu.Unlock()
	c.json("POST", "/api/webhooks/"+hook["id"].(string)+"/deliveries/"+deliveries()[0].ID+"/resend", map[string]any{}, 200)
	srv.DeliverDue(ctx)
	if x := deliveries()[0]; x.Data["status"] != "delivered" {
		t.Errorf("after resend: %v", x.Data["status"])
	}
	log := c.do
	if code, body := log("GET", "/api/webhooks/"+hook["id"].(string)+"/deliveries", nil); code != 200 || !strings.Contains(string(body), "security.roles_changed") {
		t.Errorf("delivery log: %d", code)
	}

	// Minimal detail and CloudEvents.
	rc2 := newReceiver(t)
	c.json("POST", "/api/webhooks", map[string]any{"name": "outside", "url": rc2.srv.URL, "events": []string{"record.*"}, "detail": "minimal", "format": "cloudevents"}, 201)
	ad["description"] = "Books theatre slots"
	cur := c.json("GET", "/api/fs/application/"+app["id"].(string), nil, 200)
	c.json("PUT", "/api/fs/application/"+app["id"].(string), map[string]any{"data": ad, "version": cur["version"]}, 200)
	srv.DeliverDue(ctx)
	ce := rc2.events()
	if len(ce) != 1 || ce[0].ContentType != "application/cloudevents+json" {
		t.Fatalf("cloudevents delivery: %+v", ce)
	}
	var m map[string]any
	_ = json.Unmarshal(ce[0].Body, &m)
	if m["specversion"] != "1.0" || m["type"] != "org.taisclann.record.updated" {
		t.Errorf("cloudevents shape: %v", m)
	}
	if data := m["data"].(map[string]any); data["impact"] != nil || data["by"] != nil || data["record"].(map[string]any)["name"] != nil {
		t.Errorf("minimal detail should carry ids and links only: %v", data)
	}

	// A branch filter: only events whose impact reaches the branch.
	rc3 := newReceiver(t)
	var other map[string]any
	for _, o := range orgs {
		if o.(map[string]any)["id"] != org["id"] {
			other = o.(map[string]any)
		}
	}
	c.json("POST", "/api/webhooks", map[string]any{"name": "branch", "url": rc3.srv.URL, "events": []string{"record.updated"}, "branch": other["id"]}, 201)
	cur = c.json("GET", "/api/fs/application/"+app["id"].(string), nil, 200)
	ad["description"] = "Books theatre slots and lists"
	c.json("PUT", "/api/fs/application/"+app["id"].(string), map[string]any{"data": ad, "version": cur["version"]}, 200)
	srv.DeliverDue(ctx)
	if n := len(rc3.events()); n != 0 && !strings.Contains(string(rc3.events()[0].Body), other["id"].(string)) {
		t.Errorf("an event outside the branch was sent: %s", rc3.events()[0].Body)
	}
}

func TestWebhookPermissions(t *testing.T) {
	ts, _ := newServer(t)
	admin := setupAdmin(t, ts)
	admin.json("POST", "/api/users", map[string]any{"email": "v@example.org", "displayName": "V", "password": "correct horse battery", "roles": []string{"editor"}}, 201)
	v := newClient(t, ts)
	v.json("POST", "/api/auth/login", map[string]any{"email": "v@example.org", "password": "correct horse battery"}, 200)
	v.refreshCSRF()
	if code, _ := v.do("GET", "/api/webhooks", nil); code != 403 {
		t.Errorf("an editor listed webhooks: %d", code)
	}
	if code, _ := v.do("POST", "/api/webhooks", map[string]any{"name": "x", "url": "https://x.example.org", "events": []string{"*"}}); code != 403 {
		t.Errorf("an editor made a webhook: %d", code)
	}
}
