// Package adaptertest is the shared end-to-end harness for discovery
// adapters. It runs a real Taisclann API in-process and checks the same
// lifecycle for every adapter:
//
//   - the first run queues items for review; a second identical run adds nothing;
//   - approving creates fact sheets;
//   - a changed value from the source updates the fact sheet;
//   - a value a person set is not overwritten: the difference is queued;
//   - an item that disappears from a complete run is flagged as no longer seen.
package adaptertest

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/api"
	"github.com/charlesgibbons/taisclann/backend/internal/collector"
	"github.com/charlesgibbons/taisclann/backend/internal/config"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Harness is a running Taisclann with an administrator session.
type Harness struct {
	T      *testing.T
	TS     *httptest.Server
	Server *api.Server
	HTTP   *http.Client
	csrf   string
	// Client sends items with a collector-scoped API token.
	Client *collector.Client
}

// New starts Taisclann over TLS with an administrator and a collector token.
func New(t *testing.T) *Harness {
	t.Helper()
	cfg := config.Config{PublicURL: "https://example.test", SessionTTL: time.Hour, SessionIdle: time.Hour}
	srv := api.New(cfg, store.NewMemory())
	ts := httptest.NewTLSServer(srv.Handler())
	t.Cleanup(ts.Close)
	jar, _ := cookiejar.New(nil)
	h := &Harness{T: t, TS: ts, Server: srv, HTTP: &http.Client{Transport: ts.Client().Transport, Jar: jar}}
	h.Call("POST", "/api/setup", map[string]any{"organisationName": "T", "email": "a@example.org", "password": "correct horse battery", "loadSampleData": false})
	h.csrf = h.Call("GET", "/api/auth/me", nil)["csrfToken"].(string)
	sa := h.Call("POST", "/api/service-accounts", map[string]any{"name": "collector"})
	tok := h.Call("POST", "/api/tokens", map[string]any{"name": "c", "ownerId": sa["id"], "scopes": []string{"ingest:write"}})
	tokStr := tok["token"].(string)
	h.Client = &collector.Client{BaseURL: ts.URL, HTTP: &http.Client{Transport: ts.Client().Transport}, BatchSize: 2,
		Token: func(context.Context, bool) (string, error) { return tokStr, nil }}
	return h
}

// Do calls the API as the administrator and returns the status and body.
func (h *Harness) Do(method, path string, body any) (int, []byte) {
	h.T.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, h.TS.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if h.csrf != "" {
		req.Header.Set("X-CSRF-Token", h.csrf)
	}
	resp, err := h.HTTP.Do(req)
	if err != nil {
		h.T.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, raw
}

// Call is Do that fails the test on an error status and decodes the body.
func (h *Harness) Call(method, path string, body any) map[string]any {
	h.T.Helper()
	code, raw := h.Do(method, path, body)
	if code >= 300 {
		h.T.Fatalf("%s %s: %d %s", method, path, code, raw)
	}
	out := map[string]any{}
	if json.Unmarshal(raw, &out) != nil {
		var arr []any
		_ = json.Unmarshal(raw, &arr)
		out["items"] = arr
	}
	return out
}

// Records lists discovered records in a view (pending, approved, conflicts,
// missing, rejected), by name.
func (h *Harness) Records(view, source string) map[string]map[string]any {
	h.T.Helper()
	out := map[string]map[string]any{}
	for _, x := range h.Call("GET", "/api/discovery/items?view="+view+"&source="+source, nil)["items"].([]any) {
		m := x.(map[string]any)
		out[m["name"].(string)] = m
	}
	return out
}

// ApproveAll approves every pending record of a source.
func (h *Harness) ApproveAll(source string) int {
	h.T.Helper()
	var ids []string
	for _, r := range h.Records("pending", source) {
		ids = append(ids, r["id"].(string))
	}
	res := h.Call("POST", "/api/discovery/bulk", map[string]any{"ids": ids, "action": "approve"})
	if f, _ := res["failed"].([]any); len(f) > 0 {
		h.T.Fatalf("approval failed: %v", f)
	}
	return len(ids)
}

// Run collects with a connection and sends the items.
func (h *Harness) Run(conn collector.Connection) collector.Result {
	h.T.Helper()
	res, rep := collector.RunConnection(context.Background(), h.Client, conn, "manual")
	if rep.Status != "ok" {
		h.T.Fatalf("run failed: %s", rep.Error)
	}
	return res
}

// Scenario describes an adapter's fake source for the shared lifecycle.
type Scenario struct {
	Conn collector.Connection
	// Set switches the fake source to a stage: "base", "changed" (one value
	// of ChangedItem's ChangedField differs) or "removed" (RemovedItem has gone).
	Set          func(stage string)
	ChangedItem  string
	ChangedField string
	RemovedItem  string
}

// Lifecycle runs the shared checks.
func (h *Harness) Lifecycle(sc Scenario) {
	t := h.T
	t.Helper()
	src := sc.Conn.Name
	sc.Set("base")
	first := h.Run(sc.Conn)
	if first.New == 0 {
		t.Fatalf("first run queued nothing: %+v", first)
	}
	again := h.Run(sc.Conn)
	if again.New != 0 || again.Updated != 0 {
		t.Fatalf("an identical second run changed things: %+v", again)
	}
	if n := h.ApproveAll(src); n != first.New {
		t.Fatalf("approved %d, expected %d", n, first.New)
	}
	approved := h.Records("approved", src)
	rec, ok := approved[sc.ChangedItem]
	if !ok {
		t.Fatalf("%s not approved; have %v", sc.ChangedItem, keys(approved))
	}
	typ, fsID := rec["type"].(string), rec["factSheetId"].(string)

	// A source change updates a field discovery owns.
	sc.Set("changed")
	if res := h.Run(sc.Conn); res.Updated == 0 {
		t.Fatalf("changed value was not applied: %+v", res)
	}
	fs := h.Call("GET", "/api/fs/"+typ+"/"+fsID, nil)["doc"].(map[string]any)
	discovered := fs["data"].(map[string]any)[sc.ChangedField]

	// A person edits that field; the source's value differs, so it is queued.
	data := fs["data"].(map[string]any)
	data[sc.ChangedField] = "set by a person"
	h.Call("PUT", "/api/fs/"+typ+"/"+fsID, map[string]any{"data": data, "version": fs["version"]})
	if res := h.Run(sc.Conn); res.Conflicts == 0 {
		t.Fatalf("a person's value was not protected: %+v", res)
	}
	if got := h.Call("GET", "/api/fs/"+typ+"/"+fsID, nil)["doc"].(map[string]any)["data"].(map[string]any)[sc.ChangedField]; got != "set by a person" {
		t.Fatalf("discovery overwrote a person's value: %v (source said %v)", got, discovered)
	}

	// An item that disappears from a complete run is flagged.
	sc.Set("removed")
	if res := h.Run(sc.Conn); res.Missing == 0 {
		t.Fatalf("removed item not flagged: %+v", res)
	}
	if _, ok := h.Records("missing", src)[sc.RemovedItem]; !ok {
		t.Fatalf("%s not in no longer seen: %v", sc.RemovedItem, keys(h.Records("missing", src)))
	}
}

func keys(m map[string]map[string]any) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	return out
}
