package collector

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A collector joined to one customer's instance refuses another's answers,
// and tells the instance which customer it belongs to.
func TestCollectorTenant(t *testing.T) {
	var sent string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent = r.Header.Get(tenantHeader)
		w.Header().Set(tenantHeader, "pet-shops")
		w.Write([]byte(`{}`))
	}))
	defer ts.Close()

	c := &Client{BaseURL: ts.URL, HTTP: ts.Client(), Tenant: "acme-health"}
	err := c.Do(context.Background(), http.MethodGet, "/api/agent/config", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "another organisation") {
		t.Fatalf("want a refusal, got %v", err)
	}
	if sent != "acme-health" {
		t.Fatalf("sent tenant %q", sent)
	}
	c.Tenant = "pet-shops"
	if err := c.Do(context.Background(), http.MethodGet, "/api/agent/config", nil, nil); err != nil {
		t.Fatal(err)
	}
	// A collector from a single organisation's install sends nothing and accepts any answer.
	c.Tenant = ""
	if err := c.Do(context.Background(), http.MethodGet, "/api/agent/config", nil, nil); err != nil || sent != "" {
		t.Fatal(err, sent)
	}
}
