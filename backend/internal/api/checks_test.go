package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeResolver struct{ missing map[string]bool }

func (f fakeResolver) LookupCNAME(_ context.Context, h string) (string, error) { return h, nil }
func (f fakeResolver) LookupHost(_ context.Context, h string) ([]string, error) {
	if f.missing[h] {
		return nil, &net.DNSError{Err: "no such host", Name: h, IsNotFound: true}
	}
	return []string{"192.0.2.1"}, nil
}

func selfCert(t *testing.T, names []string, notAfter time.Time) *x509.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func TestSecurityChecks(t *testing.T) {
	ts, srv := newServer(t)
	c := setupAdmin(t, ts)
	mk := func(typ string, data map[string]any) string {
		return c.json("POST", "/api/fs/"+typ, map[string]any{"data": data}, 201)["id"].(string)
	}
	expired := mk("dns_record", map[string]any{"name": "old.example.org", "recordType": "A", "value": "192.0.2.1", "visibility": "Public"})
	mk("dns_record", map[string]any{"name": "internal.example.org", "recordType": "A", "value": "10.0.0.1", "visibility": "Internal"})
	dangling := mk("dns_record", map[string]any{"name": "shop.example.org", "recordType": "CNAME", "value": "trust-shop.azurewebsites.net", "visibility": "Public"})
	deb := mk("server", map[string]any{"name": "web01", "os": "Debian GNU/Linux", "osVersion": "12 (bookworm)",
		"software": "openssl | 3.0.11-1~deb12u1 | dpkg\nbash | 5.2.15-2+b2 | dpkg\nfirefox | 120 | windows"})

	certs := map[string]*x509.Certificate{"old.example.org": selfCert(t, []string{"old.example.org"}, time.Now().Add(-24*time.Hour))}
	var dialled []string
	srv.checks.dial = func(_ context.Context, host string) (*tls.ConnectionState, error) {
		dialled = append(dialled, host)
		if ce, ok := certs[host]; ok {
			return &tls.ConnectionState{Version: tls.VersionTLS11, PeerCertificates: []*x509.Certificate{ce}}, nil
		}
		return nil, &net.OpError{Op: "dial", Err: net.UnknownNetworkError("refused")}
	}
	srv.checks.resolver = fakeResolver{missing: map[string]bool{"trust-shop.azurewebsites.net": true}}
	var osvQueries []map[string]any
	osv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Queries []map[string]any `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		osvQueries = b.Queries
		res := []any{}
		for _, q := range b.Queries {
			if q["package"].(map[string]any)["name"] == "openssl" {
				res = append(res, map[string]any{"vulns": []any{map[string]any{"id": "DSA-5585-1"}, map[string]any{"id": "CVE-2023-5678"}}})
			} else {
				res = append(res, map[string]any{})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": res})
	}))
	defer osv.Close()
	// The OSV address must be https; the test server's certificate is trusted through the default client.
	http.DefaultTransport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // test only
	defer func() { http.DefaultTransport.(*http.Transport).TLSClientConfig = nil }()

	c.json("POST", "/api/checks/run", map[string]any{}, 400) // off by default
	c.json("PUT", "/api/checks", map[string]any{"enabled": true, "tls": true, "dns": true, "osv": true, "everyHours": 24, "osvUrl": osv.URL}, 200)
	res := c.json("POST", "/api/checks/run", map[string]any{}, 200)
	if res["tls"] != 2.0 || res["dns"] != 1.0 || res["osv"] != 1.0 {
		t.Fatalf("run: %v", res)
	}
	if d := strings.Join(dialled, ","); !strings.Contains(d, "old.example.org") || strings.Contains(d, "internal.example.org") {
		t.Fatalf("only public names are checked: %v", dialled)
	}
	if len(osvQueries) != 2 || osvQueries[0]["package"].(map[string]any)["ecosystem"] != "Debian:12" {
		t.Fatalf("osv queries: %v", osvQueries)
	}
	var found []map[string]any
	_, body := c.do("GET", "/api/findings", nil)
	mustUnmarshal(t, body, &found)
	got := map[string]string{}
	for _, f := range found {
		if strings.HasPrefix(f["rule"].(string), "check-") {
			got[f["docId"].(string)+" "+f["title"].(string)] = f["severity"].(string)
		}
	}
	if got[expired+" Certificate has expired"] != "high" || got[expired+" Old TLS version accepted"] == "" ||
		got[dangling+" DNS name could be taken over"] != "high" || got[deb+" Installed packages have known vulnerabilities"] != "medium" {
		t.Fatalf("findings: %v", got)
	}

	// Scanner results: Trivy and Nuclei, for a record by name.
	col := newCollector(t, ts, c, []string{"ingest:write"})
	trivy := map[string]any{"ArtifactName": "registry/portal:1.2", "Results": []any{map[string]any{"Target": "debian", "Vulnerabilities": []any{
		map[string]any{"VulnerabilityID": "CVE-1", "Severity": "CRITICAL", "FixedVersion": "1.1"}, map[string]any{"VulnerabilityID": "CVE-2", "Severity": "LOW"}}}}}
	if code, b := col.do("POST", "/api/checks/results", map[string]any{"tool": "trivy", "type": "server", "target": "web01", "results": trivy}); code != 200 || !strings.Contains(fmt.Sprint(b), "high") {
		t.Fatalf("trivy: %d %s", code, b)
	}
	lines := []string{`{"template-id":"x","info":{"name":"Exposed .git","severity":"medium"}}`, `{"template-id":"y","info":{"name":"Tech detect","severity":"info"}}`}
	if code, b := col.do("POST", "/api/checks/results", map[string]any{"tool": "nuclei", "type": "dns_record", "target": "old.example.org", "results": lines}); code != 200 || !strings.Contains(fmt.Sprint(b), "medium") {
		t.Fatalf("nuclei: %d %s", code, b)
	}
	if code, _ := col.do("POST", "/api/checks/results", map[string]any{"tool": "trivy", "type": "server", "target": "nope", "results": trivy}); code != 404 {
		t.Fatal("unknown target")
	}
	if osvEcosystem("Ubuntu", "22.04.4 LTS (Jammy Jellyfish)") != "Ubuntu:22.04:LTS" || osvEcosystem("Alpine Linux", "3.19.1") != "Alpine:v3.19" || osvEcosystem("Windows Server", "2022") != "" {
		t.Fatal("ecosystems")
	}
}
