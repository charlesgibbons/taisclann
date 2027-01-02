package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestScannerRound(t *testing.T) {
	var posts []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "no", 401)
			return
		}
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/fs/dns_record"):
			if r.URL.Query().Get("f.visibility") != "Public" {
				http.Error(w, "filter", 400)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{map[string]any{"data": map[string]any{"name": "portal.example.org."}}}})
		case r.URL.Path == "/api/checks/results":
			var b map[string]any
			_ = json.NewDecoder(r.Body).Decode(&b)
			posts = append(posts, b)
			w.Write([]byte(`{"finding":true}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	var ran []string
	s := &scanner{base: srv.URL, token: "tok", hc: srv.Client(), run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		ran = append(ran, name+" "+strings.Join(args, " "))
		if name == "trivy" {
			return []byte(`{"ArtifactName":"reg/portal:1","Results":[]}`), nil
		}
		return []byte("[INF] banner\n{\"template-id\":\"x\",\"info\":{\"severity\":\"high\",\"name\":\"X\"}}\n"), nil
	}}
	n, err := s.once(context.Background(), "# comment\nreg/portal:1 = portal-web01\nreg/api:2 = application:Patient Portal\n", true)
	if err != nil || n != 3 {
		t.Fatalf("sent %d, %v", n, err)
	}
	if posts[1]["type"] != "application" || posts[1]["target"] != "Patient Portal" || posts[2]["tool"] != "nuclei" || posts[2]["target"] != "portal.example.org" {
		t.Fatalf("posts: %v", posts)
	}
	if len(posts[2]["results"].([]any)) != 1 || !strings.Contains(ran[2], "-u https://portal.example.org") {
		t.Fatalf("nuclei: %v %v", posts[2], ran)
	}
}
