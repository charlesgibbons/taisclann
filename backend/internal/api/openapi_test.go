package api

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"
)

// TestOpenAPIMatchesRoutes keeps openapi.yaml in step with the routes the
// server registers: every route is described, nothing described is missing,
// and each operation says what permission it needs.
func TestOpenAPIMatchesRoutes(t *testing.T) {
	var spec struct {
		OpenAPI string                               `yaml:"openapi"`
		Paths   map[string]map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(openAPISpec, &spec); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(spec.OpenAPI, "3.1") {
		t.Fatalf("openapi %q", spec.OpenAPI)
	}
	described := map[string]bool{}
	ids := map[string]bool{}
	param := regexp.MustCompile(`\{(\w+)\}`)
	for path, ops := range spec.Paths {
		for method, op := range ops {
			described[strings.ToUpper(method)+" "+path] = true
			id, _ := op["operationId"].(string)
			if id == "" || ids[id] {
				t.Errorf("%s %s: missing or repeated operationId %q", method, path, id)
			}
			ids[id] = true
			if s, _ := op["summary"].(string); s == "" {
				t.Errorf("%s %s: no summary", method, path)
			}
			if _, ok := op["x-permission"]; !ok {
				t.Errorf("%s %s: no x-permission", method, path)
			}
			var names []string
			ps, _ := op["parameters"].([]any)
			for _, p := range ps {
				if m, _ := p.(map[string]any); m["in"] == "path" {
					names = append(names, m["name"].(string))
				}
			}
			for _, m := range param.FindAllStringSubmatch(path, -1) {
				if !slices.Contains(names, m[1]) {
					t.Errorf("%s %s: path parameter %s is not described", method, path, m[1])
				}
			}
		}
	}

	// The routes, from the source: every mux.HandleFunc("METHOD /path", …).
	files, _ := filepath.Glob("*.go")
	re := regexp.MustCompile(`HandleFunc\("(?:([A-Z]+) )?(/[^"]*)"`)
	routes := map[string]bool{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			method, path := m[1], m[2]
			switch path {
			case "/api/":
				continue // the "no such endpoint" fallback
			case "/scim/v2/":
				path = "/scim/v2/{resource}"
			}
			methods := []string{method}
			if method == "" {
				methods = []string{"GET", "POST"}
			}
			for _, mm := range methods {
				routes[mm+" "+path] = true
			}
		}
	}
	if len(routes) < 100 {
		t.Fatalf("only %d routes found: is the test in the right directory?", len(routes))
	}
	for r := range routes {
		if !described[r] {
			t.Errorf("route %s is not in openapi.yaml", r)
		}
	}
	for d := range described {
		if !routes[d] && !strings.HasPrefix(d, "PUT /scim/") && !strings.HasPrefix(d, "PATCH /scim/") && !strings.HasPrefix(d, "DELETE /scim/") {
			t.Errorf("openapi.yaml describes %s, which the server does not have", d)
		}
	}

	// And the server hands it out.
	ts, _ := newServer(t)
	c := newClient(t, ts)
	code, body := c.do("GET", "/api/openapi.yaml", nil)
	if code != 200 || !strings.Contains(string(body), "openapi: 3.1.0") {
		t.Fatalf("GET /api/openapi.yaml: %d", code)
	}
}
