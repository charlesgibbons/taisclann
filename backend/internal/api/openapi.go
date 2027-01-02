package api

import (
	_ "embed"
	"net/http"
)

// openAPISpec describes every route (OpenAPI 3.1). TestOpenAPIMatchesRoutes
// fails when a route is added, changed or removed without it.
//
//go:embed openapi.yaml
var openAPISpec []byte

func (s *Server) openAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(openAPISpec)
}
