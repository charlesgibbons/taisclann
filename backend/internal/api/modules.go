package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// Taisclann's API is built from components (modules). Each owns its routes,
// declared in its own file, and the background work it does. The core is
// always there; the others can be turned off with TAISCLANN_MODULES_OFF, for
// a smaller attack surface where a feature is not wanted, or for a plan of a
// service that does not include it. A module that is off answers 404 and
// does no background work, and the web app hides it.
//
// Modules talk to each other only through the store and the Server's
// exported helpers (audit, emit, ingest), so each can be read, tested and,
// later, split out on its own.

// Module describes one component.
type Module struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Requires names modules this one cannot work without.
	Requires []string `json:"requires,omitempty"`
	routes   func(s *Server, mux *http.ServeMux)
}

// Modules are the optional components, in the order they are set up.
var Modules = []Module{
	{Name: "discovery", Description: "The review queue, and data sent in by collectors, probes, assistants and the ingest API",
		routes: (*Server).discoveryRoutes},
	{Name: "connections", Description: "Connections to sources, their tests and runs, and spreadsheet imports", Requires: []string{"discovery"},
		routes: (*Server).connectionRoutes},
	{Name: "collectors", Description: "Collector agents: joining, their work and their reports", Requires: []string{"connections"},
		routes: (*Server).collectorRoutes},
	{Name: "agents", Description: "Probes on servers: enrolment, groups, settings, updates and installers", Requires: []string{"discovery"},
		routes: (*Server).probeRoutes},
	{Name: "deployments", Description: "Pushing probes out from a collector over SSH or WinRM", Requires: []string{"agents", "collectors"},
		routes: (*Server).deploymentRoutes},
	{Name: "intel", Description: "Public security feeds: CISA KEV, endoflife.date and the NVD", routes: (*Server).intelRoutes},
	{Name: "transfer", Description: "Exports (JSON, CSV, ServiceNow, GraphML) and JSON import", routes: (*Server).transferRoutes},
	{Name: "packs", Description: "Starter packs: demo estates to install and remove", routes: (*Server).packRoutes},
	{Name: "webhooks", Description: "Integrations: webhooks, chat, on-call, SIEM and ticketing out, alerts in", routes: (*Server).webhookRoutes},
	{Name: "mcp", Description: "The MCP server for AI assistants", routes: (*Server).mcpRoutes},
}

// CheckModulesOff validates TAISCLANN_MODULES_OFF: every name must be a
// module, and a module that stays on cannot need one that is off.
func CheckModulesOff(off []string) error {
	known := map[string]bool{}
	for _, m := range Modules {
		known[m.Name] = true
	}
	for _, n := range off {
		if !known[n] {
			names := make([]string, 0, len(Modules))
			for _, m := range Modules {
				names = append(names, m.Name)
			}
			return fmt.Errorf("TAISCLANN_MODULES_OFF: %q is not a module (%s)", n, strings.Join(names, ", "))
		}
	}
	for _, m := range Modules {
		if slices.Contains(off, m.Name) {
			continue
		}
		for _, r := range m.Requires {
			if slices.Contains(off, r) {
				return fmt.Errorf("TAISCLANN_MODULES_OFF: %s needs %s; turn %s off too, or keep %s on", m.Name, r, m.Name, r)
			}
		}
	}
	return nil
}

// ModuleOn reports whether a module is turned on.
func (s *Server) ModuleOn(name string) bool { return !slices.Contains(s.Cfg.ModulesOff, name) }

func (s *Server) routes(mux *http.ServeMux) {
	s.coreRoutes(mux)
	for _, m := range Modules {
		if s.ModuleOn(m.Name) {
			m.routes(s, mux)
		}
	}
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { writeErr(w, http.StatusNotFound, "no such endpoint") })
	mux.Handle("/", s.static())
}
