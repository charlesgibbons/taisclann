package collector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
	_ "github.com/charlesgibbons/taisclann/backend/internal/adapters" // registers the built-in adapters
)

// Connection is one source to collect from.
type Connection struct {
	Name        string
	DisplayName string
	Adapter     string
	Config      adapter.Config
	Schedule    time.Duration
}

// RunReport tells Taisclann how a run went. It mirrors the server's format.
type RunReport struct {
	Source         string         `json:"source"`
	RunID          string         `json:"runId"`
	Status         string         `json:"status"`
	Error          string         `json:"error,omitempty"`
	DurationMs     int64          `json:"durationMs"`
	Items          int            `json:"items"`
	ItemsByType    map[string]int `json:"itemsByType"`
	Adapter        string         `json:"adapter"`
	AdapterVersion string         `json:"adapterVersion"`
	Warnings       []string       `json:"warnings,omitempty"`
	Trigger        string         `json:"trigger"`
	// RequestedAt is the run request this run answered, so Taisclann does
	// not clear a newer request.
	RequestedAt string `json:"requestedAt,omitempty"`
}

// Collect runs an adapter and returns everything it found.
func Collect(ctx context.Context, conn Connection) ([]adapter.Item, adapter.Result, error) {
	a, ok := adapter.Get(conn.Adapter)
	if !ok {
		return nil, adapter.Result{}, fmt.Errorf("unknown adapter %q", conn.Adapter)
	}
	return adapter.Run(ctx, a, conn.Config, 0)
}

// RunConnection collects and sends one connection, and returns its report.
func RunConnection(ctx context.Context, c *Client, conn Connection, trigger string) (Result, RunReport) {
	start := time.Now()
	runID := NewRunID()
	rep := RunReport{Source: conn.Name, RunID: runID, Adapter: conn.Adapter, Trigger: trigger, ItemsByType: map[string]int{}}
	if a, ok := adapter.Get(conn.Adapter); ok {
		rep.AdapterVersion = a.Manifest().Version
	}
	items, res, err := Collect(ctx, conn)
	rep.Items = len(items)
	rep.Warnings = res.Warnings
	for _, it := range items {
		rep.ItemsByType[it.Type]++
	}
	var out Result
	if err == nil {
		out, err = c.Send(ctx, conn.Name, conn.DisplayName, runID, items, res.Types)
	}
	rep.DurationMs = time.Since(start).Milliseconds()
	rep.Status = "ok"
	if err != nil {
		rep.Status, rep.Error = "failed", err.Error()
		slog.Error("collection failed", "connection", conn.Name, "adapter", conn.Adapter, "err", err)
	} else {
		slog.Info("collection sent", "connection", conn.Name, "adapter", conn.Adapter, "items", len(items), "new", out.New,
			"updated", out.Updated, "changesToReview", out.Conflicts, "relations", out.Relations, "missing", out.Missing,
			"errors", len(out.Errors), "seconds", int(time.Since(start).Seconds()))
		for i, e := range out.Errors {
			if i >= 20 {
				break
			}
			slog.Warn("item refused", "connection", conn.Name, "detail", e)
		}
	}
	return out, rep
}

// Standalone configuration

// FileConfig is a standalone collector's configuration file:
//
//	taisclann:
//	  url: https://taisclann.example.org:8443
//	  tokenFile: /run/secrets/collector_token
//	  caFile: /run/secrets/taisclann_ca      # optional
//	connections:
//	  - name: vcenter-london
//	    displayName: vCenter – London
//	    adapter: rest
//	    schedule: 24h
//	    settings: {baseUrl: "https://vcenter.example.org", auth: basic, username: taisclann-ro}
//	    secretFiles: {password: /run/secrets/vcenter_password}
type FileConfig struct {
	Taisclann struct {
		URL       string `json:"url"`
		TokenFile string `json:"tokenFile"`
		CAFile    string `json:"caFile"`
	} `json:"taisclann"`
	Connections []struct {
		Name        string            `json:"name"`
		DisplayName string            `json:"displayName"`
		Adapter     string            `json:"adapter"`
		Schedule    string            `json:"schedule"`
		Settings    map[string]any    `json:"settings"`
		SecretFiles map[string]string `json:"secretFiles"`
		// SecretEnv names environment variables holding secrets, as an
		// alternative to files.
		SecretEnv map[string]string `json:"secretEnv"`
	} `json:"connections"`
}

// LoadFile reads a standalone configuration file.
func LoadFile(path string) (*Client, []Connection, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var raw any
	if err := yaml.Unmarshal(b, &raw); err != nil {
		return nil, nil, fmt.Errorf("%s: %s", path, strings.SplitN(err.Error(), "\n", 2)[0])
	}
	var fc FileConfig
	if err := adapter.Remarshal(adapter.Normalise(raw), &fc); err != nil {
		return nil, nil, fmt.Errorf("%s: %v", path, err)
	}
	var conns []Connection
	seen := map[string]bool{}
	for i, c := range fc.Connections {
		if c.Name == "" || c.Adapter == "" {
			return nil, nil, fmt.Errorf("connection %d needs a name and an adapter", i+1)
		}
		if seen[c.Name] {
			return nil, nil, fmt.Errorf("connection %s is listed twice", c.Name)
		}
		seen[c.Name] = true
		cfg := adapter.Config{Values: c.Settings, Secrets: map[string]string{}}
		for k, f := range c.SecretFiles {
			v, err := os.ReadFile(f)
			if err != nil {
				return nil, nil, fmt.Errorf("connection %s: secret %s: %v", c.Name, k, err)
			}
			cfg.Secrets[k] = strings.TrimSpace(string(v))
		}
		for k, e := range c.SecretEnv {
			cfg.Secrets[k] = os.Getenv(e)
		}
		conn := Connection{Name: c.Name, DisplayName: c.DisplayName, Adapter: c.Adapter, Config: cfg}
		if c.Schedule != "" {
			d, err := time.ParseDuration(c.Schedule)
			if err != nil || d < 15*time.Minute {
				return nil, nil, fmt.Errorf("connection %s: schedule must be a duration of at least 15m", c.Name)
			}
			conn.Schedule = d
		}
		conns = append(conns, conn)
	}
	if len(conns) == 0 {
		return nil, nil, errors.New(path + " lists no connections")
	}
	var client *Client
	if fc.Taisclann.URL != "" {
		tok := ""
		if fc.Taisclann.TokenFile != "" {
			b, err := os.ReadFile(fc.Taisclann.TokenFile)
			if err != nil {
				return nil, nil, fmt.Errorf("token file: %v", err)
			}
			tok = strings.TrimSpace(string(b))
		}
		if client, err = NewTokenClient(fc.Taisclann.URL, tok, fc.Taisclann.CAFile); err != nil {
			return nil, nil, err
		}
	}
	return client, conns, nil
}

// FromEnv builds a connection for the older one-collector-per-container
// set-up (docker-compose.entra.yml and docker-compose.cartography.yml), from
// environment variables, so existing installations keep working.
func FromEnv(adapterName string) (Connection, error) {
	cfg := adapter.Config{Values: map[string]any{}, Secrets: map[string]string{}}
	set := func(key, env string) {
		if v := os.Getenv(env); v != "" {
			cfg.Values[key] = v
		}
	}
	secret := func(key, env string) error {
		v, err := Secret(env)
		cfg.Secrets[key] = v
		return err
	}
	conn := Connection{Name: adapterName, Adapter: adapterName}
	switch adapterName {
	case "entra":
		conn.DisplayName = "Microsoft Entra ID"
		set("tenantId", "ENTRA_TENANT_ID")
		set("clientId", "ENTRA_CLIENT_ID")
		set("signInDays", "ENTRA_SIGNIN_DAYS")
		set("minDepartmentUsers", "ENTRA_MIN_DEPARTMENT_USERS")
		set("includeMicrosoft", "ENTRA_INCLUDE_MICROSOFT")
		set("authorityUrl", "ENTRA_AUTHORITY_URL")
		set("graphUrl", "ENTRA_GRAPH_URL")
		if err := secret("clientSecret", "ENTRA_CLIENT_SECRET"); err != nil {
			return conn, err
		}
	case "cartography":
		conn.DisplayName = "Cartography (cloud)"
		set("neo4jUrl", "NEO4J_URL")
		set("database", "NEO4J_DATABASE")
		set("user", "NEO4J_USER")
		if v := os.Getenv("CARTOGRAPHY_PROVIDERS"); v != "" {
			cfg.Values["providers"] = v
		}
		if err := secret("password", "NEO4J_PASSWORD"); err != nil {
			return conn, err
		}
	default:
		return conn, fmt.Errorf("%s has no environment-variable mode: use a configuration file (-config) or an agent", adapterName)
	}
	conn.Config = cfg
	return conn, nil
}

// Adapters lists the registered adapters' names.
func Adapters() []string {
	var out []string
	for _, m := range adapter.Manifests() {
		out = append(out, m.Name)
	}
	sort.Strings(out)
	return out
}

// errStatus reports the HTTP status of a Taisclann refusal, or 0.
func errStatus(err error) int {
	var he *HTTPError
	if errors.As(err, &he) {
		return he.Status
	}
	return 0
}
