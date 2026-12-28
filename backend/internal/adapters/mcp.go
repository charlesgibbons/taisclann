package adapters

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
	"github.com/charlesgibbons/taisclann/backend/internal/mcpclient"
)

// Discovery through MCP servers: the collector starts a session with a
// server (over HTTP, or as a local program the collector's own settings
// allow), makes exactly the tool calls the definition names, and maps the
// answers like the REST connection does. No AI takes part in a run: the
// calls are fixed, and only tools that don't write may be called.

func init() {
	adapter.Register(mcpAdapter{})
	adapter.Register(steampipeMCP{})
}

// MCPServersEnv names the collector setting that lists the local MCP server
// programs it may start, as JSON: {"steampipe": {"command": "mcp-server-steampipe", "args": []}}.
// Only the collector's operator sets it: Taisclann can name a server, never a
// command.
const MCPServersEnv = "TAISCLANN_MCP_SERVERS"

type mcpServerSpec struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env"`
}

func allowedMCPServers() (map[string]mcpServerSpec, error) {
	raw := strings.TrimSpace(os.Getenv(MCPServersEnv))
	if raw == "" {
		return map[string]mcpServerSpec{}, nil
	}
	var m map[string]mcpServerSpec
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON: %v", MCPServersEnv, err)
	}
	return m, nil
}

const mcpExample = `calls:
  - name: instances
    tool: steampipe_query
    arguments:
      sql: >
        select instance_id, tags ->> 'Name' as name, instance_type,
        private_ip_address, platform_details, instance_state
        from aws_ec2_instance
items:
  - from: instances
    type: server
    key: "{instance_id}"
    match: [name]
    fields:
      name: "{name|or:instance_id}"
      kind: Cloud instance
      ipAddress: "{private_ip_address}"
      os: "{platform_details}"`

type mcpAdapter struct{}

func mcpFields(withServer bool) []adapter.Field {
	fs := []adapter.Field{
		{Key: "transport", Label: "How to reach the MCP server", Type: "select", Options: []string{"http", "stdio"}, Default: "http", Group: "Connection",
			Help: "http: a server on the network (Streamable HTTP). stdio: a program the collector starts, from those its own settings allow"},
		{Key: "url", Label: "MCP server address", Type: "url", ShowIf: "transport=http", Group: "Connection", Placeholder: "https://mcp.example.org/mcp"},
		{Key: "auth", Label: "Authentication", Type: "select", Options: []string{"none", "bearer", "header", "oauth2", "google"}, Default: "none", ShowIf: "transport=http", Group: "Connection",
			Help: "oauth2: a service account's client ID and secret (client credentials). google: a Google Cloud service-account key"},
		{Key: "headerName", Label: "Header name", Type: "text", ShowIf: "auth=header", Group: "Connection", Placeholder: "X-API-Key"},
		{Key: "token", Label: "Token or API key", Type: "secret", ShowIf: "auth=bearer|header", Group: "Connection"},
		{Key: "tokenUrl", Label: "Token address", Type: "url", ShowIf: "auth=oauth2", Group: "Connection", Placeholder: "https://instance.service-now.com/oauth_token.do"},
		{Key: "clientId", Label: "Client ID", Type: "text", ShowIf: "auth=oauth2", Group: "Connection"},
		{Key: "clientSecret", Label: "Client secret", Type: "secret", ShowIf: "auth=oauth2", Group: "Connection"},
		{Key: "oauthScope", Label: "Scope (if the server needs one)", Type: "text", ShowIf: "auth=oauth2", Group: "Connection"},
		{Key: "serviceAccountKey", Label: "Service-account key (JSON)", Type: "secret", ShowIf: "auth=google", Group: "Connection"},
	}
	if withServer {
		fs = append(fs, adapter.Field{Key: "server", Label: "Local server name", Type: "text", ShowIf: "transport=stdio", Group: "Connection",
			Placeholder: "steampipe", Help: "One of the servers in the collector's " + MCPServersEnv + " setting"})
	}
	fs = append(fs,
		adapter.Field{Key: "environment", Label: "Settings for the server program (one NAME=value a line)", Type: "secret", ShowIf: "transport=stdio", Group: "Connection",
			Help: "Sealed to the collector and given only to the program, such as a database connection string"},
		adapter.Field{Key: "definition", Label: "Tool calls and mapping", Type: "mapping", Required: true, Group: "Mapping", Placeholder: mcpExample},
		adapter.Field{Key: "timeoutSeconds", Label: "Timeout per call (seconds)", Type: "number", Default: 120, Group: "Advanced"},
		adapter.Field{Key: "allowHttp", Label: "Allow plain http://", Type: "bool", Default: false, Group: "Advanced", Help: "Only for test systems"},
	)
	return fs
}

func (mcpAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "mcp", Title: "MCP server", Category: "Generic", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Discover from any Model Context Protocol server, such as Steampipe's, GitHub's or a cloud provider's: fixed, read-only tool calls on a schedule, mapped to fact sheets.",
		Types:       []string{"any"},
		Fields:      mcpFields(true),
		Permissions: []adapter.Permission{{Name: "Read-only tools", Detail: "Only tools the server does not mark as writing or destructive are called. Give the server read-only credentials as well."}},
	}
}

type mcpCall struct {
	Name      string         `json:"name"`
	Tool      string         `json:"tool"`
	Arguments map[string]any `json:"arguments"`
	// Argument fills a tool's only required argument, whatever it is
	// called: for tools whose argument names a definition cannot know.
	Argument string `json:"argument"`
	Items    string `json:"items"`
	// Page fetches every page of an answer.
	Page *mcpPage `json:"page"`
	// Each calls the tool once for every row of an earlier call, with
	// {field} in arguments taken from that row; the row is {_from} in the
	// answers' rows.
	Each    string `json:"each"`
	MaxEach int    `json:"maxEach"`
	// Optional calls that fail are skipped (a table not synced, say), and
	// the run is then not treated as complete.
	Optional bool `json:"optional"`
}

// mcpPage says how a tool pages its answers.
type mcpPage struct {
	// Limit is the argument for the page size, Size its value.
	Limit string `json:"limit"`
	Size  int    `json:"size"`
	// Offset is the argument for where a page starts (counted in rows, or
	// taken from Next).
	Offset string `json:"offset"`
	// Token is the argument for a cursor, taken from Next.
	Token string `json:"token"`
	// Next is where the answer gives the next cursor or offset.
	Next string `json:"next"`
	// More is where the answer says whether there are more pages.
	More string `json:"more"`
	// Max rows from this call (default 50,000).
	Max int `json:"max"`
}

type mcpDefinition struct {
	Calls []mcpCall `json:"calls"`
	adapter.Mapping
}

func parseMCPDefinition(text string) (mcpDefinition, error) {
	var d mcpDefinition
	var raw any
	if err := yaml.Unmarshal([]byte(text), &raw); err != nil {
		return d, fmt.Errorf("definition is not valid YAML: %s", strings.SplitN(err.Error(), "\n", 2)[0])
	}
	if err := adapter.Remarshal(adapter.Normalise(raw), &d); err != nil {
		return d, fmt.Errorf("definition: %v", err)
	}
	if len(d.Calls) == 0 {
		return d, errors.New("the definition has no calls")
	}
	seen := map[string]bool{}
	for i, c := range d.Calls {
		if c.Tool == "" {
			return d, fmt.Errorf("call %d needs a tool", i+1)
		}
		if c.Each != "" && !seen[c.Each] {
			return d, fmt.Errorf("call %d repeats for each row of %q, which must be an earlier call", i+1, c.Each)
		}
		if c.Argument != "" && len(c.Arguments) > 0 {
			return d, fmt.Errorf("call %d: give argument or arguments, not both", i+1)
		}
		if p := c.Page; p != nil && p.Offset == "" && p.Token == "" {
			return d, fmt.Errorf("call %d: a page needs an offset or a token argument", i+1)
		}
		if c.Name == "" {
			d.Calls[i].Name = fmt.Sprintf("call%d", i+1)
		}
		if seen[d.Calls[i].Name] {
			return d, fmt.Errorf("two calls are named %s", d.Calls[i].Name)
		}
		seen[d.Calls[i].Name] = true
	}
	return d, d.Mapping.Check()
}

// connect starts a session with the server the settings name.
func mcpConnect(ctx context.Context, cfg adapter.Config) (*mcpclient.Client, error) {
	timeout := time.Duration(cfg.Int("timeoutSeconds", 120)) * time.Second
	switch cfg.StringOr("transport", "http") {
	case "http":
		u, err := url.Parse(cfg.String("url"))
		if err != nil || u.Host == "" {
			return nil, errors.New("give the MCP server's address")
		}
		if u.Scheme != "https" && !(u.Scheme == "http" && cfg.Bool("allowHttp")) {
			return nil, errors.New("the MCP server's address must use https:// (or turn on Allow plain http:// for a test system)")
		}
		hc := &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}}
		headers, err := mcpAuth(ctx, cfg, hc)
		if err != nil {
			return nil, fmt.Errorf("signing in to the MCP server: %w", err)
		}
		c := mcpclient.NewHTTP(u.String(), headers, hc)
		if err := c.Initialize(ctx); err != nil {
			return nil, err
		}
		return c, nil
	case "stdio":
		allowed, err := allowedMCPServers()
		if err != nil {
			return nil, err
		}
		name := cfg.String("server")
		spec, ok := allowed[name]
		if !ok || spec.Command == "" {
			names := make([]string, 0, len(allowed))
			for n := range allowed {
				names = append(names, n)
			}
			sort.Strings(names)
			if len(names) == 0 {
				return nil, fmt.Errorf("this collector allows no local MCP servers: its operator lists them in %s", MCPServersEnv)
			}
			return nil, fmt.Errorf("this collector does not allow a local MCP server called %q; it allows: %s", name, strings.Join(names, ", "))
		}
		env := []string{"PATH=" + os.Getenv("PATH"), "HOME=/tmp", "NO_COLOR=1"}
		for k, v := range spec.Env {
			env = append(env, k+"="+v)
		}
		for _, line := range strings.Split(cfg.Secrets["environment"], "\n") {
			if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok || strings.TrimSpace(k) == "" {
				return nil, errors.New("each line of the server's settings is NAME=value")
			}
			env = append(env, strings.TrimSpace(k)+"="+v)
		}
		c, err := mcpclient.NewStdio(spec.Command, spec.Args, env)
		if err != nil {
			return nil, err
		}
		ictx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		if err := c.Initialize(ictx); err != nil {
			_ = c.Close()
			return nil, err
		}
		return c, nil
	}
	return nil, errors.New("transport is http or stdio")
}

// readOnlyTools lists the server's tools, refusing a definition that calls
// one it doesn't have or one marked as writing.
func readOnlyTools(ctx context.Context, c *mcpclient.Client, def mcpDefinition) ([]mcpclient.Tool, error) {
	tools, err := c.Tools(ctx)
	if err != nil {
		return nil, err
	}
	byName := map[string]mcpclient.Tool{}
	for _, t := range tools {
		byName[t.Name] = t
	}
	for _, call := range def.Calls {
		t, ok := byName[call.Tool]
		if !ok {
			return tools, fmt.Errorf("call %s: the server has no tool %q", call.Name, call.Tool)
		}
		if !t.ReadOnly() {
			return tools, fmt.Errorf("call %s: the server marks %s as changing things, so discovery will not call it", call.Name, call.Tool)
		}
	}
	return tools, nil
}

// rowsOf turns a tool's answer into rows: a list at the items path, or the
// values of an object there.
func rowsOf(res mcpclient.Result, call mcpCall) ([]map[string]any, error) {
	doc, err := res.JSON()
	if err != nil {
		return nil, fmt.Errorf("call %s: %v", call.Name, err)
	}
	found := lookupAny(adapter.Normalise(doc), call.Items)
	var rows []map[string]any
	switch v := found.(type) {
	case []any:
		for _, x := range v {
			if m, ok := x.(map[string]any); ok {
				rows = append(rows, m)
			}
		}
	case map[string]any:
		if call.Items == "" {
			// A single object: look for its one list (such as {"rows": [...]}).
			var lists []string
			for k, x := range v {
				if _, ok := x.([]any); ok {
					lists = append(lists, k)
				}
			}
			if len(lists) == 1 {
				return rowsOf(res, mcpCall{Name: call.Name, Items: lists[0]})
			}
			rows = append(rows, v)
			break
		}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if m, ok := v[k].(map[string]any); ok {
				m["_key"] = k
				rows = append(rows, m)
			}
		}
	case nil:
		return nil, fmt.Errorf("call %s: nothing at %q in the answer", call.Name, call.Items)
	default:
		return nil, fmt.Errorf("call %s: the answer at %q is not a list", call.Name, call.Items)
	}
	return rows, nil
}

func mcpCheck(ctx context.Context, cfg adapter.Config) []adapter.Check {
	def, err := parseMCPDefinition(cfg.String("definition"))
	if err != nil {
		return []adapter.Check{{Name: "Definition", OK: false, Detail: err.Error()}}
	}
	c, err := mcpConnect(ctx, cfg)
	if err != nil {
		return []adapter.Check{{Name: "Connect to the MCP server", OK: false, Detail: err.Error()}}
	}
	defer c.Close()
	checks := []adapter.Check{{Name: "Connect to the MCP server", OK: true, Detail: strings.TrimSpace(c.Server.Name + " " + c.Server.Version)}}
	tools, err := readOnlyTools(ctx, c, def)
	names := make([]string, 0, len(tools))
	for _, t := range tools {
		names = append(names, t.Name)
	}
	if err != nil {
		return append(checks, adapter.Check{Name: "Tools", OK: false, Detail: err.Error() + ". It offers: " + strings.Join(names, ", ")})
	}
	checks = append(checks, adapter.Check{Name: "Tools", OK: true, Detail: "Offers " + strings.Join(names, ", ")})
	byName := map[string]mcpclient.Tool{}
	for _, t := range tools {
		byName[t.Name] = t
	}
	got := map[string][]map[string]any{}
	for _, call := range def.Calls {
		// A test fetches one page, and repeats a call for at most three rows.
		test := call
		if test.Page != nil {
			p := *test.Page
			p.Max = 1
			test.Page = &p
		}
		if test.Each != "" {
			test.MaxEach = 3
		}
		rows, err := runMCPCall(ctx, c, byName[call.Tool], test, got)
		if err != nil {
			ok := call.Optional
			detail := err.Error()
			if ok {
				detail += " (optional: skipped)"
			}
			checks = append(checks, adapter.Check{Name: "Call " + call.Name, OK: ok, Detail: detail + ". The tool takes: " + schemaSummary(byName[call.Tool])})
			continue
		}
		got[call.Name] = rows
		checks = append(checks, adapter.Check{Name: "Call " + call.Name, OK: true, Detail: fmt.Sprintf("%d rows in a first page", len(rows))})
	}
	return checks
}

func mcpCollect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	def, err := parseMCPDefinition(cfg.String("definition"))
	if err != nil {
		return adapter.Result{}, err
	}
	c, err := mcpConnect(ctx, cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	defer c.Close()
	tools, err := readOnlyTools(ctx, c, def)
	if err != nil {
		return adapter.Result{}, err
	}
	byName := map[string]mcpclient.Tool{}
	for _, t := range tools {
		byName[t.Name] = t
	}
	got := map[string][]map[string]any{}
	merged := newItemMerger()
	skipped := false
	for _, call := range def.Calls {
		rows, err := runMCPCall(ctx, c, byName[call.Tool], call, got)
		if err != nil {
			if call.Optional {
				skipped = true
				continue
			}
			return adapter.Result{}, err
		}
		got[call.Name] = rows
		m := def.Mapping.For(call.Name)
		for _, row := range rows {
			items, err := m.Apply(row)
			if err != nil {
				return adapter.Result{}, err
			}
			for _, it := range items {
				merged.add(it)
			}
		}
	}
	for _, it := range merged.items() {
		if err := out.Emit(it); err != nil {
			return adapter.Result{}, err
		}
	}
	if skipped {
		return adapter.Result{Types: []string{}}, nil
	}
	if !def.IsComplete() {
		return adapter.Result{Types: []string{}}, nil
	}
	return adapter.Result{Types: def.Types()}, nil
}

func (mcpAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	return mcpCheck(ctx, cfg)
}
func (mcpAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	return mcpCollect(ctx, cfg, out)
}

// steampipeMCP is the MCP connection set up for Turbot's Steampipe MCP
// server, with a built-in definition for cloud servers and databases.
type steampipeMCP struct{}

const steampipeMCPDefinition = `calls:
  - name: ec2
    tool: steampipe_query
    arguments:
      sql: >
        select instance_id, tags ->> 'Name' as name, instance_type, instance_state,
        private_ip_address, platform_details, account_id, region
        from aws_ec2_instance
  - name: rds
    tool: steampipe_query
    arguments:
      sql: >
        select db_instance_identifier, engine, engine_version, storage_encrypted,
        allocated_storage, account_id, region
        from aws_rds_db_instance
items:
  - from: ec2
    type: server
    key: "aws:{instance_id}"
    match: [name]
    fields:
      name: "{name|or:instance_id}"
      kind: Cloud instance
      ipAddress: "{private_ip_address}"
      os: "{platform_details}"
      location: "{region}"
  - from: rds
    type: database
    key: "aws:{db_instance_identifier}"
    match: [name]
    fields:
      name: "{db_instance_identifier}"
      engine: "{engine}"
      engineVersion: "{engine_version}"
      sizeGb: "{allocated_storage|number}"
      encryptedAtRest: "{storage_encrypted|bool}"
complete: true`

func (steampipeMCP) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "steampipe-mcp", Title: "Steampipe (MCP)", Category: "Cloud", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Cloud servers and databases through Turbot's Steampipe MCP server, run by the collector. Starts with AWS instances and RDS databases; change the calls to query any of Steampipe's 150+ plugins.",
		Types:       []string{"server", "database"},
		Fields: []adapter.Field{
			{Key: "server", Label: "Local server name", Type: "text", Default: "steampipe", Group: "Connection",
				Help: "The Steampipe MCP server in the collector's " + MCPServersEnv + " setting (the collector-mcp image has one called steampipe)"},
			{Key: "environment", Label: "Steampipe connection (one NAME=value a line)", Type: "secret", Group: "Connection",
				Placeholder: "STEAMPIPE_MCP_WORKSPACE_DATABASE=postgresql://steampipe:…@steampipe:9193/steampipe",
				Help:        "Sealed to the collector and given only to the Steampipe MCP server"},
			{Key: "definition", Label: "Tool calls and mapping (leave empty for the built-in one)", Type: "mapping", Group: "Advanced", Placeholder: steampipeMCPDefinition},
			{Key: "timeoutSeconds", Label: "Timeout per call (seconds)", Type: "number", Default: 300, Group: "Advanced"},
		},
		Permissions: []adapter.Permission{{Name: "Steampipe's read-only access", Detail: "The Steampipe MCP server only runs read-only SQL; give Steampipe's cloud plugins read-only credentials"}},
		DocsURL:     "https://steampipe.io/docs/query/mcp",
	}
}

func (steampipeMCP) config(cfg adapter.Config) adapter.Config {
	values := map[string]any{"transport": "stdio", "server": cfg.StringOr("server", "steampipe"), "timeoutSeconds": cfg.Int("timeoutSeconds", 300),
		"definition": cfg.StringOr("definition", steampipeMCPDefinition)}
	return adapter.Config{Values: values, Secrets: cfg.Secrets}
}

func (p steampipeMCP) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	return mcpCheck(ctx, p.config(cfg))
}

func (p steampipeMCP) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	return mcpCollect(ctx, p.config(cfg), out)
}
