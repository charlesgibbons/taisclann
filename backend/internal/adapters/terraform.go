package adapters

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// Terraform state: the infrastructure your code manages. Servers, databases
// and DNS records in the state are linked to the code that built them, from
// state files a collector can read, an address (such as an S3 presigned
// link or a GitLab state URL), or HCP Terraform / Terraform Enterprise
// workspaces. Only the resource types below are read; secrets in the state
// (passwords, keys) are never copied.

func init() { adapter.Register(terraformAdapter{}) }

type terraformAdapter struct{}

func (terraformAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "terraform", Title: "Terraform state", Category: "Cloud", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Servers, databases and DNS records your Terraform code manages, each with the workspace and resource address that built it.",
		Types:       []string{"server", "database", "dns_record", "repository"},
		Fields: []adapter.Field{
			{Key: "from", Label: "Read the state from", Type: "select", Options: []string{"files", "address", "hcp"}, Default: "files", Group: "Connection",
				Help: "files: state files on the collector. address: one state by HTTPS. hcp: HCP Terraform or Terraform Enterprise workspaces"},
			{Key: "paths", Label: "State files", Type: "list", ShowIf: "from=files", Group: "Connection", Placeholder: "/states/*.tfstate",
				Help: "One path or pattern per line, on the collector"},
			{Key: "url", Label: "State address", Type: "url", ShowIf: "from=address", Group: "Connection"},
			{Key: "hcpUrl", Label: "HCP Terraform address", Type: "url", Default: "https://app.terraform.io", ShowIf: "from=hcp", Group: "Connection"},
			{Key: "organization", Label: "Organization", Type: "text", ShowIf: "from=hcp", Group: "Connection"},
			{Key: "workspaces", Label: "Workspaces", Type: "list", ShowIf: "from=hcp", Group: "Connection", Help: "One name per line; empty for all in the organization"},
			{Key: "token", Label: "Token", Type: "secret", ShowIf: "from=address|hcp", Group: "Connection",
				Help: "HCP: a team token with read access to state versions. Address: sent as a bearer token, if given"},
			{Key: "repository", Label: "Code repository for these states", Type: "text", Group: "Scope",
				Help: "Such as github.com/trust/infra: each workspace is recorded as a repository that builds what it manages"},
			{Key: "allowHttp", Label: "Allow plain http://", Type: "bool", Default: false, Group: "Advanced", Help: "Only for test systems"},
		},
		Permissions: []adapter.Permission{
			{Name: "Read the state", Detail: "Files: read access on the collector. HCP Terraform: a team token with Read state versions on the workspaces"},
			{Name: "Secrets stay behind", Detail: "State can hold passwords and keys; Taisclann reads only names, addresses, sizes and versions"},
		},
		DocsURL: "https://developer.hashicorp.com/terraform/language/state",
	}
}

type tfState struct {
	Version   int    `json:"version"`
	TFVersion string `json:"terraform_version"`
	Resources []struct {
		Mode      string `json:"mode"`
		Type      string `json:"type"`
		Name      string `json:"name"`
		Module    string `json:"module"`
		Instances []struct {
			IndexKey   any            `json:"index_key"`
			Attributes map[string]any `json:"attributes"`
		} `json:"instances"`
	} `json:"resources"`
}

type namedState struct {
	workspace string
	state     tfState
}

func (a terraformAdapter) states(ctx context.Context, cfg adapter.Config) ([]namedState, error) {
	switch cfg.StringOr("from", "files") {
	case "files":
		var out []namedState
		for _, p := range cfg.List("paths") {
			matches, err := filepath.Glob(p)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
			if len(matches) == 0 {
				return nil, fmt.Errorf("no state file matches %s", p)
			}
			sort.Strings(matches)
			for _, m := range matches {
				b, err := os.ReadFile(m)
				if err != nil {
					return nil, err
				}
				st, err := parseState(b)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", m, err)
				}
				out = append(out, namedState{workspace: strings.TrimSuffix(filepath.Base(m), filepath.Ext(m)), state: st})
			}
		}
		if len(out) == 0 {
			return nil, errors.New("give at least one state file")
		}
		return out, nil
	case "address":
		u, err := httpsBase(cfg.String("url"), "state address", cfg.Bool("allowHttp"))
		if err != nil {
			return nil, err
		}
		st, err := fetchState(ctx, u, cfg.Secret("token"))
		if err != nil {
			return nil, err
		}
		name := filepath.Base(strings.Split(u, "?")[0])
		return []namedState{{workspace: strings.TrimSuffix(name, filepath.Ext(name)), state: st}}, nil
	case "hcp":
		return a.hcpStates(ctx, cfg)
	}
	return nil, errors.New("choose where to read the state from")
}

func parseState(b []byte) (tfState, error) {
	var st tfState
	if err := json.Unmarshal(b, &st); err != nil {
		return st, errors.New("not a Terraform state file (JSON)")
	}
	if st.Version < 4 {
		return st, fmt.Errorf("state format %d: Terraform 0.12 or later writes format 4", st.Version)
	}
	return st, nil
}

func fetchState(ctx context.Context, u, token string) (tfState, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return tfState{}, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client(2 * time.Minute).Do(req)
	if err != nil {
		return tfState{}, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if resp.StatusCode != http.StatusOK {
		return tfState{}, fmt.Errorf("the state address answered %d", resp.StatusCode)
	}
	return parseState(b)
}

func (terraformAdapter) hcpStates(ctx context.Context, cfg adapter.Config) ([]namedState, error) {
	base, err := httpsBase(cfg.StringOr("hcpUrl", "https://app.terraform.io"), "HCP Terraform address", cfg.Bool("allowHttp"))
	if err != nil {
		return nil, err
	}
	org, token := cfg.String("organization"), cfg.Secret("token")
	if org == "" || token == "" {
		return nil, errors.New("give the organization and a token")
	}
	h := map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/vnd.api+json"}
	names := cfg.List("workspaces")
	type ws struct{ ID, Name string }
	var spaces []ws
	if len(names) == 0 {
		for page := 1; page < 100; page++ {
			var r struct {
				Data []struct {
					ID         string `json:"id"`
					Attributes struct {
						Name string `json:"name"`
					} `json:"attributes"`
				} `json:"data"`
				Meta struct {
					Pagination struct {
						NextPage *int `json:"next-page"`
					} `json:"pagination"`
				} `json:"meta"`
			}
			u := fmt.Sprintf("%s/api/v2/organizations/%s/workspaces?page[size]=100&page[number]=%d", base, url.PathEscape(org), page)
			if _, err := doJSON(ctx, client(time.Minute), http.MethodGet, u, h, nil, &r); err != nil {
				return nil, fmt.Errorf("listing workspaces: %w", err)
			}
			for _, d := range r.Data {
				spaces = append(spaces, ws{d.ID, d.Attributes.Name})
			}
			if r.Meta.Pagination.NextPage == nil {
				break
			}
		}
	} else {
		for _, n := range names {
			var r struct {
				Data struct {
					ID string `json:"id"`
				} `json:"data"`
			}
			if _, err := doJSON(ctx, client(time.Minute), http.MethodGet, base+"/api/v2/organizations/"+url.PathEscape(org)+"/workspaces/"+url.PathEscape(n), h, nil, &r); err != nil {
				return nil, fmt.Errorf("workspace %s: %w", n, err)
			}
			spaces = append(spaces, ws{r.Data.ID, n})
		}
	}
	var out []namedState
	for _, w := range spaces {
		var r struct {
			Data struct {
				Attributes struct {
					URL string `json:"hosted-state-download-url"`
				} `json:"attributes"`
			} `json:"data"`
		}
		_, err := doJSON(ctx, client(time.Minute), http.MethodGet, base+"/api/v2/workspaces/"+url.PathEscape(w.ID)+"/current-state-version", h, nil, &r)
		if isStatus(err, http.StatusNotFound) {
			continue // no state yet
		}
		if err != nil {
			return nil, fmt.Errorf("workspace %s: %w", w.Name, err)
		}
		st, err := fetchState(ctx, r.Data.Attributes.URL, token)
		if err != nil {
			return nil, fmt.Errorf("workspace %s: %w", w.Name, err)
		}
		out = append(out, namedState{workspace: w.Name, state: st})
	}
	return out, nil
}

func (a terraformAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
	states, err := a.states(ctx, cfg)
	n := 0
	for _, s := range states {
		n += len(s.state.Resources)
	}
	return []adapter.Check{check("State", err, fmt.Sprintf("%d states, %d resources", len(states), n))}
}

func attr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v := adapter.ToString(m[k]); v != "" && v != "<nil>" {
			return v
		}
	}
	return ""
}

func tag(m map[string]any, name string) string {
	if t, ok := m["tags"].(map[string]any); ok {
		return adapter.ToString(t[name])
	}
	if l, ok := m["labels"].(map[string]any); ok {
		return adapter.ToString(l[strings.ToLower(name)])
	}
	return ""
}

// tfItem maps one resource instance, or returns false for types not read.
func tfItem(typ string, at map[string]any) (Item, bool) {
	switch typ {
	case "aws_instance":
		name := tag(at, "Name")
		if name == "" {
			name = attr(at, "id")
		}
		return Item{Type: "server", Data: map[string]any{"name": strings.ToLower(name), "kind": "Cloud instance", "ipAddress": attr(at, "private_ip"),
			"location": attr(at, "availability_zone"), "description": "AWS " + attr(at, "instance_type")},
			Match: []Match{{Field: "name", Value: strings.ToLower(name)}}}, true
	case "azurerm_linux_virtual_machine", "azurerm_windows_virtual_machine", "azurerm_virtual_machine":
		os := map[string]string{"azurerm_linux_virtual_machine": "Linux", "azurerm_windows_virtual_machine": "Windows"}[typ]
		name := strings.ToLower(attr(at, "computer_name", "name"))
		return Item{Type: "server", Data: map[string]any{"name": name, "kind": "Cloud instance", "os": os, "ipAddress": attr(at, "private_ip_address"),
			"location": attr(at, "location"), "description": "Azure " + attr(at, "size", "vm_size")}, Match: []Match{{Field: "name", Value: name}}}, true
	case "google_compute_instance":
		name := strings.ToLower(attr(at, "name"))
		return Item{Type: "server", Data: map[string]any{"name": name, "kind": "Cloud instance", "location": attr(at, "zone"),
			"description": "Google Cloud " + attr(at, "machine_type")}, Match: []Match{{Field: "name", Value: name}}}, true
	case "vsphere_virtual_machine":
		name := strings.ToLower(attr(at, "name"))
		return Item{Type: "server", Data: map[string]any{"name": name, "kind": "Virtual machine", "ipAddress": attr(at, "default_ip_address")},
			Match: []Match{{Field: "name", Value: name}}}, true
	case "aws_db_instance", "aws_rds_cluster":
		name := attr(at, "identifier", "cluster_identifier")
		return Item{Type: "database", Data: map[string]any{"name": name, "engine": attr(at, "engine"), "engineVersion": attr(at, "engine_version"),
			"sizeGb": at["allocated_storage"], "encryptedAtRest": tfYesNo(at["storage_encrypted"])}, Match: []Match{{Field: "name", Value: name}}}, true
	case "azurerm_mssql_database", "azurerm_postgresql_flexible_server", "azurerm_mysql_flexible_server":
		engine := map[string]string{"azurerm_mssql_database": "SQL Server", "azurerm_postgresql_flexible_server": "PostgreSQL", "azurerm_mysql_flexible_server": "MySQL"}[typ]
		name := attr(at, "name")
		return Item{Type: "database", Data: map[string]any{"name": name, "engine": engine, "engineVersion": attr(at, "version")},
			Match: []Match{{Field: "name", Value: name}}}, true
	case "google_sql_database_instance":
		name := attr(at, "name")
		return Item{Type: "database", Data: map[string]any{"name": name, "engine": attr(at, "database_version")}, Match: []Match{{Field: "name", Value: name}}}, true
	case "aws_route53_record":
		name := strings.TrimSuffix(attr(at, "fqdn", "name"), ".")
		vals := values(at["records"])
		if vals == "" {
			if al, ok := at["alias"].([]any); ok && len(al) > 0 {
				vals = attr(al[0].(map[string]any), "name")
			}
		}
		return Item{Type: "dns_record", Data: map[string]any{"name": name, "recordType": attr(at, "type"), "value": vals, "ttl": at["ttl"]},
			Match: []Match{{Field: "name", Value: name}}}, true
	case "azurerm_dns_a_record", "azurerm_dns_cname_record":
		name := strings.TrimSuffix(attr(at, "fqdn"), ".")
		rt := map[string]string{"azurerm_dns_a_record": "A", "azurerm_dns_cname_record": "CNAME"}[typ]
		val := values(at["records"])
		if val == "" {
			val = attr(at, "record")
		}
		return Item{Type: "dns_record", Data: map[string]any{"name": name, "recordType": rt, "value": val, "ttl": at["ttl"], "zone": attr(at, "zone_name"),
			"visibility": "Public"}, Match: []Match{{Field: "name", Value: name}}}, true
	case "google_dns_record_set":
		name := strings.TrimSuffix(attr(at, "name"), ".")
		return Item{Type: "dns_record", Data: map[string]any{"name": name, "recordType": attr(at, "type"), "value": values(at["rrdatas"]), "ttl": at["ttl"]},
			Match: []Match{{Field: "name", Value: name}}}, true
	}
	return Item{}, false
}

func values(v any) string {
	l, ok := v.([]any)
	if !ok {
		return ""
	}
	parts := make([]string, 0, len(l))
	for _, x := range l {
		parts = append(parts, adapter.ToString(x))
	}
	return strings.Join(parts, ", ")
}

func tfYesNo(v any) string {
	switch v {
	case true:
		return "Yes"
	case false:
		return "No"
	}
	return ""
}

func (a terraformAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	states, err := a.states(ctx, cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	repo := strings.TrimSpace(cfg.String("repository"))
	var items []Item
	seen := map[string]bool{}
	for _, ns := range states {
		var repoKey string
		if repo != "" {
			repoKey = "tf-repo:" + repo + ":" + ns.workspace
			items = append(items, Item{Type: "repository", Key: repoKey, Match: []Match{{Field: "name", Value: repo + " (" + ns.workspace + ")"}},
				Data: map[string]any{"name": repo + " (" + ns.workspace + ")", "description": "Terraform workspace " + ns.workspace}})
		}
		for _, r := range ns.state.Resources {
			if r.Mode != "managed" {
				continue
			}
			for _, in := range r.Instances {
				it, ok := tfItem(r.Type, in.Attributes)
				if !ok || adapter.ToString(it.Data["name"]) == "" {
					continue
				}
				addr := r.Type + "." + r.Name
				if r.Module != "" {
					addr = r.Module + "." + addr
				}
				if in.IndexKey != nil {
					addr += fmt.Sprintf("[%v]", in.IndexKey)
				}
				it.Key = "tf:" + ns.workspace + ":" + addr
				if seen[it.Key] {
					continue
				}
				seen[it.Key] = true
				desc := strings.TrimSpace(adapter.ToString(it.Data["description"]) + " · managed by Terraform (" + ns.workspace + ": " + addr + ")")
				it.Data["description"] = strings.TrimPrefix(desc, "· ")
				it.Data = compact(it.Data)
				if repoKey != "" {
					// The repository builds what its state manages.
					for i := range items {
						if items[i].Key == repoKey {
							items[i].Relations = append(items[i].Relations, Relation{Type: "builds", ToType: it.Type, ToKey: it.Key})
						}
					}
				}
				items = append(items, it)
			}
		}
	}
	return adapter.Result{Types: []string{"server", "database", "dns_record"}}, emitAll(out, items)
}
