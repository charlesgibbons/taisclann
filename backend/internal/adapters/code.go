package adapters

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// Code hosting: GitHub, GitLab and Azure DevOps. Each repository becomes a
// code repository fact sheet; one that names its application, by a custom
// property or a topic, also *builds* that application.

func init() {
	adapter.Register(githubAdapter{})
	adapter.Register(gitlabAdapter{})
	adapter.Register(azureDevOpsAdapter{})
}

func repoFields() []adapter.Field {
	return []adapter.Field{
		{Key: "includeArchived", Label: "Include archived repositories", Type: "bool", Default: false, Group: "Scope"},
		{Key: "topicPrefix", Label: "Application topic prefix", Type: "text", Default: "app-", Group: "Scope",
			Help: "A topic such as app-patient-portal links the repository to the application Patient Portal. Empty to not use topics."},
	}
}

// appFromTopics finds an application name in topics like "app-patient-portal".
func appFromTopics(topics []string, prefix string) string {
	if prefix == "" {
		return ""
	}
	for _, t := range topics {
		if strings.HasPrefix(t, prefix) && len(t) > len(prefix) {
			return titleCase(strings.ReplaceAll(strings.TrimPrefix(t, prefix), "-", " "))
		}
	}
	return ""
}

// repoItems is a repository, and the application it builds when named.
func repoItems(source, key, app string, data map[string]any) []Item {
	repo := Item{Type: "repository", Key: source + ":repo:" + key, Data: compact(data), Match: []Match{{Field: "url", Value: str(data["url"])}}}
	if app == "" {
		return []Item{repo}
	}
	akey := source + ":app:" + strings.ToLower(app)
	repo.Relations = []Relation{{Type: "builds", ToType: "application", ToKey: akey}}
	return []Item{repo, {Type: "application", Key: akey, Data: map[string]any{"name": app}, Match: []Match{{Field: "name", Value: app}}}}
}

// dedupe keeps the first item of each type and key: applications built by
// several repositories are sent once.
func dedupe(items []Item) []Item {
	seen := map[string]bool{}
	out := items[:0]
	for _, it := range items {
		k := it.Type + "/" + it.Key
		if !seen[k] {
			seen[k] = true
			out = append(out, it)
		}
	}
	return out
}

func date10(s string) string {
	if len(s) >= 10 {
		return s[:10]
	}
	return ""
}

// ---- GitHub ---------------------------------------------------------------

type githubAdapter struct{}

func (githubAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "github", Title: "GitHub", Category: "Development", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "An organisation's repositories, with language, visibility and last push, linked to the applications they build.",
		Types:       []string{"repository", "application"},
		Fields: append([]adapter.Field{
			{Key: "org", Label: "Organisation", Type: "text", Required: true, Group: "Connection", Placeholder: "example-trust"},
			{Key: "token", Label: "Access token", Type: "secret", Required: true, Group: "Connection",
				Help: "A fine-grained token for the organisation with read-only Metadata, and Custom properties if you use them"},
			{Key: "property", Label: "Application custom property", Type: "text", Default: "application", Group: "Scope",
				Help: "An organisation custom property naming each repository's application; takes precedence over topics"},
			{Key: "apiUrl", Label: "API URL", Type: "url", Default: "https://api.github.com", Group: "Advanced", Help: "For GitHub Enterprise Server: https://github.example.org/api/v3"},
			{Key: "allowHttp", Label: "Allow plain http://", Type: "bool", Default: false, Group: "Advanced", Help: "Only for test systems"},
		}, repoFields()...),
		Permissions: []adapter.Permission{{Name: "Metadata: read", Detail: "Fine-grained token for the organisation's repositories; plus Organisation custom properties: read, if used"}},
		DocsURL:     "https://docs.github.com/rest/repos/repos#list-organization-repositories",
	}
}

func githubGet(ctx context.Context, hc *http.Client, token, u string, out any) (http.Header, error) {
	return doJSON(ctx, hc, http.MethodGet, u, map[string]string{"Authorization": "Bearer " + token, "X-GitHub-Api-Version": "2022-11-28", "Accept": "application/vnd.github+json"}, nil, out)
}

func (githubAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
	api, err := httpsBase(cfg.StringOr("apiUrl", "https://api.github.com"), "GitHub API", cfg.Bool("allowHttp"))
	if err != nil {
		return []adapter.Check{{Name: "Settings", OK: false, Detail: err.Error()}}
	}
	var list []json.RawMessage
	_, err = githubGet(ctx, client(time.Minute), cfg.Secret("token"), api+"/orgs/"+url.PathEscape(cfg.String("org"))+"/repos?per_page=1", &list)
	return []adapter.Check{check("Repositories of "+cfg.String("org"), err, "readable")}
}

func (githubAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	org, token := cfg.String("org"), cfg.Secret("token")
	if org == "" || token == "" {
		return adapter.Result{}, errors.New("the organisation and the token are required")
	}
	api, err := httpsBase(cfg.StringOr("apiUrl", "https://api.github.com"), "GitHub API", cfg.Bool("allowHttp"))
	if err != nil {
		return adapter.Result{}, err
	}
	hc := client(2 * time.Minute)
	// Custom properties, where the organisation uses them.
	apps := map[string]string{}
	if prop := cfg.StringOr("property", "application"); prop != "" {
		next := api + "/orgs/" + url.PathEscape(org) + "/properties/values?per_page=100"
		for next != "" {
			var page []struct {
				RepositoryName string `json:"repository_name"`
				Properties     []struct {
					PropertyName string `json:"property_name"`
					Value        any
				}
			}
			h, err := githubGet(ctx, hc, token, next, &page)
			if isStatus(err, http.StatusNotFound) || isStatus(err, http.StatusForbidden) {
				break // not used, or the token cannot read them: topics only
			}
			if err != nil {
				return adapter.Result{}, fmt.Errorf("custom properties: %w", err)
			}
			for _, r := range page {
				for _, p := range r.Properties {
					if p.PropertyName == prop && str(p.Value) != "" {
						apps[r.RepositoryName] = str(p.Value)
					}
				}
			}
			next = nextLinkHeader(h, api)
		}
	}
	var items []Item
	next := api + "/orgs/" + url.PathEscape(org) + "/repos?per_page=100&type=all"
	for next != "" {
		if !strings.HasPrefix(next, api+"/") {
			return adapter.Result{}, errors.New("GitHub sent a next page on another host")
		}
		var page []struct {
			ID                          float64
			Name, Description, Language string
			Visibility                  string
			HTMLURL                     string `json:"html_url"`
			DefaultBranch               string `json:"default_branch"`
			PushedAt                    string `json:"pushed_at"`
			Archived                    bool
			Topics                      []string
		}
		h, err := githubGet(ctx, hc, token, next, &page)
		if err != nil {
			return adapter.Result{}, fmt.Errorf("repositories: %w", err)
		}
		for _, r := range page {
			if r.Archived && !cfg.Bool("includeArchived") {
				continue
			}
			app := apps[r.Name]
			if app == "" {
				app = appFromTopics(r.Topics, cfg.StringOr("topicPrefix", "app-"))
			}
			items = append(items, repoItems("github", fmt.Sprint(int64(r.ID)), app, map[string]any{
				"name": r.Name, "url": r.HTMLURL, "platform": "GitHub", "description": r.Description, "language": r.Language,
				"visibility": titleCase(r.Visibility), "defaultBranch": r.DefaultBranch, "lastActivity": date10(r.PushedAt),
				"archived": yesNo(r.Archived)})...)
		}
		next = nextLinkHeader(h, api)
	}
	return adapter.Result{Types: []string{"repository", "application"}}, emitAll(out, dedupe(items))
}

// ---- GitLab ---------------------------------------------------------------

type gitlabAdapter struct{}

func (gitlabAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "gitlab", Title: "GitLab", Category: "Development", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "A group's projects, including subgroups, with visibility and last activity, linked to the applications they build.",
		Types:       []string{"repository", "application"},
		Fields: append([]adapter.Field{
			{Key: "url", Label: "GitLab address", Type: "url", Default: "https://gitlab.com", Group: "Connection"},
			{Key: "allowHttp", Label: "Allow plain http://", Type: "bool", Default: false, Group: "Advanced", Help: "Only for test systems"},
			{Key: "group", Label: "Group", Type: "text", Required: true, Group: "Connection", Placeholder: "example-trust/digital"},
			{Key: "token", Label: "Access token", Type: "secret", Required: true, Group: "Connection", Help: "A group or personal access token with the read_api scope"},
		}, repoFields()...),
		Permissions: []adapter.Permission{{Name: "read_api", Detail: "A group access token (Reporter role) or a personal access token with read_api"}},
		DocsURL:     "https://docs.gitlab.com/api/groups/#list-projects",
	}
}

func (gitlabAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
	base, err := httpsBase(cfg.StringOr("url", "https://gitlab.com"), "GitLab", cfg.Bool("allowHttp"))
	if err != nil {
		return []adapter.Check{{Name: "Settings", OK: false, Detail: err.Error()}}
	}
	var list []json.RawMessage
	_, err = doJSON(ctx, client(time.Minute), http.MethodGet, base+"/api/v4/groups/"+url.PathEscape(cfg.String("group"))+"/projects?per_page=1",
		map[string]string{"PRIVATE-TOKEN": cfg.Secret("token")}, nil, &list)
	return []adapter.Check{check("Projects of "+cfg.String("group"), err, "readable")}
}

func (gitlabAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	base, err := httpsBase(cfg.StringOr("url", "https://gitlab.com"), "GitLab", cfg.Bool("allowHttp"))
	if err != nil {
		return adapter.Result{}, err
	}
	hc := client(2 * time.Minute)
	q := url.Values{"include_subgroups": {"true"}, "per_page": {"100"}}
	if !cfg.Bool("includeArchived") {
		q.Set("archived", "false")
	}
	var items []Item
	for page := "1"; page != ""; {
		q.Set("page", page)
		var raw []map[string]any
		h, err := doJSON(ctx, hc, http.MethodGet, base+"/api/v4/groups/"+url.PathEscape(cfg.String("group"))+"/projects?"+q.Encode(),
			map[string]string{"PRIVATE-TOKEN": cfg.Secret("token")}, nil, &raw)
		if err != nil {
			return adapter.Result{}, fmt.Errorf("projects: %w", err)
		}
		for _, p := range raw {
			var topics []string
			if ts, ok := p["topics"].([]any); ok {
				for _, t := range ts {
					topics = append(topics, str(t))
				}
			}
			items = append(items, repoItems("gitlab", fmt.Sprint(p["id"]), appFromTopics(topics, cfg.StringOr("topicPrefix", "app-")), map[string]any{
				"name": str(p["path_with_namespace"]), "url": str(p["web_url"]), "platform": "GitLab", "description": str(p["description"]),
				"visibility": titleCase(str(p["visibility"])), "defaultBranch": str(p["default_branch"]),
				"lastActivity": date10(str(p["last_activity_at"])), "archived": yesNo(p["archived"] == true)})...)
		}
		page = h.Get("X-Next-Page")
	}
	return adapter.Result{Types: []string{"repository", "application"}}, emitAll(out, dedupe(items))
}

// ---- Azure DevOps -----------------------------------------------------------

type azureDevOpsAdapter struct{}

func (azureDevOpsAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "azure-devops", Title: "Azure DevOps", Category: "Development", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "An organisation's Git repositories across its projects, with the project as the owner.",
		Types:       []string{"repository", "application"},
		Fields: []adapter.Field{
			{Key: "organisation", Label: "Organisation", Type: "text", Required: true, Group: "Connection", Placeholder: "example-trust"},
			{Key: "token", Label: "Personal access token", Type: "secret", Required: true, Group: "Connection", Help: "With the Code (Read) scope"},
			{Key: "projectIsApplication", Label: "Each project is an application", Type: "bool", Default: false, Group: "Scope",
				Help: "Link each repository to an application named after its project"},
			{Key: "includeDisabled", Label: "Include disabled repositories", Type: "bool", Default: false, Group: "Scope"},
			{Key: "apiUrl", Label: "Address", Type: "url", Default: "https://dev.azure.com", Group: "Advanced", Help: "For Azure DevOps Server: https://devops.example.org/tfs"},
			{Key: "allowHttp", Label: "Allow plain http://", Type: "bool", Default: false, Group: "Advanced", Help: "Only for test systems"},
		},
		Permissions: []adapter.Permission{{Name: "Code (Read)", Detail: "A personal access token scoped to the organisation"}},
		DocsURL:     "https://learn.microsoft.com/rest/api/azure/devops/git/repositories/list",
	}
}

func adoGet(ctx context.Context, cfg adapter.Config, path string, out any) error {
	base, err := httpsBase(cfg.StringOr("apiUrl", "https://dev.azure.com"), "Azure DevOps", cfg.Bool("allowHttp"))
	if err != nil {
		return err
	}
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(":"+cfg.Secret("token")))
	_, err = doJSON(ctx, client(2*time.Minute), http.MethodGet, base+"/"+url.PathEscape(cfg.String("organisation"))+path,
		map[string]string{"Authorization": auth}, nil, out)
	return err
}

func (azureDevOpsAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
	var r struct{ Count float64 }
	err := adoGet(ctx, cfg, "/_apis/git/repositories?api-version=7.1", &r)
	return []adapter.Check{check("Repositories of "+cfg.String("organisation"), err, fmt.Sprintf("%d readable", int(r.Count)))}
}

func (azureDevOpsAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	if cfg.String("organisation") == "" || cfg.Secret("token") == "" {
		return adapter.Result{}, errors.New("the organisation and the token are required")
	}
	var r struct {
		Value []struct {
			ID, Name, WebURL, DefaultBranch string
			IsDisabled                      bool
			Project                         struct {
				Name, Visibility, LastUpdateTime string
			}
		}
	}
	if err := adoGet(ctx, cfg, "/_apis/git/repositories?api-version=7.1", &r); err != nil {
		return adapter.Result{}, fmt.Errorf("repositories: %w", err)
	}
	var items []Item
	for _, repo := range r.Value {
		if repo.IsDisabled && !cfg.Bool("includeDisabled") {
			continue
		}
		app := ""
		if cfg.Bool("projectIsApplication") {
			app = repo.Project.Name
		}
		items = append(items, repoItems("azure-devops", repo.ID, app, map[string]any{
			"name": repo.Project.Name + "/" + repo.Name, "url": repo.WebURL, "platform": "Azure DevOps",
			"visibility": titleCase(repo.Project.Visibility), "defaultBranch": strings.TrimPrefix(repo.DefaultBranch, "refs/heads/"),
			"lastActivity": date10(repo.Project.LastUpdateTime), "owners": repo.Project.Name, "archived": yesNo(repo.IsDisabled)})...)
	}
	return adapter.Result{Types: []string{"repository", "application"}}, emitAll(out, dedupe(items))
}
