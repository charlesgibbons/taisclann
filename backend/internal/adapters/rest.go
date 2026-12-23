package adapters

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// REST adapter: any HTTP JSON API, described in YAML. It covers tools
// without a dedicated adapter (Lansweeper, a CMDB, an internal service...).
//
//	requests:
//	  - name: assets
//	    path: /api/v1/assets
//	    query: {limit: 500}
//	    items: data              # where the list is in each response
//	    paginate:
//	      type: next-url         # next-url | link-header | offset | page | cursor | none
//	      path: links.next       # next-url and cursor: where the next URL or cursor is
//	      param: offset          # offset, page and cursor: the query parameter
//	      size: 500              # offset: page size
//	items:                       # mapping rules, as for files
//	  - from: assets
//	    type: server
//	    key: "{id}"
//	    fields: {name: "{hostname}", os: "{os.name}"}

func init() { adapter.Register(restAdapter{}) }

type restAdapter struct{}

const restExample = `requests:
  - name: assets
    path: /api/v1/assets
    query: {limit: 500}
    items: data
    paginate: {type: offset, param: offset, size: 500}
items:
  - from: assets
    type: server
    key: "{id}"
    match: [serialNumber, name]
    fields:
      name: "{hostname|lower}"
      os: "{operatingSystem.name}"
      serialNumber: "{serial}"
      lastPatched: "{lastPatchDate|date}"`

func (restAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "rest", Title: "REST API", Category: "Generic", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Any JSON API, described in YAML: requests, pagination and how responses map to fact sheets.",
		Types:       []string{"any"},
		Fields: []adapter.Field{
			{Key: "baseUrl", Label: "Base URL", Type: "url", Required: true, Group: "Connection", Placeholder: "https://api.example.com"},
			{Key: "auth", Label: "Authentication", Type: "select", Options: []string{"none", "bearer", "header", "basic", "oauth2"}, Default: "none", Group: "Connection"},
			{Key: "headerName", Label: "Header name", Type: "text", Default: "X-API-Key", ShowIf: "auth=header", Group: "Connection"},
			{Key: "token", Label: "Token or API key", Type: "secret", ShowIf: "auth=bearer|header", Group: "Connection"},
			{Key: "username", Label: "User name", Type: "text", ShowIf: "auth=basic", Group: "Connection"},
			{Key: "password", Label: "Password", Type: "secret", ShowIf: "auth=basic", Group: "Connection"},
			{Key: "tokenUrl", Label: "Token URL", Type: "url", ShowIf: "auth=oauth2", Group: "Connection"},
			{Key: "clientId", Label: "Client ID", Type: "text", ShowIf: "auth=oauth2", Group: "Connection"},
			{Key: "clientSecret", Label: "Client secret", Type: "secret", ShowIf: "auth=oauth2", Group: "Connection"},
			{Key: "scope", Label: "Scope", Type: "text", ShowIf: "auth=oauth2", Group: "Connection"},
			{Key: "definition", Label: "Requests and mapping", Type: "mapping", Required: true, Group: "Mapping", Placeholder: restExample},
			{Key: "timeoutSeconds", Label: "Timeout per request (seconds)", Type: "number", Default: 60, Group: "Advanced"},
			{Key: "allowHttp", Label: "Allow plain http://", Type: "bool", Default: false, Group: "Advanced", Help: "Only for test systems: credentials would cross the network unencrypted"},
		},
		Permissions: []adapter.Permission{{Name: "Read-only API access", Detail: "A user or API key that can only read the records you map"}},
	}
}

type restRequest struct {
	Name     string            `json:"name"`
	Path     string            `json:"path"`
	Method   string            `json:"method"`
	Query    map[string]any    `json:"query"`
	Headers  map[string]string `json:"headers"`
	Body     any               `json:"body"`
	Items    string            `json:"items"`
	Paginate struct {
		Type  string `json:"type"`
		Path  string `json:"path"`
		Param string `json:"param"`
		Size  int    `json:"size"`
		Start int    `json:"start"`
	} `json:"paginate"`
	MaxPages int `json:"maxPages"`
}

type restDefinition struct {
	Requests []restRequest `json:"requests"`
	adapter.Mapping
}

func parseRestDefinition(text string) (restDefinition, error) {
	var d restDefinition
	var raw any
	if err := yaml.Unmarshal([]byte(text), &raw); err != nil {
		return d, fmt.Errorf("definition is not valid YAML: %s", strings.SplitN(err.Error(), "\n", 2)[0])
	}
	if err := adapter.Remarshal(adapter.Normalise(raw), &d); err != nil {
		return d, fmt.Errorf("definition: %v", err)
	}
	if len(d.Requests) == 0 {
		return d, errors.New("the definition has no requests")
	}
	for i, r := range d.Requests {
		if r.Name == "" {
			d.Requests[i].Name = fmt.Sprintf("request%d", i+1)
		}
		if m := strings.ToUpper(r.Method); m != "" && m != "GET" && m != "POST" {
			return d, fmt.Errorf("request %s: only GET and POST are allowed (POST for query APIs such as GraphQL)", d.Requests[i].Name)
		}
	}
	return d, d.Mapping.Check()
}

type restClient struct {
	base   *url.URL
	cfg    adapter.Config
	hc     *http.Client
	bearer string
}

func newRestClient(ctx context.Context, cfg adapter.Config) (*restClient, error) {
	base, err := url.Parse(strings.TrimRight(cfg.String("baseUrl"), "/"))
	if err != nil || base.Host == "" {
		return nil, errors.New("base URL is not a valid URL")
	}
	if base.Scheme != "https" && !(base.Scheme == "http" && cfg.Bool("allowHttp")) {
		return nil, errors.New("base URL must use https (or turn on Allow plain http:// for a test system)")
	}
	timeout := time.Duration(cfg.Int("timeoutSeconds", 60)) * time.Second
	c := &restClient{base: base, cfg: cfg, hc: client(timeout)}
	if cfg.String("auth") == "oauth2" {
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {cfg.String("clientId")}, "client_secret": {cfg.Secret("clientSecret")}}
		if s := cfg.String("scope"); s != "" {
			form.Set("scope", s)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.String("tokenUrl"), strings.NewReader(form.Encode()))
		if err != nil {
			return nil, fmt.Errorf("token URL: %v", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		resp, err := c.hc.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		var t struct {
			AccessToken string `json:"access_token"`
			Error       string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&t)
		if resp.StatusCode != http.StatusOK || t.AccessToken == "" {
			return nil, fmt.Errorf("token request failed: %s %s", resp.Status, t.Error)
		}
		c.bearer = t.AccessToken
	}
	return c, nil
}

func (c *restClient) resolve(ref string) (*url.URL, error) {
	u, err := c.base.Parse(ref)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(ref, "http") && !strings.HasPrefix(ref, "/") {
		u, err = url.Parse(c.base.String() + "/" + ref)
		if err != nil {
			return nil, err
		}
	} else if strings.HasPrefix(ref, "/") && c.base.Path != "" && !strings.HasPrefix(ref, c.base.Path) {
		u.Path = strings.TrimRight(c.base.Path, "/") + ref
	}
	if u.Host != c.base.Host || u.Scheme != c.base.Scheme {
		return nil, fmt.Errorf("refusing to follow %s: it is not on %s", u.Redacted(), c.base.Host)
	}
	return u, nil
}

func (c *restClient) do(ctx context.Context, r restRequest, u *url.URL) (any, http.Header, error) {
	method := strings.ToUpper(r.Method)
	if method == "" {
		method = "GET"
	}
	var body io.Reader
	if r.Body != nil && method == "POST" {
		b, _ := json.Marshal(r.Body)
		body = bytes.NewReader(b)
	}
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Accept", "application/json")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range r.Headers {
			req.Header.Set(k, v)
		}
		switch c.cfg.String("auth") {
		case "bearer":
			req.Header.Set("Authorization", "Bearer "+c.cfg.Secret("token"))
		case "header":
			req.Header.Set(c.cfg.StringOr("headerName", "X-API-Key"), c.cfg.Secret("token"))
		case "basic":
			req.SetBasicAuth(c.cfg.String("username"), c.cfg.Secret("password"))
		case "oauth2":
			req.Header.Set("Authorization", "Bearer "+c.bearer)
		}
		resp, err := c.hc.Do(req)
		if err != nil {
			return nil, nil, err
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500) && attempt < 3 {
			wait := time.Duration(5*(attempt+1)) * time.Second
			if s, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && s > 0 && s < 300 {
				wait = time.Duration(s) * time.Second
			}
			select {
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			case <-time.After(wait):
			}
			if r.Body != nil && method == "POST" {
				b, _ := json.Marshal(r.Body)
				body = bytes.NewReader(b)
			}
			continue
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return nil, nil, fmt.Errorf("%s refused the request (%s): check the credentials and their permissions", u.Path, resp.Status)
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return nil, nil, fmt.Errorf("%s returned %s", u.Path, resp.Status)
		}
		var doc any
		if err := json.Unmarshal(raw, &doc); err != nil {
			return nil, nil, fmt.Errorf("%s did not return JSON", u.Path)
		}
		return doc, resp.Header, nil
	}
}

// fetch calls one request, following pagination, and passes each row to fn.
// It stops after maxRows rows when maxRows > 0.
func (c *restClient) fetch(ctx context.Context, r restRequest, maxRows int, fn func(map[string]any) error) error {
	u, err := c.resolve(r.Path)
	if err != nil {
		return err
	}
	q := u.Query()
	for k, v := range r.Query {
		q.Set(k, adapter.ToString(v))
	}
	p := r.Paginate
	switch p.Type {
	case "offset":
		if p.Param == "" {
			p.Param = "offset"
		}
		q.Set(p.Param, "0")
	case "page":
		if p.Param == "" {
			p.Param = "page"
		}
		if p.Start == 0 {
			p.Start = 1
		}
		q.Set(p.Param, strconv.Itoa(p.Start))
	}
	u.RawQuery = q.Encode()
	maxPages := r.MaxPages
	if maxPages <= 0 {
		maxPages = 1000
	}
	rows, offset, page := 0, 0, p.Start
	for n := 0; n < maxPages; n++ {
		doc, hdr, err := c.do(ctx, r, u)
		if err != nil {
			return err
		}
		list, ok := adapter.LookupPath(doc, r.Items).([]any)
		if !ok {
			if r.Items == "" {
				if m, isMap := doc.(map[string]any); isMap {
					list = []any{m}
				}
			} else {
				return fmt.Errorf("request %s: no list at %q in the response", r.Name, r.Items)
			}
		}
		for _, x := range list {
			if m, ok := x.(map[string]any); ok {
				if err := fn(m); err != nil {
					return err
				}
				rows++
				if maxRows > 0 && rows >= maxRows {
					return nil
				}
			}
		}
		next := ""
		switch p.Type {
		case "next-url":
			next = adapter.ToString(adapter.LookupPath(doc, p.Path))
		case "link-header":
			next = nextLink(hdr.Get("Link"))
		case "offset":
			if len(list) == 0 || (p.Size > 0 && len(list) < p.Size) {
				return nil
			}
			offset += len(list)
			q := u.Query()
			q.Set(p.Param, strconv.Itoa(offset))
			u.RawQuery = q.Encode()
			continue
		case "page":
			if len(list) == 0 || (p.Size > 0 && len(list) < p.Size) {
				return nil
			}
			page++
			q := u.Query()
			q.Set(p.Param, strconv.Itoa(page))
			u.RawQuery = q.Encode()
			continue
		case "cursor":
			cur := adapter.ToString(adapter.LookupPath(doc, p.Path))
			if cur == "" || len(list) == 0 {
				return nil
			}
			q := u.Query()
			q.Set(p.Param, cur)
			u.RawQuery = q.Encode()
			continue
		}
		if next == "" {
			return nil
		}
		if u, err = c.resolve(next); err != nil {
			return err
		}
	}
	return fmt.Errorf("request %s: stopped after %d pages (raise maxPages if this is expected)", r.Name, maxPages)
}

func nextLink(h string) string {
	for _, part := range strings.Split(h, ",") {
		seg := strings.Split(part, ";")
		if len(seg) < 2 {
			continue
		}
		for _, s := range seg[1:] {
			if strings.ReplaceAll(strings.TrimSpace(s), " ", "") == `rel="next"` {
				return strings.Trim(strings.TrimSpace(seg[0]), "<>")
			}
		}
	}
	return ""
}

func (restAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
	def, err := parseRestDefinition(cfg.String("definition"))
	if err != nil {
		return []adapter.Check{{Name: "Definition", OK: false, Detail: err.Error()}}
	}
	out := []adapter.Check{{Name: "Definition", OK: true, Detail: fmt.Sprintf("%d request(s), %d mapping rule(s)", len(def.Requests), len(def.Items))}}
	c, err := newRestClient(ctx, cfg)
	if err != nil {
		return append(out, adapter.Check{Name: "Connect", OK: false, Detail: err.Error()})
	}
	for _, r := range def.Requests {
		n := 0
		err := c.fetch(ctx, r, 1, func(map[string]any) error { n++; return nil })
		detail := "returned rows"
		if err == nil && n == 0 {
			detail = "no rows returned: check the items path"
		}
		out = append(out, check("Request "+r.Name, err, detail))
	}
	return out
}

func (restAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	def, err := parseRestDefinition(cfg.String("definition"))
	if err != nil {
		return adapter.Result{}, err
	}
	c, err := newRestClient(ctx, cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	for _, r := range def.Requests {
		m := def.Mapping.For(r.Name)
		err := c.fetch(ctx, r, 0, func(row map[string]any) error {
			items, err := m.Apply(row)
			if err != nil {
				return err
			}
			for _, it := range items {
				if err := out.Emit(it); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return adapter.Result{}, err
		}
	}
	if !def.IsComplete() {
		return adapter.Result{Types: []string{}}, nil
	}
	return adapter.Result{Types: def.Types()}, nil
}
