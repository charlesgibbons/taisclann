package adapters

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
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
//	      type: next-url         # next-url | link-header | offset | page | cursor | body-cursor | body-offset | none
//	      path: links.next       # next-url, cursor, body-cursor: where the next URL or cursor is
//	      param: offset          # offset, page and cursor: the query parameter
//	      size: 500              # offset and page: page size
//	      start: 0               # page: the first page number (default 1)
//	      set:                   # body-cursor, body-offset: body fields to set for the next page;
//	        variables.page.cursor: "{cursor}"   # "{cursor}" is replaced (body-offset: by the number of rows so far)
//	    headers: {api-key: "${secret:apiKey}"}  # ${secret:name} puts in a connection secret
//	  - name: links              # a lookup: its rows are not mapped, but joined
//	    path: /api/v1/links      # onto other requests' rows first
//	    lookup: true
//	    items: data
//	  - name: hosts
//	    path: /api/v1/hosts
//	    join:                    # row.linked = the "to" of every links row
//	      - {request: links, from: from, on: id, value: to, as: linked}   # whose "from" equals this row's id (comma-separated)
//	  - name: objects
//	    path: /api/objects
//	    items: objects           # an object of objects is read as its values, each with _key
//	    flatten:                 # turn nested attributes into plain fields
//	      - {path: attributes, key: name, value: "values.0.displayValue", as: attr}   # a list of name/value pairs
//	      - {path: type_fields, trimSuffix: "_[0-9]+$", as: tf}                     # an object whose keys carry an ID
//	                             # keys become lower case with underscores: attr.ip_address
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
			{Key: "auth", Label: "Authentication", Type: "select", Options: []string{"none", "bearer", "header", "basic", "oauth2", "login"}, Default: "none", Group: "Connection",
				Help: "login posts the user name and password to a sign-in address and sends the token it returns"},
			{Key: "headerName", Label: "Header name", Type: "text", Placeholder: "X-API-Key (or Authorization for login)", ShowIf: "auth=header|login", Group: "Connection"},
			{Key: "token", Label: "Token or API key", Type: "secret", ShowIf: "auth=bearer|header", Group: "Connection"},
			{Key: "username", Label: "User name", Type: "text", ShowIf: "auth=basic|login", Group: "Connection"},
			{Key: "password", Label: "Password", Type: "secret", ShowIf: "auth=basic|login", Group: "Connection"},
			{Key: "loginUrl", Label: "Sign-in address", Type: "text", ShowIf: "auth=login", Group: "Connection", Placeholder: "/api/jwt/login"},
			{Key: "loginTokenPath", Label: "Token in the answer (JSON path; empty for the whole answer)", Type: "text", ShowIf: "auth=login", Group: "Connection"},
			{Key: "tokenPrefix", Label: "Before the token", Type: "text", ShowIf: "auth=login", Group: "Connection", Placeholder: "AR-JWT "},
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
		Type  string         `json:"type"`
		Path  string         `json:"path"`
		Param string         `json:"param"`
		Size  int            `json:"size"`
		Start *int           `json:"start"`
		Set   map[string]any `json:"set"`
	} `json:"paginate"`
	MaxPages int           `json:"maxPages"`
	Lookup   bool          `json:"lookup"`
	Join     []restJoin    `json:"join"`
	Flatten  []restFlatten `json:"flatten"`
}

// restFlatten makes nested attributes plain fields of a row, as row[As]:
// from a list of objects (each gives Key's value as the name and Value's
// as the value), or from an object whose keys TrimSuffix shortens.
type restFlatten struct {
	Path       string `json:"path"`
	As         string `json:"as"`
	Key        string `json:"key"`
	Value      string `json:"value"`
	TrimSuffix string `json:"trimSuffix"`
	re         *regexp.Regexp
}

var nonWord = regexp.MustCompile(`[^a-z0-9]+`)

var secretRef = regexp.MustCompile(`\$\{secret:([A-Za-z0-9_]+)\}`)

func fieldKey(s string) string {
	return strings.Trim(nonWord.ReplaceAllString(strings.ToLower(s), "_"), "_")
}

func (f restFlatten) apply(row map[string]any) {
	out := map[string]any{}
	switch v := adapter.LookupPath(row, f.Path).(type) {
	case []any:
		for _, x := range v {
			el, ok := x.(map[string]any)
			if !ok {
				continue
			}
			k := fieldKey(adapter.ToString(adapter.LookupPath(el, f.Key)))
			if k == "" {
				continue
			}
			val := adapter.LookupPath(el, f.Value)
			if prev, ok := out[k]; ok && val != nil {
				out[k] = adapter.ToString(prev) + ", " + adapter.ToString(val)
			} else {
				out[k] = val
			}
		}
	case map[string]any:
		for k, x := range v {
			if f.re != nil {
				k = f.re.ReplaceAllString(k, "")
			}
			if k = fieldKey(k); k != "" {
				out[k] = x
			}
		}
	default:
		return
	}
	row[f.As] = out
}

// restJoin adds to each row of a request the Value of every row of a lookup
// request whose From equals this row's On, comma-separated, as field As.
type restJoin struct {
	Request string `json:"request"`
	From    string `json:"from"`
	On      string `json:"on"`
	Value   string `json:"value"`
	As      string `json:"as"`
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
		if r.Paginate.Type == "body-cursor" && (r.Paginate.Path == "" || len(r.Paginate.Set) == 0 || strings.ToUpper(r.Method) != "POST") {
			return d, fmt.Errorf("request %s: body-cursor paging needs method POST, a path to the cursor and the body fields to set", d.Requests[i].Name)
		}
	}
	lookups := map[string]bool{}
	for _, r := range d.Requests {
		if r.Lookup {
			lookups[r.Name] = true
		}
	}
	for _, r := range d.Requests {
		for _, j := range r.Join {
			if !lookups[j.Request] {
				return d, fmt.Errorf("request %s: joins %q, which is not a lookup request", r.Name, j.Request)
			}
			if j.From == "" || j.On == "" || j.Value == "" || j.As == "" {
				return d, fmt.Errorf("request %s: a join needs request, from, on, value and as", r.Name)
			}
		}
		if r.Lookup && len(r.Join) > 0 {
			return d, fmt.Errorf("request %s: a lookup cannot itself join", r.Name)
		}
	}
	for ri := range d.Requests {
		for fi, f := range d.Requests[ri].Flatten {
			if f.Path == "" || f.As == "" {
				return d, fmt.Errorf("request %s: flatten needs a path and as", d.Requests[ri].Name)
			}
			if f.TrimSuffix != "" {
				re, err := regexp.Compile(f.TrimSuffix)
				if err != nil {
					return d, fmt.Errorf("request %s: trimSuffix: %v", d.Requests[ri].Name, err)
				}
				d.Requests[ri].Flatten[fi].re = re
			}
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
	if cfg.String("auth") == "login" {
		if err := c.login(ctx); err != nil {
			return nil, err
		}
	}
	if cfg.String("auth") == "oauth2" {
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {cfg.String("clientId")}, "client_secret": {cfg.Secret("clientSecret")}}
		if cfg.String("oauthGrant") == "refresh_token" {
			// Products that give a long-lived refresh token (Flexera One).
			form = url.Values{"grant_type": {"refresh_token"}, "refresh_token": {cfg.Secret("refreshToken")}}
		}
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

// login signs in by posting the user name and password as a form to
// loginUrl, and keeps the token from the answer (the whole body, or the
// JSON field at loginTokenPath), sent as headerName: tokenPrefix + token.
// BMC Helix works this way.
func (c *restClient) login(ctx context.Context) error {
	u, err := c.resolve(c.cfg.StringOr("loginUrl", "/api/jwt/login"))
	if err != nil {
		return err
	}
	form := url.Values{"username": {c.cfg.String("username")}, "password": {c.cfg.Secret("password")}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("signing in failed (%s): check the user name and password", resp.Status)
	}
	tok := strings.TrimSpace(string(raw))
	if p := c.cfg.String("loginTokenPath"); p != "" {
		var doc any
		if json.Unmarshal(raw, &doc) != nil {
			return errors.New("signing in did not return JSON")
		}
		tok = adapter.ToString(adapter.LookupPath(doc, p))
	}
	if tok == "" || len(tok) > 16<<10 || strings.ContainsAny(tok, "\r\n") {
		return errors.New("signing in returned no token")
	}
	c.bearer = tok
	return nil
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
		// Keep the base URL's path, and the reference's own query string.
		u.Path = strings.TrimRight(c.base.Path, "/") + u.Path
	}
	if u.Host != c.base.Host || u.Scheme != c.base.Scheme {
		return nil, fmt.Errorf("refusing to follow %s: it is not on %s", u.Redacted(), c.base.Host)
	}
	return u, nil
}

func (c *restClient) do(ctx context.Context, r restRequest, u *url.URL, payload any) (any, http.Header, error) {
	method := strings.ToUpper(r.Method)
	if method == "" {
		method = "GET"
	}
	var body io.Reader
	if payload != nil && method == "POST" {
		b, _ := json.Marshal(payload)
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
			// ${secret:name} puts in one of the connection's secrets, for
			// products that want more than one header (such as Axonius).
			v = secretRef.ReplaceAllStringFunc(v, func(m string) string { return c.cfg.Secret(secretRef.FindStringSubmatch(m)[1]) })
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
		case "login":
			prefix := c.cfg.String("tokenPrefix")
			if prefix != "" && !strings.HasSuffix(prefix, "=") && !strings.HasSuffix(prefix, ":") {
				prefix += " " // "AR-JWT" or "Bearer" are followed by a space
			}
			req.Header.Set(c.cfg.StringOr("headerName", "Authorization"), prefix+c.bearer)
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
			if payload != nil && method == "POST" {
				b, _ := json.Marshal(payload)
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
	start := 1
	if p.Start != nil {
		start = *p.Start
	}
	payload := r.Body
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
		q.Set(p.Param, strconv.Itoa(start))
	case "body-offset":
		var err error
		if payload, err = withCursor(payload, p.Set, "#0"); err != nil {
			return fmt.Errorf("request %s: %v", r.Name, err)
		}
	}
	u.RawQuery = q.Encode()
	maxPages := r.MaxPages
	if maxPages <= 0 {
		maxPages = 1000
	}
	rows, offset, page := 0, 0, start
	// A page shorter than asked for is the last, unless the server caps
	// its pages below the size asked for: then only a page shorter than
	// the largest seen, or an empty one, is.
	largest := 0
	last := func(n int) bool {
		largest = max(largest, n)
		return n == 0 || (p.Size > 0 && n < min(p.Size, largest))
	}
	// An API that ignores the paging parameter sends the same page every
	// time; stop at the second copy rather than fetch it maxPages times.
	var prevPage [32]byte
	for n := 0; n < maxPages; n++ {
		doc, hdr, err := c.do(ctx, r, u, payload)
		if err != nil {
			return err
		}
		found := adapter.LookupPath(doc, r.Items)
		list, ok := found.([]any)
		if obj, isObj := found.(map[string]any); !ok && isObj && r.Items != "" {
			// An object of objects (iTop's "objects"): its values, in key order.
			keys := make([]string, 0, len(obj))
			for k := range obj {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if m, isMap := obj[k].(map[string]any); isMap {
					m["_key"] = k
					list = append(list, m)
				}
			}
			ok = true
		}
		if !ok {
			if r.Items == "" {
				if m, isMap := doc.(map[string]any); isMap {
					list = []any{m}
				}
			} else {
				return fmt.Errorf("request %s: no list at %q in the response", r.Name, r.Items)
			}
		}
		if p.Type != "" && len(list) > 0 {
			raw, _ := json.Marshal(list)
			h := sha256.Sum256(raw)
			if n > 0 && h == prevPage {
				hint := ""
				if p.Param != "" {
					hint = fmt.Sprintf(" (does the API take %q?)", p.Param)
				}
				return fmt.Errorf("request %s: page %d is the same as the page before; check the pagination settings%s", r.Name, n+1, hint)
			}
			prevPage = h
		}
		for _, x := range list {
			if m, ok := x.(map[string]any); ok {
				for _, f := range r.Flatten {
					f.apply(m)
				}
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
			if last(len(list)) {
				return nil
			}
			offset += len(list)
			q := u.Query()
			q.Set(p.Param, strconv.Itoa(offset))
			u.RawQuery = q.Encode()
			continue
		case "page":
			if last(len(list)) {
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
		case "body-offset":
			if last(len(list)) {
				return nil
			}
			offset += len(list)
			if payload, err = withCursor(payload, p.Set, "#"+strconv.Itoa(offset)); err != nil {
				return fmt.Errorf("request %s: %v", r.Name, err)
			}
			continue
		case "body-cursor":
			cur := adapter.ToString(adapter.LookupPath(doc, p.Path))
			if cur == "" || len(list) == 0 {
				return nil
			}
			if payload, err = withCursor(payload, p.Set, cur); err != nil {
				return fmt.Errorf("request %s: %v", r.Name, err)
			}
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

// withCursor returns a copy of body with each dotted path in set given its
// value, "{cursor}" in a value being replaced by cur.
func withCursor(body any, set map[string]any, cur string) (any, error) {
	b, _ := json.Marshal(body)
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil || out == nil {
		return nil, errors.New("body-cursor paging needs a JSON object body")
	}
	for path, v := range set {
		if s, ok := v.(string); ok {
			if n, err := strconv.Atoi(strings.TrimPrefix(cur, "#")); s == "{cursor}" && strings.HasPrefix(cur, "#") && err == nil {
				v = n // body-offset: a number where the whole value is the offset
			} else {
				v = strings.ReplaceAll(s, "{cursor}", strings.TrimPrefix(cur, "#"))
			}
		}
		m := out
		parts := strings.Split(path, ".")
		for _, k := range parts[:len(parts)-1] {
			next, ok := m[k].(map[string]any)
			if !ok {
				next = map[string]any{}
				m[k] = next
			}
			m = next
		}
		m[parts[len(parts)-1]] = v
	}
	return out, nil
}

// loadLookups fetches the rows of every lookup request, by request name.
func (c *restClient) loadLookups(ctx context.Context, def restDefinition) (map[string][]map[string]any, error) {
	out := map[string][]map[string]any{}
	for _, r := range def.Requests {
		if !r.Lookup {
			continue
		}
		rows := []map[string]any{}
		if err := c.fetch(ctx, r, 0, func(row map[string]any) error { rows = append(rows, row); return nil }); err != nil {
			return nil, err
		}
		out[r.Name] = rows
	}
	return out, nil
}

// joiner applies a request's joins to its rows.
func joiner(r restRequest, lookups map[string][]map[string]any) func(map[string]any) {
	if len(r.Join) == 0 {
		return func(map[string]any) {}
	}
	type index map[string][]string
	idx := make([]index, len(r.Join))
	for i, j := range r.Join {
		idx[i] = index{}
		for _, row := range lookups[j.Request] {
			from := adapter.ToString(adapter.LookupPath(row, j.From))
			if v := adapter.ToString(adapter.LookupPath(row, j.Value)); from != "" && v != "" {
				idx[i][from] = append(idx[i][from], v)
			}
		}
	}
	return func(row map[string]any) {
		for i, j := range r.Join {
			row[j.As] = strings.Join(idx[i][adapter.ToString(adapter.LookupPath(row, j.On))], ",")
		}
	}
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
	def, err := parseRestDefinition(cfg.String("definition"))
	if err != nil {
		return []adapter.Check{{Name: "Definition", OK: false, Detail: err.Error()}}
	}
	return restCheck(ctx, cfg, def, []adapter.Check{{Name: "Definition", OK: true, Detail: fmt.Sprintf("%d request(s), %d mapping rule(s)", len(def.Requests), len(def.Items))}})
}

// restCheck connects and asks each request for one row. Adapters built on
// the REST adapter use it with their own definition.
func restCheck(ctx context.Context, cfg adapter.Config, def restDefinition, out []adapter.Check) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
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
	return restCollect(ctx, cfg, def, out)
}

// restCollect runs a definition: lookups first, then each request's rows,
// joined and mapped.
func restCollect(ctx context.Context, cfg adapter.Config, def restDefinition, out adapter.Emitter) (adapter.Result, error) {
	c, err := newRestClient(ctx, cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	lookups, err := c.loadLookups(ctx, def)
	if err != nil {
		return adapter.Result{}, err
	}
	for _, r := range def.Requests {
		if r.Lookup {
			continue
		}
		m := def.Mapping.For(r.Name)
		join := joiner(r, lookups)
		err := c.fetch(ctx, r, 0, func(row map[string]any) error {
			join(row)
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
