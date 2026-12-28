package adapters

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
	"github.com/charlesgibbons/taisclann/backend/internal/mcpclient"
)

// runMCPCall makes one call of a definition: once, or for each row of an
// earlier call, fetching every page.
func runMCPCall(ctx context.Context, c *mcpclient.Client, tool mcpclient.Tool, call mcpCall, got map[string][]map[string]any) ([]map[string]any, error) {
	if call.Each == "" {
		args, err := callArguments(tool, call, nil)
		if err != nil {
			return nil, fmt.Errorf("call %s: %v", call.Name, err)
		}
		return pagedCall(ctx, c, tool, call, args)
	}
	parents := got[call.Each]
	most := call.MaxEach
	if most <= 0 {
		most = 500
	}
	var out []map[string]any
	for i, parent := range parents {
		if i >= most {
			break
		}
		args, err := callArguments(tool, call, parent)
		if err != nil {
			return nil, fmt.Errorf("call %s: %v", call.Name, err)
		}
		rows, err := pagedCall(ctx, c, tool, call, args)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			r["_from"] = parent
			out = append(out, r)
		}
	}
	return out, nil
}

// callArguments builds a call's arguments, filled from a row for a repeated
// call, with names fitted to the tool's own.
func callArguments(tool mcpclient.Tool, call mcpCall, row map[string]any) (map[string]any, error) {
	props, required := schemaOf(tool)
	if call.Argument != "" {
		name := ""
		switch {
		case len(required) == 1:
			name = required[0]
		case len(props) == 1:
			for k := range props {
				name = k
			}
		default:
			return nil, fmt.Errorf("%s takes several arguments (%s): name them under arguments", tool.Name, schemaSummary(tool))
		}
		var v any = call.Argument
		if row != nil {
			v = adapter.Render(call.Argument, row)
		}
		return map[string]any{name: v}, nil
	}
	args := map[string]any{}
	for k, v := range call.Arguments {
		if row != nil {
			v = renderValue(v, row)
		}
		args[fitName(k, props)] = v
	}
	return args, nil
}

func renderValue(v any, row map[string]any) any {
	switch t := v.(type) {
	case string:
		if strings.Contains(t, "{") {
			return adapter.Render(t, row)
		}
		return t
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = renderValue(x, row)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k, x := range t {
			out[k] = renderValue(x, row)
		}
		return out
	}
	return v
}

func schemaOf(tool mcpclient.Tool) (map[string]any, []string) {
	props, _ := tool.InputSchema["properties"].(map[string]any)
	var req []string
	if r, ok := tool.InputSchema["required"].([]any); ok {
		for _, x := range r {
			if s, ok := x.(string); ok {
				req = append(req, s)
			}
		}
	}
	return props, req
}

// schemaSummary names a tool's arguments, required ones marked, for
// messages that help fix a definition.
func schemaSummary(tool mcpclient.Tool) string {
	props, req := schemaOf(tool)
	if len(props) == 0 {
		return "no arguments it describes"
	}
	need := map[string]bool{}
	for _, r := range req {
		need[r] = true
	}
	names := make([]string, 0, len(props))
	for k, p := range props {
		t := ""
		if m, ok := p.(map[string]any); ok {
			t, _ = m["type"].(string)
		}
		n := k
		if t != "" {
			n += " (" + t + ")"
		}
		if need[k] {
			n += " required"
		}
		names = append(names, n)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// fitName matches an argument name to the tool's own spelling of it, so a
// definition written as page_size works with pageSize and the reverse.
func fitName(name string, props map[string]any) string {
	if _, ok := props[name]; ok || len(props) == 0 {
		return name
	}
	want := squash(name)
	for k := range props {
		if squash(k) == want {
			return k
		}
	}
	return name
}

func squash(s string) string {
	return strings.ToLower(strings.NewReplacer("_", "", "-", "", ".", "").Replace(s))
}

// pagedCall calls a tool, page after page when the call says how.
func pagedCall(ctx context.Context, c *mcpclient.Client, tool mcpclient.Tool, call mcpCall, args map[string]any) ([]map[string]any, error) {
	p := call.Page
	if p == nil {
		res, err := c.Call(ctx, call.Tool, args)
		if err != nil {
			return nil, err
		}
		return rowsOf(res, call)
	}
	props, _ := schemaOf(tool)
	most := p.Max
	if most <= 0 {
		most = 50000
	}
	limitArg, offsetArg, tokenArg := fitName(p.Limit, props), fitName(p.Offset, props), fitName(p.Token, props)
	if p.Limit != "" && p.Size > 0 {
		args[limitArg] = p.Size
	}
	var all, prev []map[string]any
	offset, token := 0, ""
	for page := 0; page < 2000; page++ {
		if p.Offset != "" {
			args[offsetArg] = offset
		}
		if p.Token != "" {
			if token == "" {
				delete(args, tokenArg)
			} else {
				args[tokenArg] = token
			}
		}
		res, err := c.Call(ctx, call.Tool, args)
		if err != nil {
			return nil, err
		}
		rows, err := rowsOf(res, call)
		if err != nil {
			return nil, err
		}
		// A server that ignores the offset sends the same page again.
		if page > 0 && len(rows) > 0 && len(prev) > 0 && fmt.Sprint(rows[0]) == fmt.Sprint(prev[0]) {
			break
		}
		prev = rows
		all = append(all, rows...)
		if len(all) >= most || len(rows) == 0 {
			break
		}
		doc, _ := res.JSON()
		doc = adapter.Normalise(doc)
		if p.More != "" {
			if v := lookupAny(doc, p.More); v == false || strings.EqualFold(adapter.ToString(v), "false") {
				break
			}
		}
		if p.Next != "" {
			n := lookupAny(doc, p.Next)
			ns := strings.TrimSpace(adapter.ToString(n))
			if n == nil || ns == "" || ns == "0" {
				break
			}
			if p.Token != "" {
				if ns == token {
					break
				}
				token = ns
				continue
			}
			next, err := strconv.Atoi(strings.TrimSuffix(ns, ".0"))
			if err != nil || next <= offset {
				break
			}
			offset = next
			continue
		}
		if p.Offset == "" || (p.Size > 0 && len(rows) < p.Size) {
			break
		}
		offset += len(rows)
	}
	if len(all) > most {
		all = all[:most]
	}
	return all, nil
}

// itemMerger joins items with the same type and key, as repeated calls can
// name the same thing more than once (a server in several services' maps).
type itemMerger struct {
	order []string
	byKey map[string]*adapter.Item
}

func newItemMerger() *itemMerger { return &itemMerger{byKey: map[string]*adapter.Item{}} }

func (m *itemMerger) add(it adapter.Item) {
	k := it.Type + "\x00" + it.Key
	cur, ok := m.byKey[k]
	if !ok {
		c := it
		c.Data = map[string]any{}
		for f, v := range it.Data {
			c.Data[f] = v
		}
		m.byKey[k] = &c
		m.order = append(m.order, k)
		return
	}
	for f, v := range it.Data {
		if old, has := cur.Data[f]; !has || old == nil || adapter.ToString(old) == "" {
			cur.Data[f] = v
		}
	}
	seen := map[adapter.Relation]bool{}
	for _, r := range cur.Relations {
		seen[r] = true
	}
	for _, r := range it.Relations {
		if !seen[r] {
			cur.Relations = append(cur.Relations, r)
			seen[r] = true
		}
	}
	seenM := map[adapter.Match]bool{}
	for _, x := range cur.Match {
		seenM[x] = true
	}
	for _, x := range it.Match {
		if !seenM[x] {
			cur.Match = append(cur.Match, x)
		}
	}
}

func (m *itemMerger) items() []adapter.Item {
	out := make([]adapter.Item, 0, len(m.order))
	for _, k := range m.order {
		out = append(out, *m.byKey[k])
	}
	return out
}

// mcpAuth gives the headers for an MCP server on the network.
func mcpAuth(ctx context.Context, cfg adapter.Config, hc *http.Client) (map[string]string, error) {
	h := map[string]string{}
	switch cfg.String("auth") {
	case "", "none":
	case "bearer":
		h["Authorization"] = "Bearer " + cfg.Secrets["token"]
	case "header":
		if cfg.String("headerName") == "" {
			return nil, errors.New("give the header name")
		}
		h[cfg.String("headerName")] = cfg.Secrets["token"]
	case "google":
		tok, err := googleTokenFor(ctx, hc, cfg.Secret("serviceAccountKey"), "", cfg.StringOr("scope", "https://www.googleapis.com/auth/cloud-platform"))
		if err != nil {
			return nil, err
		}
		h["Authorization"] = "Bearer " + tok
	case "oauth2":
		tok, err := clientCredentialsToken(ctx, hc, cfg.String("tokenUrl"), cfg.String("clientId"), cfg.Secret("clientSecret"), cfg.String("oauthScope"), cfg.Bool("allowHttp"))
		if err != nil {
			return nil, err
		}
		h["Authorization"] = "Bearer " + tok
	default:
		return nil, fmt.Errorf("unknown authentication %q", cfg.String("auth"))
	}
	return h, nil
}

// clientCredentialsToken gets an OAuth 2.0 access token for a service
// account (the client-credentials grant).
func clientCredentialsToken(ctx context.Context, hc *http.Client, tokenURL, clientID, secret, scope string, allowHTTP bool) (string, error) {
	u, err := url.Parse(tokenURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && !(allowHTTP && u.Scheme == "http")) {
		return "", errors.New("give the token address (https://…)")
	}
	if clientID == "" || secret == "" {
		return "", errors.New("give the client ID and secret")
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {secret}}
	if scope != "" {
		form.Set("scope", scope)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var t struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&t)
	if resp.StatusCode != 200 || t.AccessToken == "" {
		return "", fmt.Errorf("the token address refused (%d): %s %s", resp.StatusCode, t.Error, t.Description)
	}
	return t.AccessToken, nil
}

// lookupAny reads the first of several paths (a|b) that has a value: the
// same field is next_page_token on one server and nextPageToken on another.
func lookupAny(doc any, paths string) any {
	if !strings.Contains(paths, "|") {
		return adapter.LookupPath(doc, paths)
	}
	for _, p := range strings.Split(paths, "|") {
		if v := adapter.LookupPath(doc, strings.TrimSpace(p)); v != nil {
			return v
		}
	}
	return nil
}
