package adapters

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// Identity providers other than Entra ID: Okta and Google Workspace. Like the
// Entra ID adapter they find the SaaS people sign in to, who has it and which
// departments use it.

func init() {
	adapter.Register(oktaAdapter{})
	adapter.Register(googleAdapter{})
}

// usage accumulates people per app, and their departments.
type usage struct {
	users map[string]map[string]bool // app -> user IDs
	last  map[string]string          // app -> latest use, RFC 3339
}

func newUsage() *usage { return &usage{users: map[string]map[string]bool{}, last: map[string]string{}} }

func (u *usage) add(app, user, at string) {
	if u.users[app] == nil {
		u.users[app] = map[string]bool{}
	}
	u.users[app][user] = true
	if at > u.last[app] {
		u.last[app] = at
	}
}

// departments counts an app's users by department, keeping those with at
// least min, and returns the counts and the organisation relations.
func departments(source string, users map[string]bool, deptOf map[string]string, min int) (map[string]any, []Relation, []string) {
	counts := map[string]int{}
	for u := range users {
		if d := deptOf[u]; d != "" {
			counts[d]++
		}
	}
	out := map[string]any{}
	var rels []Relation
	var names []string
	for d, n := range counts {
		if n >= min {
			out[d] = float64(n)
			names = append(names, d)
		}
	}
	sort.Strings(names)
	for _, d := range names {
		rels = append(rels, Relation{Type: "used_by", ToType: "organisation", ToKey: source + ":department:" + strings.ToLower(d)})
	}
	return out, rels, names
}

// ---- Okta ----------------------------------------------------------------

type oktaAdapter struct{}

func (oktaAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "okta", Title: "Okta", Category: "Identity", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "The applications people sign in to through Okta, who is assigned to them, who used them recently and by department.",
		Types:       []string{"saas", "organisation"},
		Fields: []adapter.Field{
			{Key: "domain", Label: "Okta domain", Type: "url", Required: true, Group: "Connection", Placeholder: "https://example.okta.com"},
			{Key: "token", Label: "API token", Type: "secret", Required: true, Group: "Connection",
				Help: "Created by a read-only administrator under Security, API, Tokens. It acts with that administrator's rights."},
			{Key: "signInDays", Label: "Sign-ins to read (days)", Type: "number", Default: 30, Group: "Scope", Help: "For active users and last use; 0 to skip"},
			{Key: "minDepartmentUsers", Label: "Minimum users per department", Type: "number", Default: 3, Group: "Scope"},
			{Key: "allowHttp", Label: "Allow plain http://", Type: "bool", Default: false, Group: "Advanced", Help: "Only for test systems"},
		},
		Permissions: []adapter.Permission{{Name: "Read-only administrator", Detail: "An API token created by a read-only administrator reads applications, assignments, users and the system log"}},
		DocsURL:     "https://developer.okta.com/docs/reference/core-okta-api/",
	}
}

type oktaClient struct {
	base, token string
	hc          *http.Client
}

func newOkta(cfg adapter.Config) (*oktaClient, error) {
	d := strings.TrimSpace(cfg.String("domain"))
	if d != "" && !strings.Contains(d, "://") {
		d = "https://" + d // "example.okta.com" is how people write it
	}
	base, err := httpsBase(d, "Okta domain", cfg.Bool("allowHttp"))
	if err != nil {
		return nil, err
	}
	if cfg.Secret("token") == "" {
		return nil, errors.New("the API token is required")
	}
	return &oktaClient{base: base, token: cfg.Secret("token"), hc: client(2 * time.Minute)}, nil
}

// each follows Okta's Link-header paging, calling fn with each page's raw items.
func (o *oktaClient) each(ctx context.Context, path string, max int, fn func(json.RawMessage) error) error {
	next, n := o.base+path, 0
	for next != "" {
		if !strings.HasPrefix(next, o.base+"/") {
			return fmt.Errorf("Okta sent a next page on another host: %s", redactURL(next))
		}
		var page []json.RawMessage
		h, err := doJSON(ctx, o.hc, http.MethodGet, next, map[string]string{"Authorization": "SSWS " + o.token}, nil, &page)
		if err != nil {
			return err
		}
		for _, raw := range page {
			if err := fn(raw); err != nil {
				return err
			}
			if n++; max > 0 && n >= max {
				return nil
			}
		}
		next = ""
		if len(page) > 0 {
			next = nextLinkHeader(h, o.base)
		}
	}
	return nil
}

// Okta's own apps, which are not SaaS to record.
func oktaInternal(name string) bool {
	return strings.HasPrefix(name, "okta_") || name == "saasure" || name == "okta"
}

func (oktaAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
	o, err := newOkta(cfg)
	if err != nil {
		return []adapter.Check{{Name: "Settings", OK: false, Detail: err.Error()}}
	}
	var out []adapter.Check
	for _, p := range []struct{ name, path string }{{"Applications", "/api/v1/apps?limit=1"}, {"Users", "/api/v1/users?limit=1"}, {"System log", "/api/v1/logs?limit=1"}} {
		err := o.each(ctx, p.path, 1, func(json.RawMessage) error { return nil })
		out = append(out, check(p.name, err, "readable"))
		if isStatus(err, http.StatusUnauthorized) {
			break
		}
	}
	return out
}

func (oktaAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	o, err := newOkta(cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	deptOf := map[string]string{}
	err = o.each(ctx, "/api/v1/users?limit=200", 0, func(raw json.RawMessage) error {
		var u struct {
			ID      string
			Profile struct{ Department string }
		}
		if json.Unmarshal(raw, &u) == nil && u.Profile.Department != "" {
			deptOf[u.ID] = strings.TrimSpace(u.Profile.Department)
		}
		return nil
	})
	if err != nil {
		return adapter.Result{}, fmt.Errorf("users: %w", err)
	}
	type app struct {
		ID, Name, Label, Status, SignOnMode, Created string
	}
	var apps []app
	err = o.each(ctx, `/api/v1/apps?limit=200&filter=`+url.QueryEscape(`status eq "ACTIVE"`), 0, func(raw json.RawMessage) error {
		var a app
		if json.Unmarshal(raw, &a) == nil && !oktaInternal(a.Name) {
			apps = append(apps, a)
		}
		return nil
	})
	if err != nil {
		return adapter.Result{}, fmt.Errorf("applications: %w", err)
	}
	assigned := map[string]int{}
	for _, a := range apps {
		n := 0
		err := o.each(ctx, "/api/v1/apps/"+url.PathEscape(a.ID)+"/users?limit=500", 0, func(json.RawMessage) error { n++; return nil })
		if err != nil {
			return adapter.Result{}, fmt.Errorf("assignments for %s: %w", a.Label, err)
		}
		assigned[a.ID] = n
	}
	days := cfg.Int("signInDays", 30)
	use := newUsage()
	if days > 0 {
		since := time.Now().UTC().AddDate(0, 0, -days).Format(time.RFC3339)
		q := url.Values{"since": {since}, "limit": {"1000"}, "filter": {`eventType eq "user.authentication.sso"`}}
		err := o.each(ctx, "/api/v1/logs?"+q.Encode(), 200000, func(raw json.RawMessage) error {
			var e struct {
				Published string
				Actor     struct{ ID string }
				Outcome   struct{ Result string }
				Target    []struct{ ID, Type string }
			}
			if json.Unmarshal(raw, &e) != nil || (e.Outcome.Result != "" && e.Outcome.Result != "SUCCESS") {
				return nil
			}
			for _, t := range e.Target {
				if t.Type == "AppInstance" {
					use.add(t.ID, e.Actor.ID, e.Published)
				}
			}
			return nil
		})
		if err != nil {
			return adapter.Result{}, fmt.Errorf("system log: %w", err)
		}
	}
	min := cfg.Int("minDepartmentUsers", 3)
	var items []Item
	depts := map[string]bool{}
	for _, a := range apps {
		data := map[string]any{"name": a.Label, "signInMethod": a.SignOnMode, "assignedUsers": float64(assigned[a.ID])}
		it := Item{Type: "saas", Key: "okta:app:" + a.ID, Match: []Match{{Field: "name", Value: a.Label}}}
		if days > 0 {
			data["activeUsers"] = float64(len(use.users[a.ID]))
			data["activeUsersPeriodDays"] = float64(days)
			if l := use.last[a.ID]; l != "" {
				data["lastUsed"] = l[:10]
			}
			counts, rels, names := departments("okta", use.users[a.ID], deptOf, min)
			if len(counts) > 0 {
				data["departmentUsers"] = counts
			}
			it.Relations = rels
			for _, d := range names {
				depts[d] = true
			}
		}
		it.Data = compact(data)
		items = append(items, it)
	}
	for _, d := range sortedKeys(depts) {
		items = append(items, deptItem("okta", d))
	}
	return adapter.Result{Types: []string{"saas", "organisation"}}, emitAll(out, items)
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---- Google Workspace ----------------------------------------------------

type googleAdapter struct{}

func (googleAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "google-workspace", Title: "Google Workspace", Category: "Identity", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "The third-party apps people have signed in to with Google (OAuth grants), how many people use each and by department.",
		Types:       []string{"saas", "organisation"},
		Fields: []adapter.Field{
			{Key: "serviceAccountKey", Label: "Service account key (JSON)", Type: "secret", Required: true, Group: "Connection",
				Help: "The JSON key of a service account with domain-wide delegation for the scopes below"},
			{Key: "adminEmail", Label: "Administrator to act as", Type: "text", Required: true, Group: "Connection", Placeholder: "it-admin@example.org",
				Help: "A Workspace administrator who can read users and their app grants"},
			{Key: "customer", Label: "Customer ID", Type: "text", Default: "my_customer", Group: "Advanced"},
			{Key: "minUsers", Label: "Minimum users per app", Type: "number", Default: 3, Group: "Scope", Help: "Apps fewer people have granted access to are left out"},
			{Key: "minDepartmentUsers", Label: "Minimum users per department", Type: "number", Default: 3, Group: "Scope"},
			{Key: "includeNative", Label: "Include desktop and mobile apps", Type: "bool", Default: false, Group: "Scope"},
			{Key: "maxUsers", Label: "At most this many users", Type: "number", Default: 20000, Group: "Advanced", Help: "Each user's grants is one request"},
			{Key: "apiUrl", Label: "Admin API URL", Type: "url", Default: "https://admin.googleapis.com", Group: "Advanced"},
		},
		Permissions: []adapter.Permission{
			{Name: "Domain-wide delegation", Detail: "In the Admin console, Security, API controls: the service account's client ID with https://www.googleapis.com/auth/admin.directory.user.readonly and https://www.googleapis.com/auth/admin.directory.user.security"},
		},
		DocsURL: "https://developers.google.com/admin-sdk/directory/reference/rest/v1/tokens",
	}
}

var googleScopes = "https://www.googleapis.com/auth/admin.directory.user.readonly https://www.googleapis.com/auth/admin.directory.user.security"

type serviceAccountKey struct {
	ClientEmail string `json:"client_email"`
	PrivateKey  string `json:"private_key"`
	TokenURI    string `json:"token_uri"`
}

// googleToken signs a JWT with the service account's key and exchanges it
// for an access token acting as the administrator (domain-wide delegation).
func googleToken(ctx context.Context, hc *http.Client, keyJSON, subject string) (string, error) {
	return googleTokenFor(ctx, hc, keyJSON, subject, googleScopes)
}

// googleTokenFor is googleToken with a scope of its own; subject may be
// empty, for the service account acting as itself.
func googleTokenFor(ctx context.Context, hc *http.Client, keyJSON, subject, scope string) (string, error) {
	var k serviceAccountKey
	if err := json.Unmarshal([]byte(keyJSON), &k); err != nil || k.ClientEmail == "" || k.PrivateKey == "" {
		return "", errors.New("the service account key is not a Google JSON key")
	}
	if k.TokenURI == "" {
		k.TokenURI = "https://oauth2.googleapis.com/token"
	}
	block, _ := pem.Decode([]byte(k.PrivateKey))
	if block == nil {
		return "", errors.New("the service account key has no private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return "", fmt.Errorf("the service account's private key: %v", err)
	}
	priv, ok := parsed.(*rsa.PrivateKey)
	if !ok {
		return "", errors.New("the service account's private key is not RSA")
	}
	now := time.Now().Unix()
	enc := base64.RawURLEncoding
	header := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	c := map[string]any{"iss": k.ClientEmail, "scope": scope, "aud": k.TokenURI, "iat": now, "exp": now + 3600}
	if subject != "" {
		c["sub"] = subject
	}
	claims, _ := json.Marshal(c)
	signing := header + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		return "", err
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {signing + "." + enc.EncodeToString(sig)}}
	var t struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		Desc        string `json:"error_description"`
	}
	_, err = doJSON(ctx, hc, http.MethodPost, k.TokenURI, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, strings.NewReader(form.Encode()), &t)
	if err != nil {
		var ae *apiError
		if errors.As(err, &ae) {
			_ = json.Unmarshal([]byte(ae.Body), &t)
			if t.Error != "" {
				return "", fmt.Errorf("Google refused the service account: %s %s (check domain-wide delegation and the administrator)", t.Error, t.Desc)
			}
		}
		return "", err
	}
	return t.AccessToken, nil
}

type googleClient struct {
	base, token string
	hc          *http.Client
}

func newGoogle(ctx context.Context, cfg adapter.Config) (*googleClient, error) {
	if cfg.String("adminEmail") == "" {
		return nil, errors.New("the administrator's email address is required")
	}
	hc := client(2 * time.Minute)
	tok, err := googleToken(ctx, hc, cfg.Secret("serviceAccountKey"), cfg.String("adminEmail"))
	if err != nil {
		return nil, err
	}
	return &googleClient{base: strings.TrimRight(cfg.StringOr("apiUrl", "https://admin.googleapis.com"), "/"), token: tok, hc: hc}, nil
}

func (g *googleClient) get(ctx context.Context, path string, out any) error {
	_, err := doJSON(ctx, g.hc, http.MethodGet, g.base+path, map[string]string{"Authorization": "Bearer " + g.token}, nil, out)
	return err
}

func (googleAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
	g, err := newGoogle(ctx, cfg)
	if err != nil {
		return []adapter.Check{{Name: "Sign in with the service account", OK: false, Detail: err.Error()}}
	}
	out := []adapter.Check{{Name: "Sign in with the service account", OK: true, Detail: "acting as " + cfg.String("adminEmail")}}
	var users struct {
		Users []struct{ PrimaryEmail string }
	}
	q := url.Values{"customer": {cfg.StringOr("customer", "my_customer")}, "maxResults": {"1"}}
	err = g.get(ctx, "/admin/directory/v1/users?"+q.Encode(), &users)
	out = append(out, check("Users (admin.directory.user.readonly)", err, "readable"))
	if err == nil && len(users.Users) > 0 {
		err = g.get(ctx, "/admin/directory/v1/users/"+url.PathEscape(users.Users[0].PrimaryEmail)+"/tokens", &struct{}{})
		out = append(out, check("App grants (admin.directory.user.security)", err, "readable"))
	}
	return out
}

func (googleAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	g, err := newGoogle(ctx, cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	type user struct {
		ID, PrimaryEmail, OrgUnitPath string
		Suspended                     bool
		Organizations                 []struct{ Department string }
	}
	var users []user
	q := url.Values{"customer": {cfg.StringOr("customer", "my_customer")}, "maxResults": {"500"}, "projection": {"full"}}
	maxUsers := cfg.Int("maxUsers", 20000)
	for page := ""; ; {
		if page != "" {
			q.Set("pageToken", page)
		}
		var r struct {
			Users         []user
			NextPageToken string
		}
		if err := g.get(ctx, "/admin/directory/v1/users?"+q.Encode(), &r); err != nil {
			return adapter.Result{}, fmt.Errorf("users: %w", err)
		}
		for _, u := range r.Users {
			if !u.Suspended {
				users = append(users, u)
			}
		}
		if page = r.NextPageToken; page == "" || len(users) >= maxUsers {
			break
		}
	}
	deptOf := map[string]string{}
	for _, u := range users {
		d := ""
		for _, o := range u.Organizations {
			if d = strings.TrimSpace(o.Department); d != "" {
				break
			}
		}
		if d == "" && u.OrgUnitPath != "" && u.OrgUnitPath != "/" {
			d = u.OrgUnitPath[strings.LastIndex(u.OrgUnitPath, "/")+1:] // the organisational unit's own name
		}
		deptOf[u.ID] = d
	}
	type app struct {
		name   string
		users  map[string]bool
		scopes map[string]bool
	}
	apps := map[string]*app{}
	native := cfg.Bool("includeNative")
	for i, u := range users {
		if i >= maxUsers {
			break
		}
		var r struct {
			Items []struct {
				ClientID, DisplayText string
				Scopes                []string
				NativeApp, Anonymous  bool
			}
		}
		if err := g.get(ctx, "/admin/directory/v1/users/"+url.PathEscape(u.PrimaryEmail)+"/tokens", &r); err != nil {
			if isStatus(err, http.StatusNotFound) {
				continue // the user has gone since the list was read
			}
			return adapter.Result{}, fmt.Errorf("app grants: %w", err)
		}
		for _, t := range r.Items {
			if t.Anonymous || (t.NativeApp && !native) || t.DisplayText == "" {
				continue
			}
			a := apps[t.ClientID]
			if a == nil {
				a = &app{name: t.DisplayText, users: map[string]bool{}, scopes: map[string]bool{}}
				apps[t.ClientID] = a
			}
			a.users[u.ID] = true
			for _, s := range t.Scopes {
				a.scopes[s] = true
			}
		}
	}
	min, minDept := cfg.Int("minUsers", 3), cfg.Int("minDepartmentUsers", 3)
	var items []Item
	depts := map[string]bool{}
	ids := make([]string, 0, len(apps))
	for id := range apps {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		a := apps[id]
		if len(a.users) < min {
			continue
		}
		counts, rels, names := departments("google", a.users, deptOf, minDept)
		data := map[string]any{"name": a.name, "signInMethod": "Sign in with Google", "grantedUsers": float64(len(a.users)),
			"googleScopes": strings.Join(sortedKeys(a.scopes), " ")}
		if len(counts) > 0 {
			data["departmentUsers"] = counts
		}
		for _, d := range names {
			depts[d] = true
		}
		items = append(items, Item{Type: "saas", Key: "google:oauth:" + id, Data: data, Relations: rels, Match: []Match{{Field: "name", Value: a.name}}})
	}
	for _, d := range sortedKeys(depts) {
		items = append(items, deptItem("google", d))
	}
	return adapter.Result{Types: []string{"saas", "organisation"}}, emitAll(out, items)
}
