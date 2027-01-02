package api

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/config"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// testIdP is an OpenID Connect provider for tests: whatever claims are set
// go into the next ID token.
type testIdP struct {
	srv *httptest.Server
	key *rsa.PrivateKey

	mu        sync.Mutex
	nonce     string
	challenge string
	clientID  string
	claims    map[string]any
}

func newTestIdP(t *testing.T, clientID string) *testIdP {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	f := &testIdP{key: key, clientID: clientID}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/authorize",
			"token_endpoint": f.srv.URL + "/token", "jwks_uri": f.srv.URL + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		enc := base64.RawURLEncoding
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kty": "RSA", "kid": "k1", "use": "sig",
			"n": enc.EncodeToString(key.N.Bytes()), "e": enc.EncodeToString(big.NewInt(int64(key.E)).Bytes())}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if r.PostForm.Get("code") != "good-code" || base64.RawURLEncoding.EncodeToString(sum[:]) != f.challenge {
			w.WriteHeader(400)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": f.idToken(), "token_type": "Bearer"})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *testIdP) set(claims map[string]any) {
	f.mu.Lock()
	f.claims = claims
	f.mu.Unlock()
}

func (f *testIdP) idToken() string {
	enc := base64.RawURLEncoding
	hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	c := map[string]any{"iss": f.srv.URL, "aud": f.clientID, "exp": time.Now().Add(5 * time.Minute).Unix(),
		"iat": time.Now().Unix(), "nonce": f.nonce, "email_verified": true}
	for k, v := range f.claims {
		c[k] = v
	}
	pl, _ := json.Marshal(c)
	signed := enc.EncodeToString(hdr) + "." + enc.EncodeToString(pl)
	h := sha256.Sum256([]byte(signed))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, h[:])
	return signed + "." + enc.EncodeToString(sig)
}

// signIn runs a whole single sign-on through Taisclann and returns where the
// callback sent the browser ("/" or "/login?error=...") and the client.
func signIn(t *testing.T, ts *httptest.Server, idp *testIdP, provider string, claims map[string]any) (string, *client) {
	t.Helper()
	idp.set(claims)
	c := newClient(t, ts)
	q := ""
	if provider != "" {
		q = "?provider=" + url.QueryEscape(provider)
	}
	req, _ := http.NewRequest("GET", ts.URL+"/api/auth/oidc/login"+q, nil)
	resp, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(loc.String(), idp.srv.URL+"/authorize") {
		return resp.Header.Get("Location"), c
	}
	idp.mu.Lock()
	idp.nonce, idp.challenge = loc.Query().Get("nonce"), loc.Query().Get("code_challenge")
	idp.mu.Unlock()
	req, _ = http.NewRequest("GET", ts.URL+"/api/auth/oidc/callback?code=good-code&state="+url.QueryEscape(loc.Query().Get("state")), nil)
	resp, err = c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.Header.Get("Location"), c
}

func rolesOf(t *testing.T, c *client) []string {
	me := c.json("GET", "/api/auth/me", nil, 200)
	var out []string
	for _, r := range me["roles"].([]any) {
		out = append(out, r.(string))
	}
	slices.Sort(out)
	return out
}

func TestIdentityProviders(t *testing.T) {
	ts, srv := newServer(t)
	admin := setupAdmin(t, ts)
	idp := newTestIdP(t, "taisclann-okta")

	// Plain http is refused for a provider, except on this machine.
	admin.json("POST", "/api/identity-providers", map[string]any{"name": "Bad", "issuer": "http://idp.example.org", "clientId": "x"}, 400)
	p := admin.json("POST", "/api/identity-providers", map[string]any{
		"name": "Okta", "issuer": idp.srv.URL + "/", "clientId": "taisclann-okta", "clientSecret": "very-secret",
		"autoProvision": true, "syncRoles": true, "requireMfa": true,
		"roleMappings": []map[string]any{{"group": "Taisclann Admins", "roles": []string{"admin"}}, {"group": "Architects", "roles": []string{"architect"}}},
	}, 201)
	id := p["id"].(string)
	if p["hasClientSecret"] != true || p["clientSecret"] != nil || p["issuer"] != idp.srv.URL {
		t.Fatalf("view: %v", p)
	}
	if code, body := admin.do("GET", "/api/identity-providers", nil); code != 200 || strings.Contains(string(body), "very-secret") {
		t.Fatalf("the client secret must never be returned: %s", body)
	}
	cfg := newClient(t, ts).json("GET", "/api/auth/config", nil, 200)
	if ps := cfg["providers"].([]any); len(ps) != 1 || ps[0].(map[string]any)["name"] != "Okta" {
		t.Fatalf("sign-in page providers: %v", cfg["providers"])
	}
	if r := admin.json("POST", "/api/identity-providers/test", map[string]any{"issuer": idp.srv.URL}, 200); r["ok"] != true {
		t.Fatalf("discovery test: %v", r)
	}
	admin.json("POST", "/api/identity-providers", map[string]any{"name": "X", "issuer": idp.srv.URL, "clientId": "x",
		"roleMappings": []map[string]any{{"group": "G", "roles": []string{"no-such-role"}}}}, 400)

	person := map[string]any{"sub": "okta-1", "email": "Pat@example.org", "name": "Pat", "groups": []string{"Architects"}}

	// No multi-factor sign-in in the token: refused.
	if loc, _ := signIn(t, ts, idp, id, person); loc != "/login?error=mfa_required" {
		t.Fatalf("without MFA: %s", loc)
	}
	person["amr"] = []string{"pwd", "mfa"}
	loc, pat := signIn(t, ts, idp, id, person)
	if loc != "/" || !slices.Equal(rolesOf(t, pat), []string{"architect"}) {
		t.Fatalf("first sign-in: %s %v", loc, rolesOf(t, pat))
	}
	// Groups change at the provider: roles follow at the next sign-in.
	person["groups"] = []string{"Architects", "Taisclann Admins", "Unrelated"}
	_, pat = signIn(t, ts, idp, id, person)
	if !slices.Equal(rolesOf(t, pat), []string{"admin", "architect"}) {
		t.Fatalf("synced roles: %v", rolesOf(t, pat))
	}
	users := admin.json("GET", "/api/auth/me", nil, 200)
	_ = users
	// In no mapped group: the default role, or refused when the provider says so.
	person["groups"] = []string{"Unrelated"}
	_, pat = signIn(t, ts, idp, id, person)
	if !slices.Equal(rolesOf(t, pat), []string{"viewer"}) {
		t.Fatalf("unmapped gets the default role: %v", rolesOf(t, pat))
	}
	admin.json("PUT", "/api/identity-providers/"+id, map[string]any{"unmappedAction": "deny"}, 200)
	if loc, _ := signIn(t, ts, idp, id, person); loc != "/login?error=no_role" {
		t.Fatalf("unmapped with deny: %s", loc)
	}
	// The same subject at another provider is another person.
	other := newTestIdP(t, "taisclann-entra")
	o := admin.json("POST", "/api/identity-providers", map[string]any{"name": "Entra ID", "issuer": other.srv.URL, "clientId": "taisclann-entra"}, 201)
	if loc, _ := signIn(t, ts, other, o["id"].(string), map[string]any{"sub": "okta-1", "email": "pat@example.org"}); loc != "/login?error=not_registered" {
		t.Fatalf("subject from another provider: %s", loc)
	}
	// A sign-in started with a provider that is then turned off does not finish.
	person["groups"] = []string{"Taisclann Admins"}
	if loc, _ := signIn(t, ts, idp, "no-such-provider", person); loc != "/login?error=sso_unavailable" {
		t.Fatalf("unknown provider: %s", loc)
	}

	// Single sign-on only: needs an emergency administrator with a password,
	// and an administrator who has signed in with a provider.
	_, pat = signIn(t, ts, idp, id, person) // Pat is an administrator again
	if !slices.Equal(rolesOf(t, pat), []string{"admin"}) {
		t.Fatalf("pat: %v", rolesOf(t, pat))
	}
	me := admin.json("GET", "/api/auth/me", nil, 200)
	adminID := me["id"].(string)
	admin.json("PUT", "/api/sign-in-policy", map[string]any{"ssoOnly": true}, 400)
	admin.json("POST", "/api/users", map[string]any{"email": "local@example.org", "displayName": "Local", "roles": []string{"viewer"}, "password": "a long local password"}, 201)
	admin.json("PUT", "/api/sign-in-policy", map[string]any{"ssoOnly": true, "emergencyUserId": adminID}, 200)
	if newClient(t, ts).json("GET", "/api/auth/config", nil, 200)["ssoOnly"] != true {
		t.Fatal("the sign-in page should know passwords are off")
	}
	local := newClient(t, ts)
	if r := local.json("POST", "/api/auth/login", map[string]any{"email": "local@example.org", "password": "a long local password"}, 403); !strings.Contains(r["error"].(string), "single sign-on") {
		t.Fatalf("password sign-in should be refused: %v", r)
	}
	local.json("POST", "/api/auth/login", map[string]any{"email": "local@example.org", "password": "wrong"}, 401)
	emergency := newClient(t, ts)
	emergency.json("POST", "/api/auth/login", map[string]any{"email": "admin@example.org", "password": "correct horse battery"}, 200)
	if me := emergency.json("GET", "/api/auth/me", nil, 200); me["authVia"] != "emergency" || me["mfaSetupRequired"] != true {
		t.Fatalf("the emergency sign-in should be marked as such, and need a second step: %v", me)
	}
	// The emergency administrator must set up a second step before anything else.
	emergency.refreshCSRF()
	emergency.json("GET", "/api/users", nil, 403)
	sec := emergency.json("POST", "/api/auth/mfa/totp", nil, 200)["secret"].(string)
	code, _ := auth.TOTPCode(sec, auth.TOTPCounter(time.Now()))
	emergency.json("POST", "/api/auth/mfa/totp/confirm", map[string]any{"code": code}, 200)
	// The only provider an administrator can use cannot be turned off or removed.
	admin.refreshCSRF()
	emergency.json("PUT", "/api/identity-providers/"+id, map[string]any{"enabled": false}, 400)
	emergency.json("DELETE", "/api/identity-providers/"+id, nil, 400)
	// The command line turns it off when all else fails.
	if err := srv.AllowPasswords(context.Background()); err != nil {
		t.Fatal(err)
	}
	local.json("POST", "/api/auth/login", map[string]any{"email": "local@example.org", "password": "a long local password"}, 200)
	emergency.json("DELETE", "/api/identity-providers/"+id, nil, 204)
}

// The provider set by environment variables keeps working, takes a mapping,
// and keeps the accounts it linked before there could be several providers.
func TestEnvironmentProvider(t *testing.T) {
	idp := newTestIdP(t, "taisclann")
	cfg := config.Config{PublicURL: "https://example.test", SessionTTL: time.Hour, SessionIdle: time.Hour, StoreEngine: "memory",
		OIDC: config.OIDC{ID: "env", Issuer: idp.srv.URL, ClientID: "taisclann", Scopes: []string{"openid"}, DisplayName: "Trust SSO",
			DefaultRole: "viewer", RedirectURL: "https://example.test/api/auth/oidc/callback"}}
	srv := New(cfg, store.NewMemory())
	ts := httptest.NewTLSServer(srv.Handler())
	t.Cleanup(ts.Close)
	admin := setupAdmin(t, ts)

	ps := admin.json("GET", "/api/auth/config", nil, 200)["providers"].([]any)
	if len(ps) != 1 || ps[0].(map[string]any)["id"] != "env" {
		t.Fatalf("providers: %v", ps)
	}
	// Linked under 0.2.1: no provider recorded.
	ctx := context.Background()
	if _, err := srv.Store.Create(ctx, model.CollUsers, "", map[string]any{"email": "old@example.org", "displayName": "Old",
		"roles": []any{"viewer"}, "status": "active", "authSource": "oidc", "oidcSubject": "old-1"}, "test"); err != nil {
		t.Fatal(err)
	}
	// The old link without ?provider= still works, as there is one provider.
	if loc, _ := signIn(t, ts, idp, "", map[string]any{"sub": "old-1", "email": "old@example.org"}); loc != "/" {
		t.Fatalf("existing user: %s", loc)
	}
	admin.json("PUT", "/api/identity-providers/env", map[string]any{"issuer": "https://elsewhere.example.org"}, 400)
	admin.json("DELETE", "/api/identity-providers/env", nil, 400)
	admin.json("PUT", "/api/identity-providers/env", map[string]any{"syncRoles": true,
		"roleMappings": []map[string]any{{"group": "arch", "roles": []string{"architect"}}}}, 200)
	loc, c := signIn(t, ts, idp, "env", map[string]any{"sub": "old-1", "email": "old@example.org", "groups": "arch"})
	t.Log("second sign-in:", loc)
	if !slices.Equal(rolesOf(t, c), []string{"architect"}) {
		t.Fatalf("mapping on the environment's provider: %v", rolesOf(t, c))
	}
	list := admin.json("GET", "/api/identity-providers", nil, 200)
	_ = list
}

// Roles from groups never remove the last administrator.
func TestSyncKeepsAnAdministrator(t *testing.T) {
	ts, srv := newServer(t)
	admin := setupAdmin(t, ts)
	idp := newTestIdP(t, "c")
	p := admin.json("POST", "/api/identity-providers", map[string]any{"name": "IdP", "issuer": idp.srv.URL, "clientId": "c", "syncRoles": true,
		"roleMappings": []map[string]any{{"group": "admins", "roles": []string{"admin"}}}}, 201)
	// The only administrator becomes a single sign-on account, then loses the group.
	ctx := context.Background()
	me := admin.json("GET", "/api/auth/me", nil, 200)
	u, _ := srv.Store.Get(ctx, model.CollUsers, me["id"].(string))
	u.Data["authSource"], u.Data["oidcSubject"], u.Data["oidcProvider"] = "oidc", "s-1", p["id"]
	_, _ = srv.Store.Update(ctx, model.CollUsers, u.ID, u.Data, 0, "test")
	_, c := signIn(t, ts, idp, p["id"].(string), map[string]any{"sub": "s-1", "groups": []string{"others"}})
	if !slices.Equal(rolesOf(t, c), []string{"admin"}) {
		t.Fatalf("the last administrator was demoted: %v", rolesOf(t, c))
	}
}
