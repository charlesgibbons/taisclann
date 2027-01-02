package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/descope/virtualwebauthn"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/config"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

const adminPass = "correct horse battery"

func pwSignIn(t *testing.T, ts *httptest.Server, email, password string) (*client, map[string]any) {
	c := newClient(t, ts)
	res := c.json("POST", "/api/auth/login", map[string]any{"email": email, "password": password}, 200)
	return c, res
}

func TestTwoStepSignIn(t *testing.T) {
	raw := store.NewMemory()
	cfg := config.Config{PublicURL: "https://taisclann.example.test", SessionTTL: time.Hour, SessionIdle: time.Hour, StoreEngine: "memory",
		TLSMode: config.TLSSelfSigned, FieldKeyBytes: []byte("0123456789abcdef0123456789abcdef")}
	srv := New(cfg, raw)
	ts := httptest.NewTLSServer(srv.Handler())
	t.Cleanup(ts.Close)
	admin := setupAdmin(t, ts)
	ctx := context.Background()

	// Set up the authenticator app.
	st := admin.json("GET", "/api/auth/mfa", nil, 200)
	if st["available"] != true || st["totp"] != false {
		t.Fatalf("status: %v", st)
	}
	start := admin.json("POST", "/api/auth/mfa/totp", nil, 200)
	secret := start["secret"].(string)
	if !strings.HasPrefix(start["uri"].(string), "otpauth://totp/") || !strings.HasPrefix(start["qr"].(string), "data:image/png;base64,") {
		t.Fatalf("start: %v", start)
	}
	admin.json("POST", "/api/auth/mfa/totp/confirm", map[string]any{"code": "000000"}, 400)
	now := time.Now()
	code, _ := auth.TOTPCode(secret, auth.TOTPCounter(now))
	done := admin.json("POST", "/api/auth/mfa/totp/confirm", map[string]any{"code": code}, 200)
	codes, _ := done["recoveryCodes"].([]any)
	if done["totp"] != true || len(codes) != 10 {
		t.Fatalf("confirm: %v", done)
	}
	// The secret is stored encrypted.
	u, _ := store.FindOne(ctx, raw, model.CollUsers, "email", "admin@example.org")
	if s, _ := u.Data["mfaTotpSecret"].(string); !strings.HasPrefix(s, store.FieldPrefix) {
		t.Fatalf("secret stored as %q", s)
	}

	// The password now only earns a challenge; no session yet.
	c, res := pwSignIn(t, ts, "admin@example.org", adminPass)
	if res["mfaRequired"] != true || c.json("GET", "/api/auth/me", nil, 401) == nil {
		t.Fatalf("login: %v", res)
	}
	ch := res["challenge"].(string)
	// The code already used while setting up is refused (replay).
	c.json("POST", "/api/auth/login/mfa", map[string]any{"challenge": ch, "code": code}, 401)
	next, _ := auth.TOTPCode(secret, auth.TOTPCounter(now)+1)
	c.json("POST", "/api/auth/login/mfa", map[string]any{"challenge": ch, "code": next}, 200)
	if me := c.json("GET", "/api/auth/me", nil, 200); me["mfa"] != "totp" {
		t.Fatalf("me: %v", me)
	}
	c.refreshCSRF()
	// The challenge cannot be used again.
	c.json("POST", "/api/auth/login/mfa", map[string]any{"challenge": ch, "code": next}, 401)

	// A recovery code works once.
	c2, res := pwSignIn(t, ts, "admin@example.org", adminPass)
	rc := strings.ToUpper(codes[0].(string))
	c2.json("POST", "/api/auth/login/mfa", map[string]any{"challenge": res["challenge"], "recoveryCode": rc}, 200)
	c3, res := pwSignIn(t, ts, "admin@example.org", adminPass)
	c3.json("POST", "/api/auth/login/mfa", map[string]any{"challenge": res["challenge"], "recoveryCode": rc}, 401)

	// Five wrong codes end the challenge.
	c4, res := pwSignIn(t, ts, "admin@example.org", adminPass)
	for range 5 {
		c4.json("POST", "/api/auth/login/mfa", map[string]any{"challenge": res["challenge"], "code": "123456"}, 401)
	}
	srv.limiter.Reset("mfa:" + u.ID)
	code3, _ := auth.TOTPCode(secret, auth.TOTPCounter(now)+2)
	c4.json("POST", "/api/auth/login/mfa", map[string]any{"challenge": res["challenge"], "code": code3}, 401)

	// Add a passkey with a virtual authenticator, and sign in with it.
	rp := virtualwebauthn.RelyingParty{Name: "Taisclann", ID: "taisclann.example.test", Origin: "https://taisclann.example.test"}
	authr := virtualwebauthn.NewAuthenticator()
	cred := virtualwebauthn.NewCredential(virtualwebauthn.KeyTypeEC2)
	opts := c.json("POST", "/api/auth/mfa/passkeys", nil, 200)["options"]
	ob, _ := json.Marshal(opts)
	ao, err := virtualwebauthn.ParseAttestationOptions(string(ob))
	if err != nil {
		t.Fatal(err)
	}
	att := virtualwebauthn.CreateAttestationResponse(rp, authr, cred, *ao)
	added := c.json("POST", "/api/auth/mfa/passkeys/finish", map[string]any{"name": "YubiKey", "credential": json.RawMessage(att)}, 200)
	keys := added["passkeys"].([]any)
	if len(keys) != 1 || keys[0].(map[string]any)["name"] != "YubiKey" || added["recoveryCodes"] != nil {
		t.Fatalf("added: %v", added)
	}
	authr.AddCredential(cred)

	c5, res := pwSignIn(t, ts, "admin@example.org", adminPass)
	if m := res["methods"].([]any); len(m) != 3 {
		t.Fatalf("methods: %v", m)
	}
	lo := c5.json("POST", "/api/auth/login/passkey", map[string]any{"challenge": res["challenge"]}, 200)["options"]
	lb, _ := json.Marshal(lo)
	aso, err := virtualwebauthn.ParseAssertionOptions(string(lb))
	if err != nil {
		t.Fatal(err)
	}
	assertion := virtualwebauthn.CreateAssertionResponse(rp, authr, cred, *aso)
	c5.json("POST", "/api/auth/login/mfa", map[string]any{"challenge": res["challenge"], "passkey": json.RawMessage(assertion)}, 200)
	if me := c5.json("GET", "/api/auth/me", nil, 200); me["mfa"] != "passkey" {
		t.Fatalf("me: %v", me)
	}
	// A passkey answer for another origin is refused.
	c6, res := pwSignIn(t, ts, "admin@example.org", adminPass)
	lo = c6.json("POST", "/api/auth/login/passkey", map[string]any{"challenge": res["challenge"]}, 200)["options"]
	lb, _ = json.Marshal(lo)
	aso, _ = virtualwebauthn.ParseAssertionOptions(string(lb))
	evil := virtualwebauthn.RelyingParty{Name: "x", ID: "taisclann.example.test", Origin: "https://evil.example"}
	c6.json("POST", "/api/auth/login/mfa", map[string]any{"challenge": res["challenge"], "passkey": json.RawMessage(virtualwebauthn.CreateAssertionResponse(evil, authr, cred, *aso))}, 401)

	// Removing factors needs the password.
	c.json("POST", "/api/auth/mfa/totp/remove", map[string]any{"password": "wrong"}, 401)
	if st := c.json("POST", "/api/auth/mfa/totp/remove", map[string]any{"password": adminPass}, 200); st["totp"] != false || st["recoveryCodesLeft"] == 0.0 {
		t.Fatalf("after removing the app: %v", st)
	}
	fresh := c.json("POST", "/api/auth/mfa/recovery-codes", map[string]any{"password": adminPass}, 200)
	if len(fresh["recoveryCodes"].([]any)) != 10 {
		t.Fatal("new recovery codes")
	}

	// The policy: administrators must use two-step sign-in.
	pol := c.json("GET", "/api/sign-in-policy", nil, 200)
	pol["mfaForAdmins"] = true
	c.json("PUT", "/api/sign-in-policy", pol, 200)
	keyID := keys[0].(map[string]any)["id"].(string)
	c.json("POST", "/api/auth/mfa/passkeys/"+keyID+"/remove", map[string]any{"password": adminPass}, 409)

	// A second administrator without it gets a session only for setting it up.
	c.json("POST", "/api/users", map[string]any{"email": "second@example.org", "displayName": "Second", "roles": []string{"admin"}, "password": "second admin passphrase"}, 201)
	s2, res := pwSignIn(t, ts, "second@example.org", "second admin passphrase")
	if res["mfaSetupRequired"] != true {
		t.Fatalf("login: %v", res)
	}
	s2.refreshCSRF()
	s2.json("GET", "/api/fs/application", nil, 403)
	sec := s2.json("POST", "/api/auth/mfa/totp", nil, 200)["secret"].(string)
	sc, _ := auth.TOTPCode(sec, auth.TOTPCounter(time.Now()))
	s2.json("POST", "/api/auth/mfa/totp/confirm", map[string]any{"code": sc}, 200)
	s2.json("GET", "/api/fs/application", nil, 200)

	// An administrator can reset someone's second factors (a lost phone).
	second, _ := store.FindOne(ctx, raw, model.CollUsers, "email", "second@example.org")
	r := c.json("POST", "/api/users/"+second.ID+"/mfa/reset", nil, 200)
	if r["mfa"] != false {
		t.Fatalf("reset: %v", r)
	}
	s2.json("GET", "/api/auth/me", nil, 401) // signed out
	// And ResetMFA (the command line) does the same.
	if err := ResetMFA(ctx, srv.Store, "Admin@Example.org"); err != nil {
		t.Fatal(err)
	}
	if _, res := pwSignIn(t, ts, "admin@example.org", adminPass); res["mfaRequired"] == true || res["mfaSetupRequired"] != true {
		t.Fatalf("after the command-line reset: %v", res)
	}
}
