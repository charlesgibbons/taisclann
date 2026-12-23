package auth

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
	"strings"
	"testing"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/config"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

type fakeIdP struct {
	srv    *httptest.Server
	key    *rsa.PrivateKey
	claims map[string]any // overrides
	alg    string
}

func (f *fakeIdP) token(nonce string) string {
	enc := base64.RawURLEncoding
	alg := f.alg
	if alg == "" {
		alg = "RS256"
	}
	hdr, _ := json.Marshal(map[string]string{"alg": alg, "kid": "k1", "typ": "JWT"})
	c := map[string]any{"iss": f.srv.URL, "aud": "taisclann", "sub": "user-123", "email": "a@example.org",
		"email_verified": true, "exp": time.Now().Add(5 * time.Minute).Unix(), "iat": time.Now().Unix(), "nonce": nonce}
	for k, v := range f.claims {
		c[k] = v
	}
	pl, _ := json.Marshal(c)
	signed := enc.EncodeToString(hdr) + "." + enc.EncodeToString(pl)
	h := sha256.Sum256([]byte(signed))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, h[:])
	if alg == "none" {
		sig = nil
	}
	return signed + "." + enc.EncodeToString(sig)
}

func newIdP(t *testing.T) (*fakeIdP, *OIDC) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	f := &fakeIdP{key: key}
	var lastNonce, lastChallenge string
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
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != lastChallenge {
			w.WriteHeader(400)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": f.token(lastNonce), "token_type": "Bearer"})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	o := &OIDC{Cfg: config.OIDC{Issuer: f.srv.URL, ClientID: "taisclann", RedirectURL: "https://app/cb", Scopes: []string{"openid"}},
		Store: store.NewMemory(), Client: f.srv.Client()}
	// Capture nonce and challenge from the authorisation URL.
	begin := func() string {
		u, state, err := o.Begin(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		pu, _ := url.Parse(u)
		lastNonce, lastChallenge = pu.Query().Get("nonce"), pu.Query().Get("code_challenge")
		if pu.Query().Get("code_challenge_method") != "S256" {
			t.Fatal("PKCE S256 not used")
		}
		return state
	}
	t.Cleanup(func() {})
	f.claims = nil
	oidcBegin = begin
	return f, o
}

var oidcBegin func() string

func TestOIDCHappyPath(t *testing.T) {
	_, o := newIdP(t)
	state := oidcBegin()
	c, err := o.Complete(context.Background(), state, "code")
	if err != nil {
		t.Fatal(err)
	}
	if c.Subject != "user-123" || c.Email != "a@example.org" {
		t.Fatalf("claims %+v", c)
	}
	// State is single use.
	if _, err := o.Complete(context.Background(), state, "code"); err == nil {
		t.Fatal("state reused")
	}
}

func TestOIDCRejectsBadTokens(t *testing.T) {
	cases := map[string]map[string]any{
		"wrong audience": {"aud": "someone-else"},
		"wrong issuer":   {"iss": "https://evil.example"},
		"expired":        {"exp": time.Now().Add(-time.Hour).Unix()},
		"wrong nonce":    {"nonce": "attacker"},
		"future iat":     {"iat": time.Now().Add(time.Hour).Unix()},
		"multi aud azp":  {"aud": []string{"taisclann", "other"}, "azp": "other"},
	}
	for name, claims := range cases {
		t.Run(name, func(t *testing.T) {
			f, o := newIdP(t)
			f.claims = claims
			if _, err := o.Complete(context.Background(), oidcBegin(), "code"); err == nil {
				t.Fatal("accepted a bad token")
			}
		})
	}
	t.Run("alg none", func(t *testing.T) {
		f, o := newIdP(t)
		f.alg = "none"
		if _, err := o.Complete(context.Background(), oidcBegin(), "code"); err == nil {
			t.Fatal("accepted alg none")
		}
	})
	t.Run("hmac confusion", func(t *testing.T) {
		f, o := newIdP(t)
		f.alg = "HS256"
		if _, err := o.Complete(context.Background(), oidcBegin(), "code"); err == nil || !strings.Contains(err.Error(), "unsupported") {
			t.Fatalf("HS256 not rejected: %v", err)
		}
	})
	t.Run("tampered payload", func(t *testing.T) {
		f, o := newIdP(t)
		st := oidcBegin()
		_ = f
		// Corrupt the signature check by verifying a token whose payload was altered.
		tok := f.token("n")
		parts := strings.Split(tok, ".")
		parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`))
		if _, err := o.verifyIDToken(context.Background(), strings.Join(parts, "."), "n"); err == nil {
			t.Fatal("accepted tampered token")
		}
		_ = st
	})
}

func TestPasswords(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !CheckPassword("correct horse battery", h) || CheckPassword("wrong", h) || CheckPassword("x", "") {
		t.Fatal("password check")
	}
	if ValidatePassword("short") == nil || ValidatePassword("long enough password") != nil {
		t.Fatal("policy")
	}
}
