package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/config"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// OIDC implements the OpenID Connect authorisation code flow with PKCE (S256),
// state and nonce, using only the Go standard library.
//
// ID tokens are verified against the provider's published keys (RS256/384/512,
// PS256/384/512, ES256/384): issuer, audience, authorised party, expiry,
// issued-at and nonce are all checked.
type OIDC struct {
	Cfg    config.OIDC
	Store  store.Store
	Client *http.Client

	mu        sync.Mutex
	discovery *discovery
	keys      map[string]crypto.PublicKey
	keysAt    time.Time
}

type discovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

// Claims are the identity details Taisclann uses from the ID token.
type Claims struct {
	Subject       string     `json:"sub"`
	Email         string     `json:"email"`
	EmailVerified *bool      `json:"email_verified"`
	Name          string     `json:"name"`
	PreferredName string     `json:"preferred_username"`
	Groups        StringList `json:"groups"`
	// How the person signed in: "mfa" in amr, or an acr value, where the
	// provider says so.
	AMR StringList `json:"amr"`
	ACR string     `json:"acr"`
	// Raw holds every claim, for a groups or roles claim by another name.
	Raw map[string]any `json:"-"`
}

// StringList is a claim that providers send as a list or, for one value, as
// a single string.
type StringList []string

func (l *StringList) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*l = nil
		if one != "" {
			*l = StringList{one}
		}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		*l = nil // an unexpected shape is ignored, not fatal
		return nil
	}
	*l = many
	return nil
}

const clockSkew = 2 * time.Minute

func (o *OIDC) http() *http.Client {
	if o.Client != nil {
		return o.Client
	}
	return &http.Client{Timeout: 15 * time.Second}
}

func (o *OIDC) getJSON(ctx context.Context, u string, v any) error {
	if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://localhost") && !strings.HasPrefix(u, "http://127.0.0.1") {
		return fmt.Errorf("refusing non-HTTPS OIDC endpoint %q", u)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := o.http().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

func (o *OIDC) discover(ctx context.Context) (*discovery, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.discovery != nil {
		return o.discovery, nil
	}
	var d discovery
	if err := o.getJSON(ctx, o.Cfg.Issuer+"/.well-known/openid-configuration", &d); err != nil {
		return nil, fmt.Errorf("OIDC discovery: %w", err)
	}
	if strings.TrimRight(d.Issuer, "/") != o.Cfg.Issuer {
		return nil, fmt.Errorf("OIDC discovery: issuer %q does not match configured %q", d.Issuer, o.Cfg.Issuer)
	}
	if d.AuthorizationEndpoint == "" || d.TokenEndpoint == "" || d.JWKSURI == "" {
		return nil, errors.New("OIDC discovery document is missing endpoints")
	}
	o.discovery = &d
	return &d, nil
}

// Discover checks the provider's discovery document can be read and matches
// the issuer.
func (o *OIDC) Discover(ctx context.Context) error {
	_, err := o.discover(ctx)
	return err
}

// StateProvider says which provider a pending sign-in was started with, or ""
// if the state is unknown.
func StateProvider(ctx context.Context, st store.Store, state string) string {
	if state == "" {
		return ""
	}
	d, err := st.Get(ctx, model.CollOIDCState, state)
	if err != nil {
		return ""
	}
	return str(d.Data["provider"])
}

// Begin starts a sign-in and returns the provider URL to redirect to and the
// state value, which the caller binds to the browser with a cookie.
func (o *OIDC) Begin(ctx context.Context) (string, string, error) {
	d, err := o.discover(ctx)
	if err != nil {
		return "", "", err
	}
	state, nonce, verifier := RandomToken(24), RandomToken(24), RandomToken(48)
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if _, err := o.Store.Create(ctx, model.CollOIDCState, state, map[string]any{
		"nonce": nonce, "verifier": verifier, "expiresAt": time.Now().Add(10 * time.Minute).Unix(), "provider": o.Cfg.ID,
	}, "system"); err != nil {
		return "", "", err
	}
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {o.Cfg.ClientID},
		"redirect_uri":          {o.Cfg.RedirectURL},
		"scope":                 {strings.Join(o.Cfg.Scopes, " ")},
		"state":                 {state},
		"nonce":                 {nonce},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	if o.Cfg.ACRValues != "" {
		q.Set("acr_values", o.Cfg.ACRValues)
	}
	sep := "?"
	if strings.Contains(d.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	return d.AuthorizationEndpoint + sep + q.Encode(), state, nil
}

// Complete finishes a sign-in from the provider's callback parameters.
func (o *OIDC) Complete(ctx context.Context, state, code string) (Claims, error) {
	if state == "" || code == "" {
		return Claims{}, errors.New("missing state or code")
	}
	st, err := o.Store.Get(ctx, model.CollOIDCState, state)
	if err != nil {
		return Claims{}, errors.New("sign-in request not recognised or already used")
	}
	_ = o.Store.Delete(ctx, model.CollOIDCState, state) // single use
	if time.Now().After(unix(st.Data["expiresAt"])) {
		return Claims{}, errors.New("sign-in request expired")
	}
	// A sign-in started with one provider is only ever finished with it.
	if str(st.Data["provider"]) != o.Cfg.ID {
		return Claims{}, errors.New("sign-in request belongs to another identity provider")
	}
	d, err := o.discover(ctx)
	if err != nil {
		return Claims{}, err
	}

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {o.Cfg.RedirectURL},
		"client_id":     {o.Cfg.ClientID},
		"code_verifier": {str(st.Data["verifier"])},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Claims{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if o.Cfg.ClientSecret != "" {
		req.SetBasicAuth(url.QueryEscape(o.Cfg.ClientID), url.QueryEscape(o.Cfg.ClientSecret))
	}
	resp, err := o.http().Do(req)
	if err != nil {
		return Claims{}, fmt.Errorf("token request: %w", err)
	}
	defer resp.Body.Close()
	var tok struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
		Desc    string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok); err != nil {
		return Claims{}, fmt.Errorf("token response: %w", err)
	}
	if resp.StatusCode != http.StatusOK || tok.IDToken == "" {
		return Claims{}, fmt.Errorf("token endpoint refused the code: %s %s", tok.Error, tok.Desc)
	}
	return o.verifyIDToken(ctx, tok.IDToken, str(st.Data["nonce"]))
}

func (o *OIDC) verifyIDToken(ctx context.Context, raw, nonce string) (Claims, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return Claims{}, errors.New("malformed ID token")
	}
	hb, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	pb, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return Claims{}, errors.New("malformed ID token encoding")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hb, &hdr); err != nil {
		return Claims{}, errors.New("malformed ID token header")
	}
	key, err := o.key(ctx, hdr.Kid)
	if err != nil {
		return Claims{}, err
	}
	if err := verifySig(hdr.Alg, key, []byte(parts[0]+"."+parts[1]), sig); err != nil {
		return Claims{}, err
	}

	var c struct {
		Claims
		Iss   string          `json:"iss"`
		Aud   json.RawMessage `json:"aud"`
		Azp   string          `json:"azp"`
		Exp   float64         `json:"exp"`
		Iat   float64         `json:"iat"`
		Nonce string          `json:"nonce"`
	}
	if err := json.Unmarshal(pb, &c); err != nil {
		return Claims{}, errors.New("malformed ID token claims")
	}
	_ = json.Unmarshal(pb, &c.Raw)
	var aud []string
	if err := json.Unmarshal(c.Aud, &aud); err != nil {
		var one string
		if json.Unmarshal(c.Aud, &one) != nil {
			return Claims{}, errors.New("ID token has no audience")
		}
		aud = []string{one}
	}
	now := time.Now()
	switch {
	case strings.TrimRight(c.Iss, "/") != o.Cfg.Issuer:
		return Claims{}, errors.New("ID token issuer mismatch")
	case !slices.Contains(aud, o.Cfg.ClientID):
		return Claims{}, errors.New("ID token audience mismatch")
	case len(aud) > 1 && c.Azp != o.Cfg.ClientID:
		return Claims{}, errors.New("ID token authorised party mismatch")
	case now.After(time.Unix(int64(c.Exp), 0).Add(clockSkew)):
		return Claims{}, errors.New("ID token expired")
	case time.Unix(int64(c.Iat), 0).After(now.Add(clockSkew)):
		return Claims{}, errors.New("ID token issued in the future")
	case nonce == "" || c.Nonce != nonce:
		return Claims{}, errors.New("ID token nonce mismatch")
	case c.Subject == "":
		return Claims{}, errors.New("ID token has no subject")
	}
	return c.Claims, nil
}

func (o *OIDC) key(ctx context.Context, kid string) (crypto.PublicKey, error) {
	o.mu.Lock()
	k, ok := o.keys[kid]
	fresh := time.Since(o.keysAt) < time.Minute
	o.mu.Unlock()
	if ok {
		return k, nil
	}
	if fresh {
		return nil, errors.New("ID token signed with an unknown key")
	}
	d, err := o.discover(ctx)
	if err != nil {
		return nil, err
	}
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Use string `json:"use"`
			N   string `json:"n"`
			E   string `json:"e"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := o.getJSON(ctx, d.JWKSURI, &set); err != nil {
		return nil, fmt.Errorf("fetching signing keys: %w", err)
	}
	keys := map[string]crypto.PublicKey{}
	for _, j := range set.Keys {
		if j.Use != "" && j.Use != "sig" {
			continue
		}
		switch j.Kty {
		case "RSA":
			n, err1 := base64.RawURLEncoding.DecodeString(j.N)
			e, err2 := base64.RawURLEncoding.DecodeString(j.E)
			if err1 != nil || err2 != nil {
				continue
			}
			pk := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
			if pk.N.BitLen() < 2048 {
				continue
			}
			keys[j.Kid] = pk
		case "EC":
			var curve elliptic.Curve
			switch j.Crv {
			case "P-256":
				curve = elliptic.P256()
			case "P-384":
				curve = elliptic.P384()
			default:
				continue
			}
			x, err1 := base64.RawURLEncoding.DecodeString(j.X)
			y, err2 := base64.RawURLEncoding.DecodeString(j.Y)
			if err1 != nil || err2 != nil {
				continue
			}
			keys[j.Kid] = &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
		}
	}
	o.mu.Lock()
	o.keys, o.keysAt = keys, time.Now()
	o.mu.Unlock()
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	// Providers with a single key sometimes omit kid.
	if kid == "" && len(keys) == 1 {
		for _, k := range keys {
			return k, nil
		}
	}
	return nil, errors.New("ID token signed with an unknown key")
}

func verifySig(alg string, key crypto.PublicKey, signed, sig []byte) error {
	var h hash.Hash
	var ch crypto.Hash
	if len(alg) != 5 {
		return fmt.Errorf("unsupported ID token algorithm %q", alg)
	}
	switch alg[2:] {
	case "256":
		h, ch = sha256.New(), crypto.SHA256
	case "384":
		h, ch = sha512.New384(), crypto.SHA384
	case "512":
		h, ch = sha512.New(), crypto.SHA512
	default:
		return fmt.Errorf("unsupported ID token algorithm %q", alg)
	}
	h.Write(signed)
	digest := h.Sum(nil)
	bad := errors.New("ID token signature is invalid")
	switch {
	case strings.HasPrefix(alg, "RS"):
		pk, ok := key.(*rsa.PublicKey)
		if !ok || rsa.VerifyPKCS1v15(pk, ch, digest, sig) != nil {
			return bad
		}
	case strings.HasPrefix(alg, "PS"):
		pk, ok := key.(*rsa.PublicKey)
		if !ok || rsa.VerifyPSS(pk, ch, digest, sig, nil) != nil {
			return bad
		}
	case alg == "ES256" || alg == "ES384":
		pk, ok := key.(*ecdsa.PublicKey)
		if !ok {
			return bad
		}
		size := (pk.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*size {
			return bad
		}
		r, s := new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(pk, digest, r, s) {
			return bad
		}
	default:
		// "none" and HMAC algorithms are rejected outright.
		return fmt.Errorf("unsupported ID token algorithm %q", alg)
	}
	return nil
}
