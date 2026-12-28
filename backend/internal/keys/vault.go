package keys

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// VaultConfig reaches Vault (or OpenBao) Transit.
type VaultConfig struct {
	Addr  string
	Token string
	// Mount is the Transit engine's path (default transit).
	Mount string
	// KubernetesRole, if set, signs in with the pod's service-account token
	// instead of a Vault token.
	KubernetesRole  string
	KubernetesMount string
	// KubernetesTokenFile defaults to the standard projected token.
	KubernetesTokenFile string
	Namespace           string
	HTTP                *http.Client
}

// Vault wraps keys with Vault Transit. A reference is the Transit key's name.
// The policy an instance needs is only update on transit/decrypt/<its key>;
// the control plane needs keys, encrypt and keys/<name>/config too.
type Vault struct {
	cfg VaultConfig

	mu       sync.Mutex
	token    string
	tokenExp time.Time
}

func NewVault(cfg VaultConfig) (*Vault, error) {
	u, err := url.Parse(cfg.Addr)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, errors.New("the vault key provider needs VAULT_ADDR (https://vault.example.org:8200)")
	}
	if cfg.Token == "" && cfg.KubernetesRole == "" {
		return nil, errors.New("the vault key provider needs VAULT_TOKEN or TAISCLANN_VAULT_K8S_ROLE")
	}
	if cfg.Mount == "" {
		cfg.Mount = "transit"
	}
	if cfg.KubernetesMount == "" {
		cfg.KubernetesMount = "kubernetes"
	}
	if cfg.KubernetesTokenFile == "" {
		cfg.KubernetesTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 30 * time.Second}
	}
	return &Vault{cfg: cfg, token: cfg.Token}, nil
}

func (v *Vault) Name() string { return "vault" }

type vaultError struct {
	Status int
	Errors []string
}

func (e *vaultError) Error() string {
	return fmt.Sprintf("Vault refused (%d): %s", e.Status, strings.Join(e.Errors, "; "))
}

func (v *Vault) authToken(ctx context.Context) (string, error) {
	if v.cfg.KubernetesRole == "" {
		return v.token, nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.token != "" && time.Until(v.tokenExp) > time.Minute {
		return v.token, nil
	}
	jwt, err := os.ReadFile(v.cfg.KubernetesTokenFile)
	if err != nil {
		return "", fmt.Errorf("reading the service-account token: %w", err)
	}
	var out struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int    `json:"lease_duration"`
		} `json:"auth"`
	}
	if err := v.raw(ctx, "", http.MethodPost, "auth/"+v.cfg.KubernetesMount+"/login",
		map[string]any{"role": v.cfg.KubernetesRole, "jwt": strings.TrimSpace(string(jwt))}, &out); err != nil {
		return "", err
	}
	v.token, v.tokenExp = out.Auth.ClientToken, time.Now().Add(time.Duration(out.Auth.LeaseDuration)*time.Second)
	return v.token, nil
}

func (v *Vault) call(ctx context.Context, method, path string, body, out any) error {
	tok, err := v.authToken(ctx)
	if err != nil {
		return err
	}
	return v.raw(ctx, tok, method, path, body, out)
}

func (v *Vault) raw(ctx context.Context, token, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, v.cfg.Addr+"/v1/"+path, rd)
	if err != nil {
		return err
	}
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	if v.cfg.Namespace != "" {
		req.Header.Set("X-Vault-Namespace", v.cfg.Namespace)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := v.cfg.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("reaching Vault: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		e := &vaultError{Status: resp.StatusCode}
		_ = json.Unmarshal(data, e)
		var withErrs struct{ Errors []string }
		if json.Unmarshal(data, &withErrs) == nil {
			e.Errors = withErrs.Errors
		}
		return e
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

func (v *Vault) keyPath(op, ref string) (string, error) {
	if !keyNameRe.MatchString(ref) {
		return "", fmt.Errorf("bad key name %q", ref)
	}
	return v.cfg.Mount + "/" + op + "/" + ref, nil
}

func (v *Vault) CreateKey(ctx context.Context, name string) (string, error) {
	p, err := v.keyPath("keys", name)
	if err != nil {
		return "", err
	}
	// exportable stays false: the key never leaves Vault.
	return name, v.call(ctx, http.MethodPost, p, map[string]any{"type": "aes256-gcm96"}, nil)
}

func (v *Vault) Wrap(ctx context.Context, ref string, key []byte) (string, error) {
	p, err := v.keyPath("encrypt", ref)
	if err != nil {
		return "", err
	}
	var out struct {
		Data struct {
			Ciphertext string `json:"ciphertext"`
		} `json:"data"`
	}
	if err := v.call(ctx, http.MethodPost, p, map[string]any{"plaintext": base64.StdEncoding.EncodeToString(key)}, &out); err != nil {
		return "", err
	}
	return out.Data.Ciphertext, nil
}

func (v *Vault) Unwrap(ctx context.Context, ref, wrapped string) ([]byte, error) {
	p, err := v.keyPath("decrypt", ref)
	if err != nil {
		return nil, err
	}
	var out struct {
		Data struct {
			Plaintext string `json:"plaintext"`
		} `json:"data"`
	}
	if err := v.call(ctx, http.MethodPost, p, map[string]any{"ciphertext": wrapped}, &out); err != nil {
		var ve *vaultError
		if errors.As(err, &ve) && ve.Status == 400 && strings.Contains(strings.ToLower(strings.Join(ve.Errors, " ")), "not found") {
			return nil, ErrDestroyed
		}
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Data.Plaintext)
}

// Destroy allows deletion and deletes the Transit key, every version of it.
func (v *Vault) Destroy(ctx context.Context, ref string) error {
	p, err := v.keyPath("keys", ref)
	if err != nil {
		return err
	}
	if err := v.call(ctx, http.MethodPost, p+"/config", map[string]any{"deletion_allowed": true}, nil); err != nil {
		var ve *vaultError
		if errors.As(err, &ve) && ve.Status == 404 {
			return nil
		}
		return err
	}
	return v.call(ctx, http.MethodDelete, p, nil, nil)
}
