package collector

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
	"github.com/charlesgibbons/taisclann/backend/internal/seal"
)

// Identity is what a collector agent keeps after joining. Its private keys
// never leave the file, which only the collector can read.
type Identity struct {
	URL         string `json:"url"`
	CollectorID string `json:"collectorId"`
	Name        string `json:"name"`
	Pin         string `json:"pin,omitempty"`
	CAFile      string `json:"caFile,omitempty"`
	SigningKey  string `json:"signingKey"` // Ed25519 seed, base64url
	SealingKey  string `json:"sealingKey"` // P-256 private key, base64url
	JoinedAt    string `json:"joinedAt"`
	// Tenant is the customer the instance serves, when Taisclann runs as a
	// service. The collector sends it on every request and refuses an
	// instance that names another.
	Tenant string `json:"tenant,omitempty"`
}

const identityFile = "identity.json"

var b64 = base64.RawURLEncoding

// SaveIdentity writes the identity with owner-only permissions.
func SaveIdentity(dir string, id Identity) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(id, "", "  ")
	tmp := filepath.Join(dir, identityFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, identityFile))
}

// LoadIdentity reads the identity written by Join.
func LoadIdentity(dir string) (Identity, error) {
	var id Identity
	b, err := os.ReadFile(filepath.Join(dir, identityFile))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return id, errors.New("this collector has not joined Taisclann yet: run `taisclann-collector join <url>` with a join code")
		}
		return id, err
	}
	return id, json.Unmarshal(b, &id)
}

// ParseJoinCode splits tcj_<id>.<secret>[.<pin>].
func ParseJoinCode(code string) (id, pin string, err error) {
	code = strings.TrimSpace(code)
	if !strings.HasPrefix(code, "tcj_") {
		return "", "", errors.New("a join code starts with tcj_")
	}
	parts := strings.Split(strings.TrimPrefix(code, "tcj_"), ".")
	if len(parts) < 2 || len(parts) > 3 || parts[0] == "" || parts[1] == "" {
		return "", "", errors.New("this does not look like a join code")
	}
	if len(parts) == 3 {
		pin = parts[2]
	}
	return parts[0], pin, nil
}

// Join enrols this collector with a join code and saves its identity.
func Join(ctx context.Context, baseURL, code, caFile, dir string) (Identity, error) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return Identity{}, errors.New("give Taisclann's https:// address, e.g. https://taisclann.example.org:8443")
	}
	_, pin, err := ParseJoinCode(code)
	if err != nil {
		return Identity{}, err
	}
	if pin == "" && caFile == "" {
		slog.Warn("the join code has no certificate pin: Taisclann's certificate must be trusted by this system (or pass a CA file)")
	}
	tlsCfg, err := TLSConfig(caFile, pin)
	if err != nil {
		return Identity{}, err
	}
	signPub, signPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Identity{}, err
	}
	sealPriv, err := seal.GenerateKey()
	if err != nil {
		return Identity{}, err
	}
	host, _ := os.Hostname()
	c := &Client{BaseURL: base, HTTP: NewHTTPClient(tlsCfg)}
	var resp struct {
		CollectorID    string `json:"collectorId"`
		Name           string `json:"name"`
		KeyFingerprint string `json:"keyFingerprint"`
		Tenant         string `json:"tenant"`
	}
	err = c.Do(ctx, http.MethodPost, "/api/collector/join", map[string]any{
		"code": strings.TrimSpace(code), "signingKey": b64.EncodeToString(signPub), "sealingKey": seal.EncodePublic(sealPriv.PublicKey()),
		"hostname": host, "version": Version,
	}, &resp)
	if err != nil {
		return Identity{}, err
	}
	id := Identity{URL: base, CollectorID: resp.CollectorID, Name: resp.Name, Pin: pin, CAFile: caFile,
		SigningKey: b64.EncodeToString(signPriv.Seed()), SealingKey: b64.EncodeToString(sealPriv.Bytes()),
		JoinedAt: time.Now().UTC().Format(time.RFC3339), Tenant: resp.Tenant}
	if err := SaveIdentity(dir, id); err != nil {
		return id, fmt.Errorf("joined, but could not save the identity: %w", err)
	}
	slog.Info("joined Taisclann", "collector", resp.Name, "keyFingerprint", resp.KeyFingerprint)
	return id, nil
}

// Agent is a joined collector that takes its work from Taisclann.
type Agent struct {
	id      Identity
	client  *Client
	sign    ed25519.PrivateKey
	sealKey *ecdh.PrivateKey

	mu       sync.Mutex
	token    string
	tokenExp time.Time

	running   map[string]bool
	started   map[string]time.Time
	handled   map[string]string // connection -> runRequestedAt handled
	testsSeen map[string]bool
	lastCfg   agentConfig
	wg        sync.WaitGroup
}

// NewAgent loads keys from an identity.
func NewAgent(id Identity) (*Agent, error) {
	seed, err := b64.DecodeString(id.SigningKey)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("identity file has a damaged signing key: re-join")
	}
	raw, err := b64.DecodeString(id.SealingKey)
	if err != nil {
		return nil, errors.New("identity file has a damaged sealing key: re-join")
	}
	sk, err := ecdh.P256().NewPrivateKey(raw)
	if err != nil {
		return nil, errors.New("identity file has a damaged sealing key: re-join")
	}
	tlsCfg, err := TLSConfig(id.CAFile, id.Pin)
	if err != nil {
		return nil, err
	}
	a := &Agent{id: id, sign: ed25519.NewKeyFromSeed(seed), sealKey: sk,
		running: map[string]bool{}, started: map[string]time.Time{}, handled: map[string]string{}, testsSeen: map[string]bool{}}
	hc := NewHTTPClient(tlsCfg)
	hc.Timeout = 0 // long-polls and big batches; requests use contexts instead
	a.client = &Client{BaseURL: id.URL, HTTP: hc, BatchSize: 1000, Token: a.accessToken, Tenant: id.Tenant}
	return a, nil
}

// Client returns the agent's authenticated client.
func (a *Agent) Client() *Client { return a.client }

// accessToken returns a valid access token, signing a fresh challenge when needed.
func (a *Agent) accessToken(ctx context.Context, refresh bool) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !refresh && a.token != "" && time.Until(a.tokenExp) > time.Minute {
		return a.token, nil
	}
	anon := &Client{BaseURL: a.client.BaseURL, HTTP: a.client.HTTP}
	var ch struct {
		Nonce string `json:"nonce"`
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := anon.Do(cctx, http.MethodPost, "/api/collector/challenge", map[string]any{"collectorId": a.id.CollectorID}, &ch); err != nil {
		return "", err
	}
	msg := []byte("taisclann collector token v1\n" + a.id.CollectorID + "\n" + ch.Nonce)
	var tok struct {
		Token     string `json:"token"`
		ExpiresAt string `json:"expiresAt"`
	}
	if err := anon.Do(cctx, http.MethodPost, "/api/collector/token", map[string]any{
		"collectorId": a.id.CollectorID, "nonce": ch.Nonce, "signature": b64.EncodeToString(ed25519.Sign(a.sign, msg)),
	}, &tok); err != nil {
		return "", err
	}
	exp, _ := time.Parse(time.RFC3339, tok.ExpiresAt)
	a.token, a.tokenExp = tok.Token, exp
	return a.token, nil
}

type agentConfig struct {
	Tag         string `json:"tag"`
	Connections []struct {
		Name           string                   `json:"name"`
		Adapter        string                   `json:"adapter"`
		Config         map[string]any           `json:"config"`
		Secrets        map[string]seal.Envelope `json:"secrets"`
		Schedule       string                   `json:"schedule"`
		LastRunAt      string                   `json:"lastRunAt"`
		RunRequestedAt string                   `json:"runRequestedAt"`
		RunTrigger     string                   `json:"runTrigger"`
	} `json:"connections"`
	Tests []struct {
		ID         string                   `json:"id"`
		Adapter    string                   `json:"adapter"`
		Connection string                   `json:"connection"`
		Config     map[string]any           `json:"config"`
		Secrets    map[string]seal.Envelope `json:"secrets"`
	} `json:"tests"`
	Deployments []deployment `json:"deployments"`
}

func (a *Agent) open(conn string, sealed map[string]seal.Envelope) (map[string]string, error) {
	out := map[string]string{}
	for k, e := range sealed {
		v, err := seal.Open(a.sealKey, "conn:"+conn+"/"+k, e)
		if err != nil {
			return nil, fmt.Errorf("secret %s: %w", k, err)
		}
		out[k] = v
	}
	return out, nil
}

// Run takes work from Taisclann until ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	slog.Info("collector agent running", "collector", a.id.Name, "taisclann", a.id.URL, "version", Version)
	tag := ""
	backoff := 5 * time.Second
	for ctx.Err() == nil {
		var cfg agentConfig
		pctx, cancel := context.WithTimeout(ctx, 45*time.Second)
		err := a.client.Do(pctx, http.MethodGet, "/api/collector/config?wait=25&tag="+url.QueryEscape(tag), nil, &cfg)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			if st := errStatus(err); st == http.StatusUnauthorized || st == http.StatusForbidden {
				slog.Error("Taisclann refused this collector: it may have been disabled or removed. Re-join it with a new join code.", "err", err)
			} else {
				slog.Warn("cannot reach Taisclann", "err", err, "retryIn", backoff.String())
			}
			select {
			case <-ctx.Done():
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, time.Minute)
			continue
		}
		backoff = 5 * time.Second
		tag = cfg.Tag
		a.handleTests(ctx, cfg)
		a.handleDeployments(ctx, cfg)
		a.schedule(ctx, cfg)
	}
	a.wg.Wait()
	return nil
}

func (a *Agent) handleTests(ctx context.Context, cfg agentConfig) {
	for _, t := range cfg.Tests {
		a.mu.Lock()
		seen := a.testsSeen[t.ID]
		a.testsSeen[t.ID] = true
		a.mu.Unlock()
		if seen {
			continue
		}
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			start := time.Now()
			res := map[string]any{}
			tctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			ad, ok := adapter.Get(t.Adapter)
			secrets, err := a.open(t.Connection, t.Secrets)
			switch {
			case !ok:
				res["error"] = "this collector does not have the " + t.Adapter + " adapter: update it"
			case err != nil:
				res["error"] = err.Error()
			default:
				c := adapter.Config{Values: t.Config, Secrets: secrets}
				res["checks"] = ad.Check(tctx, c)
				items, _, err := adapter.Run(tctx, ad, c, 50)
				res["sample"] = items
				if err != nil {
					res["error"] = err.Error()
				}
			}
			res["durationMs"] = time.Since(start).Milliseconds()
			if err := a.client.Do(ctx, http.MethodPost, "/api/collector/tests/"+t.ID, res, nil); err != nil {
				slog.Warn("could not report a test", "err", err)
			}
			slog.Info("connection test finished", "connection", t.Connection, "adapter", t.Adapter)
		}()
	}
}

func (a *Agent) schedule(ctx context.Context, cfg agentConfig) {
	a.mu.Lock()
	a.lastCfg = cfg
	a.mu.Unlock()
	now := time.Now()
	for _, c := range cfg.Connections {
		a.mu.Lock()
		running := a.running[c.Name]
		requested := c.RunRequestedAt != "" && a.handled[c.Name] != c.RunRequestedAt
		due := false
		if d, err := time.ParseDuration(c.Schedule); err == nil && d > 0 {
			last, _ := time.Parse(time.RFC3339, c.LastRunAt)
			if s := a.started[c.Name]; s.After(last) {
				last = s
			}
			due = now.Sub(last) >= d
		}
		if running || (!requested && !due) {
			a.mu.Unlock()
			continue
		}
		a.running[c.Name] = true
		a.started[c.Name] = now
		trigger, requestedAt := "schedule", ""
		if requested {
			requestedAt = c.RunRequestedAt
			a.handled[c.Name] = c.RunRequestedAt
			trigger = c.RunTrigger
			if trigger == "" {
				trigger = "manual"
			}
		}
		a.mu.Unlock()

		c := c
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			defer func() {
				a.mu.Lock()
				delete(a.running, c.Name)
				last := a.lastCfg
				a.mu.Unlock()
				// A run requested while this one was running is in the
				// latest configuration: start it now rather than waiting
				// for the configuration to change.
				if ctx.Err() == nil {
					a.schedule(ctx, last)
				}
			}()
			rctx, cancel := context.WithTimeout(ctx, 6*time.Hour)
			defer cancel()
			secrets, err := a.open(c.Name, c.Secrets)
			var rep RunReport
			if err != nil {
				rep = RunReport{Source: c.Name, Status: "failed", Error: err.Error(), Adapter: c.Adapter, Trigger: trigger, RunID: NewRunID()}
			} else {
				conn := Connection{Name: c.Name, Adapter: c.Adapter, Config: adapter.Config{Values: c.Config, Secrets: secrets}}
				_, rep = RunConnection(rctx, a.client, conn, trigger)
			}
			rep.RequestedAt = requestedAt
			if err := a.client.Do(ctx, http.MethodPost, "/api/collector/runs", rep, nil); err != nil {
				slog.Warn("could not report the run", "connection", c.Name, "err", err)
			}
		}()
	}
}
