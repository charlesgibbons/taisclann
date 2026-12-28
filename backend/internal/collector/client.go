// Package collector runs discovery adapters and sends what they find to
// Taisclann. It works in two ways:
//
//   - as an agent, which joins Taisclann once with a join code and then takes
//     its connections, schedules and sealed secrets from Taisclann;
//   - standalone, from a configuration file or environment variables, with
//     an API token, for locked-down networks and configuration as code.
package collector

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
	"github.com/charlesgibbons/taisclann/backend/internal/tlsutil"
)

// Version is set at build time.
var Version = "dev"

// Result mirrors the ingest API's response.
type Result struct {
	RunID      string   `json:"runId"`
	Received   int      `json:"received"`
	New        int      `json:"new"`
	Updated    int      `json:"updated"`
	Unchanged  int      `json:"unchanged"`
	Conflicts  int      `json:"conflicts"`
	Rejected   int      `json:"rejected"`
	Relations  int      `json:"relations"`
	Missing    int      `json:"missing"`
	AutoLinked int      `json:"autoLinked"`
	Errors     []string `json:"errors"`
}

// Client talks to Taisclann.
type Client struct {
	BaseURL   string
	HTTP      *http.Client
	BatchSize int
	// Token returns the bearer token for a request; refresh asks for a new
	// one (agents' tokens expire after 15 minutes).
	Token func(ctx context.Context, refresh bool) (string, error)
	// Tenant, if set, is sent on every request; an answer naming another
	// tenant is refused.
	Tenant string
}

// tenantHeader names the customer an instance serves (api.TenantHeader).
const tenantHeader = "Taisclann-Tenant"

// HTTPError is a refusal from Taisclann.
type HTTPError struct {
	Status  int
	Message string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("Taisclann refused the request (%d): %s", e.Status, e.Message)
}

// ErrPinMismatch means the server's certificate is not the one pinned.
var ErrPinMismatch = errors.New("Taisclann's certificate does not match the pin in the join code: its certificate has changed, or this is not Taisclann. Ask for a new join code")

// untrusted reports certificate errors, which retrying cannot fix.
func untrusted(err error) bool {
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	var he x509.HostnameError
	var cv *tls.CertificateVerificationError
	return errors.Is(err, ErrPinMismatch) || errors.As(err, &ua) || errors.As(err, &ci) || errors.As(err, &he) || errors.As(err, &cv)
}

// TLSConfig trusts a pinned public key ("sha256-..."), or a CA file, or the
// system's certificates.
func TLSConfig(caFile, pin string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("reading CA file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("the CA file holds no PEM certificates")
		}
		cfg.RootCAs = pool
	}
	if pin != "" {
		// The pin replaces CA validation: the server must present exactly
		// this public key. Hostnames are not checked, because the pin is a
		// stronger check than a self-signed certificate's name.
		cfg.InsecureSkipVerify = caFile == "" //nolint:gosec // replaced by VerifyConnection
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || tlsutil.PinOf(cs.PeerCertificates[0]) != pin {
				return ErrPinMismatch
			}
			return nil
		}
	}
	return cfg, nil
}

// NewHTTPClient builds an HTTP client with a TLS configuration.
func NewHTTPClient(tlsCfg *tls.Config) *http.Client {
	return &http.Client{Timeout: 5 * time.Minute, Transport: &http.Transport{TLSClientConfig: tlsCfg, Proxy: http.ProxyFromEnvironment}}
}

// NewTokenClient builds a client that uses a fixed API token.
func NewTokenClient(baseURL, token, caFile string) (*Client, error) {
	base := strings.TrimRight(baseURL, "/")
	if !strings.HasPrefix(base, "https://") {
		return nil, errors.New("Taisclann's URL must use https")
	}
	if token == "" {
		return nil, errors.New("an API token with the ingest:write scope is required")
	}
	tlsCfg, err := TLSConfig(caFile, "")
	if err != nil {
		return nil, err
	}
	return &Client{BaseURL: base, HTTP: NewHTTPClient(tlsCfg), BatchSize: 1000,
		Token: func(context.Context, bool) (string, error) { return token, nil }}, nil
}

// NewClientFromEnv reads TAISCLANN_URL, TAISCLANN_TOKEN(_FILE) and TAISCLANN_CA_FILE.
func NewClientFromEnv() (*Client, error) {
	token, err := Secret("TAISCLANN_TOKEN")
	if err != nil {
		return nil, err
	}
	if Env("TAISCLANN_URL", "") == "" {
		return nil, errors.New("set TAISCLANN_URL, e.g. https://taisclann:8443")
	}
	return NewTokenClient(Env("TAISCLANN_URL", ""), token, Env("TAISCLANN_CA_FILE", ""))
}

// NewRunID makes a run ID: a timestamp and a random suffix.
func NewRunID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return time.Now().UTC().Format("20060102T150405Z") + "-" + hex.EncodeToString(b)
}

// Send delivers items in chunks sharing one run ID. Only the last chunk is
// marked complete, so items missing from the whole run are flagged.
func (c *Client) Send(ctx context.Context, source, sourceName, runID string, items []adapter.Item, types []string) (Result, error) {
	size := c.BatchSize
	if size <= 0 || size > 5000 {
		size = 1000
	}
	if runID == "" {
		runID = NewRunID()
	}
	total := Result{RunID: runID}
	for start := 0; start == 0 || start < len(items); start += size {
		end := min(start+size, len(items))
		last := end >= len(items)
		body := map[string]any{"runId": runID, "items": items[start:end], "sourceName": sourceName}
		if last {
			body["complete"] = types != nil && len(types) > 0
			body["types"] = types
		}
		var res Result
		if err := c.Do(ctx, http.MethodPost, "/api/ingest/"+source, body, &res); err != nil {
			return total, err
		}
		total.Received += res.Received
		total.New += res.New
		total.Updated += res.Updated
		total.Unchanged += res.Unchanged
		total.Conflicts += res.Conflicts
		total.Rejected += res.Rejected
		total.Relations += res.Relations
		total.Missing += res.Missing
		total.AutoLinked += res.AutoLinked
		total.Errors = append(total.Errors, res.Errors...)
		if last {
			break
		}
	}
	return total, nil
}

// Do sends a JSON request, retrying on throttling and server errors.
func (c *Client) Do(ctx context.Context, method, path string, body, out any) error {
	var raw []byte
	if body != nil {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return err
		}
	}
	var lastErr error
	refreshed := false
	for attempt := 0; attempt < 4; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bytes.NewReader(raw))
		if err != nil {
			return err
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("X-Collector-Version", Version)
		if c.Tenant != "" {
			req.Header.Set(tenantHeader, c.Tenant)
		}
		if h, err := os.Hostname(); err == nil {
			req.Header.Set("X-Collector-Host", h)
		}
		if c.Token != nil {
			tok, err := c.Token(ctx, false)
			if err != nil {
				return err
			}
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			if untrusted(err) || ctx.Err() != nil {
				return err
			}
			lastErr = err
		} else {
			data, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
			resp.Body.Close()
			if got := resp.Header.Get(tenantHeader); c.Tenant != "" && got != c.Tenant {
				return fmt.Errorf("%s answers for another organisation (%q, not %q): check the address, or join again", c.BaseURL, got, c.Tenant)
			}
			switch {
			case resp.StatusCode >= 200 && resp.StatusCode < 300:
				if out == nil || len(data) == 0 {
					return nil
				}
				return json.Unmarshal(data, out)
			case resp.StatusCode == http.StatusUnauthorized && c.Token != nil && !refreshed:
				refreshed = true
				if _, err := c.Token(ctx, true); err != nil {
					return err
				}
				attempt--
				continue
			case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
				lastErr = fmt.Errorf("Taisclann returned %s", resp.Status)
			default:
				var e struct {
					Error string `json:"error"`
				}
				_ = json.Unmarshal(data, &e)
				return &HTTPError{Status: resp.StatusCode, Message: e.Error}
			}
		}
		if attempt == 3 {
			break
		}
		slog.Warn("retrying request to Taisclann", "path", path, "attempt", attempt+1, "err", lastErr)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(5*(attempt+1)) * time.Second):
		}
	}
	return lastErr
}

// Env reads an environment variable with a default.
func Env(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// Secret reads NAME_FILE (preferred) or NAME.
func Secret(name string) (string, error) {
	if p := os.Getenv(name + "_FILE"); p != "" {
		b, err := os.ReadFile(p)
		if err != nil {
			return "", fmt.Errorf("reading %s_FILE: %w", name, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	return os.Getenv(name), nil
}
