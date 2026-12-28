package probe

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Enrolment codes look like tcpe_<key id>.<secret>[.<certificate pin>].
const EnrolPrefix = "tcpe_"

// Identity is what the probe keeps between runs, readable only by root
// (or SYSTEM): its ID, its private key and where Taisclann is.
type Identity struct {
	URL        string `json:"url"`
	ProbeID    string `json:"probeId"`
	HostID     string `json:"hostId"`
	Source     string `json:"source"`
	PrivateKey string `json:"privateKey"` // Ed25519 seed, base64url
	Pin        string `json:"pin,omitempty"`
	CAFile     string `json:"caFile,omitempty"`
	EnrolledAt string `json:"enrolledAt"`
	// UpdateKey is Taisclann's Ed25519 key for signing probe builds, given
	// at enrolment; updates signed with any other key are refused.
	UpdateKey string `json:"updateKey,omitempty"`
	// Tenant is the customer the instance serves, when Taisclann runs as a
	// service: sent on every request, and an instance naming another refused.
	Tenant string `json:"tenant,omitempty"`
}

// tenantTransport sends the tenant and refuses answers for another one.
type tenantTransport struct {
	tenant string
	next   http.RoundTripper
}

func (t tenantTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Taisclann-Tenant", t.tenant)
	resp, err := t.next.RoundTrip(r)
	if err == nil && resp.Header.Get("Taisclann-Tenant") != t.tenant {
		resp.Body.Close()
		return nil, fmt.Errorf("%s answers for another organisation: check the address, or enrol again", r.URL.Host)
	}
	return resp, err
}

// StateDir is where the identity is kept.
func StateDir() string {
	if d := os.Getenv("TAISCLANN_PROBE_DIR"); d != "" {
		return d
	}
	return defaultStateDir()
}

func defaultStateDir() string {
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(firstOr(os.Getenv("ProgramData"), `C:\ProgramData`), "Taisclann", "Probe")
	case "darwin":
		return "/Library/Application Support/Taisclann Probe"
	}
	return "/var/lib/taisclann-probe"
}

func identityPath(dir string) string { return filepath.Join(dir, "identity.json") }

// LoadIdentity reads the saved identity.
func LoadIdentity(dir string) (Identity, error) {
	var id Identity
	b, err := os.ReadFile(identityPath(dir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return id, errors.New("this host is not enrolled yet: run `taisclann-probe enrol --url <Taisclann> --code <enrolment code>` first")
		}
		return id, err
	}
	err = json.Unmarshal(b, &id)
	return id, err
}

// SaveIdentity writes the identity, readable only by its owner.
func SaveIdentity(dir string, id Identity) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(id, "", "  ")
	tmp := identityPath(dir) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	restrictToAdmins(tmp)
	return os.Rename(tmp, identityPath(dir))
}

// ParseEnrolCode splits an enrolment code.
func ParseEnrolCode(code string) (keyID, secret, pin string, err error) {
	code = strings.TrimSpace(code)
	if !strings.HasPrefix(code, EnrolPrefix) {
		return "", "", "", errors.New("an enrolment code starts with " + EnrolPrefix)
	}
	parts := strings.Split(strings.TrimPrefix(code, EnrolPrefix), ".")
	if len(parts) < 2 || len(parts) > 3 || parts[0] == "" || parts[1] == "" {
		return "", "", "", errors.New("that enrolment code is incomplete: copy it again from Taisclann")
	}
	if len(parts) == 3 {
		pin = parts[2]
	}
	return parts[0], parts[1], pin, nil
}

// SignedMessage is what a probe signs to get an access token. Taisclann
// checks the same bytes.
func SignedMessage(probeID, nonce string) []byte {
	return []byte("taisclann probe token v1\n" + probeID + "\n" + nonce)
}

// ErrPin means the server's certificate is not the one pinned.
var ErrPin = errors.New("Taisclann's certificate does not match the pin in the enrolment code: its certificate has changed, or this is not Taisclann. Enrol again with a new code")

// PinOf is "sha256-" + base64url of the SHA-256 of the certificate's public key.
func PinOf(c *x509.Certificate) string {
	h := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return "sha256-" + base64.RawURLEncoding.EncodeToString(h[:])
}

func httpClient(caFile, pin string) (*http.Client, error) {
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
		// this public key.
		cfg.InsecureSkipVerify = caFile == "" //nolint:gosec // replaced by VerifyConnection
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || PinOf(cs.PeerCertificates[0]) != pin {
				return ErrPin
			}
			return nil
		}
	}
	return &http.Client{Timeout: 2 * time.Minute, Transport: &http.Transport{TLSClientConfig: cfg, Proxy: http.ProxyFromEnvironment}}, nil
}

// HTTPError is a refusal from Taisclann.
type HTTPError struct {
	Status  int
	Message string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("Taisclann refused the request (%d): %s", e.Status, e.Message)
}

func call(ctx context.Context, c *http.Client, method, url, token string, body, out any) error {
	var raw []byte
	if body != nil {
		raw, _ = json.Marshal(body)
	}
	var last error
	for attempt := 0; attempt < 4; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(5*attempt) * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(raw))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "taisclann-probe/"+Version)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := c.Do(req)
		if err != nil {
			if errors.Is(err, ErrPin) || ctx.Err() != nil {
				return err
			}
			var ce *tls.CertificateVerificationError
			if errors.As(err, &ce) {
				return err
			}
			last = err
			continue
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		switch {
		case resp.StatusCode < 300:
			if out != nil && len(data) > 0 {
				return json.Unmarshal(data, out)
			}
			return nil
		case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
			last = fmt.Errorf("Taisclann returned %s", resp.Status)
		default:
			var e struct {
				Error string `json:"error"`
			}
			_ = json.Unmarshal(data, &e)
			return &HTTPError{Status: resp.StatusCode, Message: firstOr(e.Error, resp.Status)}
		}
	}
	return last
}

// Enrol registers this host with Taisclann and saves its identity.
func Enrol(ctx context.Context, url, code, caFile, dir string, r Report) (Identity, error) {
	url = strings.TrimRight(strings.TrimSpace(url), "/")
	if !strings.HasPrefix(url, "https://") {
		return Identity{}, errors.New("Taisclann's address must start with https://")
	}
	_, _, pin, err := ParseEnrolCode(code)
	if err != nil {
		return Identity{}, err
	}
	c, err := httpClient(caFile, pin)
	if err != nil {
		return Identity{}, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Identity{}, err
	}
	var res struct {
		ProbeID   string `json:"probeId"`
		Source    string `json:"source"`
		UpdateKey string `json:"updateKey"`
		Tenant    string `json:"tenant"`
	}
	err = call(ctx, c, http.MethodPost, url+"/api/probe/enrol", "", map[string]any{
		"code": strings.TrimSpace(code), "hostId": r.HostID, "hostname": r.Hostname, "os": strings.TrimSpace(r.OS + " " + r.OSVersion),
		"version": Version, "publicKey": base64.RawURLEncoding.EncodeToString(pub),
	}, &res)
	if err != nil {
		return Identity{}, err
	}
	id := Identity{URL: url, ProbeID: res.ProbeID, HostID: r.HostID, Source: res.Source, Pin: pin, CAFile: caFile,
		PrivateKey: base64.RawURLEncoding.EncodeToString(priv.Seed()), EnrolledAt: time.Now().UTC().Format(time.RFC3339), UpdateKey: res.UpdateKey, Tenant: res.Tenant}
	return id, SaveIdentity(dir, id)
}

// Session is a signed-in probe: one token for the config, the report and
// any acknowledgements of one run.
type Session struct {
	ID     Identity
	client *http.Client
	token  string
}

// SignIn signs a fresh challenge with the host's key for a 15-minute token.
func SignIn(ctx context.Context, id Identity) (*Session, error) {
	c, err := httpClient(id.CAFile, id.Pin)
	if err == nil && id.Tenant != "" {
		next := c.Transport
		if next == nil {
			next = http.DefaultTransport
		}
		c.Transport = tenantTransport{tenant: id.Tenant, next: next}
	}
	if err != nil {
		return nil, err
	}
	seed, err := base64.RawURLEncoding.DecodeString(id.PrivateKey)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("the saved identity is damaged: enrol this host again")
	}
	var ch struct {
		Nonce string `json:"nonce"`
	}
	if err := call(ctx, c, http.MethodPost, id.URL+"/api/probe/challenge", "", map[string]string{"probeId": id.ProbeID}, &ch); err != nil {
		return nil, err
	}
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), SignedMessage(id.ProbeID, ch.Nonce))
	var tok struct {
		Token string `json:"token"`
	}
	if err := call(ctx, c, http.MethodPost, id.URL+"/api/probe/token", "", map[string]string{
		"probeId": id.ProbeID, "nonce": ch.Nonce, "signature": base64.RawURLEncoding.EncodeToString(sig)}, &tok); err != nil {
		return nil, err
	}
	return &Session{ID: id, client: c, token: tok.Token}, nil
}

// Config is what Taisclann tells a probe on each check: its group's settings,
// any commands for it and, where its group keeps it up to date, a newer build.
type Config struct {
	Group    string    `json:"group"`
	Every    int       `json:"every"` // seconds between reports
	Collect  Options   `json:"collect"`
	Commands []Command `json:"commands"`
	Update   *Update   `json:"update,omitempty"`
}

// Command is an instruction from an administrator.
type Command struct {
	ID   string `json:"id"`
	Kind string `json:"kind"` // run, uninstall
	At   string `json:"at"`
}

// Update is a newer probe build for this platform, signed by Taisclann.
type Update struct {
	Version   string `json:"version"`
	Path      string `json:"path"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	Signature string `json:"signature"`
}

// Config asks for the probe's settings and commands, saying which version
// it runs and on what.
func (s *Session) Config(ctx context.Context) (Config, error) {
	var cfg Config
	err := call(ctx, s.client, http.MethodGet, s.ID.URL+"/api/probe/config?version="+Version+"&os="+runtime.GOOS+"&arch="+runtime.GOARCH, s.token, nil, &cfg)
	return cfg, err
}

// Ack reports a command's outcome.
func (s *Session) Ack(ctx context.Context, id, status, detail string) error {
	return call(ctx, s.client, http.MethodPost, s.ID.URL+"/api/probe/commands/"+id, s.token, map[string]string{"status": status, "detail": detail}, nil)
}

// Report sends a report's items.
func (s *Session) Report(ctx context.Context, r Report) (map[string]any, error) {
	if r.HostID != s.ID.HostID {
		return nil, fmt.Errorf("this host's ID (%s) is not the one it enrolled with (%s): it may be a copy of another machine. Enrol it again", r.HostID, s.ID.HostID)
	}
	var res map[string]any
	if err := call(ctx, s.client, http.MethodPost, s.ID.URL+"/api/ingest/"+s.ID.Source, s.token, IngestRequest(r), &res); err != nil {
		return nil, err
	}
	return res, nil
}

// BuildMessage is what Taisclann signs for each probe build.
func BuildMessage(goos, arch, version, sha string) []byte {
	return []byte("taisclann probe build v1\n" + goos + "/" + arch + "\n" + version + "\n" + sha)
}

// Download fetches an update and checks its size, SHA-256 and signature
// against the key the host was given when it enrolled. It returns the
// build's bytes.
func (s *Session) Download(ctx context.Context, u Update) ([]byte, error) {
	if s.ID.UpdateKey == "" {
		return nil, errors.New("this host enrolled before signed updates; enrol it again to let it update itself")
	}
	pub, err := base64.RawURLEncoding.DecodeString(s.ID.UpdateKey)
	sig, err2 := base64.RawURLEncoding.DecodeString(u.Signature)
	if err != nil || err2 != nil || len(pub) != ed25519.PublicKeySize ||
		!ed25519.Verify(pub, BuildMessage(runtime.GOOS, runtime.GOARCH, u.Version, u.SHA256), sig) {
		return nil, errors.New("the update's signature does not match Taisclann's update key: not installing it")
	}
	if u.Size <= 0 || u.Size > 200<<20 || !strings.HasPrefix(u.Path, "/api/probe/download/") {
		return nil, errors.New("the update's details are not valid")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.ID.URL+u.Path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("downloading the update: %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, u.Size+1))
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	if int64(len(b)) != u.Size || hex.EncodeToString(sum[:]) != u.SHA256 {
		return nil, errors.New("the downloaded update does not match its SHA-256: not installing it")
	}
	return b, nil
}

// Send signs in and sends a report: for callers that need nothing else.
func Send(ctx context.Context, id Identity, r Report) (map[string]any, error) {
	if r.HostID != id.HostID {
		return nil, fmt.Errorf("this host's ID (%s) is not the one it enrolled with (%s): it may be a copy of another machine. Enrol it again", r.HostID, id.HostID)
	}
	s, err := SignIn(ctx, id)
	if err != nil {
		return nil, err
	}
	return s.Report(ctx, r)
}

// IngestRequest is the body sent for a report: one complete run for this
// host alone, so what has gone from it since the last run is flagged.
func IngestRequest(r Report) map[string]any {
	return map[string]any{
		"runId":      "probe-" + r.HostID + "-" + strings.ReplaceAll(r.CollectedAt, ":", ""),
		"sourceName": "Taisclann probes",
		"complete":   true,
		"types":      []string{"server", "database"},
		"keyPrefix":  HostKey(r.HostID),
		"items":      Items(r),
		"warnings":   r.Warnings,
	}
}
