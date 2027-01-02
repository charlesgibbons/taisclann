// Package config reads Taisclann's settings from environment variables.
// Any setting ending in _FILE reads the value from a file instead, which is how
// Docker and Kubernetes secrets are mounted.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type TLSMode string

const (
	// TLSFiles serves HTTPS with the certificate and key given in TLS_CERT/TLS_KEY.
	TLSFiles TLSMode = "files"
	// TLSSelfSigned generates a self-signed certificate in the data directory (for evaluation).
	TLSSelfSigned TLSMode = "self-signed"
	// TLSProxy serves plain HTTP for a TLS-terminating reverse proxy on a private network.
	TLSProxy TLSMode = "proxy"
)

type OIDC struct {
	Issuer        string
	ClientID      string
	ClientSecret  string
	RedirectURL   string
	Scopes        []string
	AutoProvision bool
	DefaultRole   string
	DisplayName   string
	// ID names the provider in sign-in requests: "env" for the one set by
	// these environment variables.
	ID string
	// ACRValues, when set, is sent as acr_values to ask the provider for a
	// level of assurance (such as multi-factor sign-in).
	ACRValues string
}

func (o OIDC) Enabled() bool { return o.Issuer != "" && o.ClientID != "" }

type Config struct {
	Addr        string
	PublicURL   string
	DataDir     string
	StoreEngine string // "duckdb" (default) or "memory" (tests/demos only)
	DBKey       string
	// FieldKey encrypts sensitive attributes a second time (TAISCLANN_FIELD_KEY
	// or _FILE). Empty: a key made at first start and kept in the encrypted
	// database. FieldKeyBytes is the
	// key itself, set at start-up.
	FieldKey      string
	FieldKeyBytes []byte
	FieldKeyOwn   bool
	// Backups: a folder, how often (hours) and for how long (days), and the
	// key backups are encrypted with (TAISCLANN_BACKUP_KEY or _FILE).
	BackupDir      string
	BackupEvery    time.Duration
	BackupKeepDays int
	BackupKey      string
	ExtensionDir   string
	TLSMode        TLSMode
	TLSCert        string
	TLSKey         string
	StaticDir      string
	// ProbeDir holds the probe's builds, served for download.
	ProbeDir      string
	SessionTTL    time.Duration
	SessionIdle   time.Duration
	OIDC          OIDC
	TrustProxyHdr bool
	// SetupToken, if set, must be entered in the first-run wizard, so nobody
	// else who can reach a fresh server can claim the administrator account.
	SetupToken string
	// TokenMaxDays caps API token lifetimes.
	TokenMaxDays int
	// WebhookAllowHTTP lets webhooks use plain http:// addresses, for test
	// systems only: events would cross the network unencrypted.
	WebhookAllowHTTP bool
	// TenantID names the customer this instance serves when Taisclann is run
	// as a service, one instance per customer. Empty for a single
	// organisation's own install.
	TenantID string
	// KeyProvider says where the database key comes from: "env" (the key
	// itself, in DB_KEY) or a key service that unwraps DB_KEY_WRAPPED.
	KeyProvider  string
	DBKeyWrapped string
	// KeyRef names the key-encryption key at the key service.
	KeyRef string
	// FeedMirror, if set, is the address the public security feeds are read
	// from instead of their sources (the control plane's mirror).
	FeedMirror string
	// ModulesOff lists optional components that are turned off
	// (api.Modules; checked by api.CheckModulesOff).
	ModulesOff []string
}

// TenantIDPattern is what a tenant ID may look like: it appears in hostnames,
// Kubernetes namespaces and token prefixes.
var TenantIDPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,38}[a-z0-9]$`)

func get(name, def string) (string, error) {
	if path := os.Getenv("TAISCLANN_" + name + "_FILE"); path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return "", fmt.Errorf("reading TAISCLANN_%s_FILE: %w", name, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	if v := os.Getenv("TAISCLANN_" + name); v != "" {
		return v, nil
	}
	return def, nil
}

func mustGet(errs *[]error, name, def string) string {
	v, err := get(name, def)
	if err != nil {
		*errs = append(*errs, err)
	}
	return v
}

func duration(errs *[]error, name, def string) time.Duration {
	d, err := time.ParseDuration(mustGet(errs, name, def))
	if err != nil {
		*errs = append(*errs, fmt.Errorf("TAISCLANN_%s: %w", name, err))
	}
	return d
}

// Load reads the configuration from the environment.
func Load() (Config, error) {
	var errs []error
	c := Config{
		Addr:          mustGet(&errs, "ADDR", ":8443"),
		PublicURL:     strings.TrimRight(mustGet(&errs, "PUBLIC_URL", "https://localhost:8443"), "/"),
		DataDir:       mustGet(&errs, "DATA_DIR", "./data"),
		StoreEngine:   mustGet(&errs, "STORE", "duckdb"),
		DBKey:         mustGet(&errs, "DB_KEY", ""),
		ExtensionDir:  mustGet(&errs, "DUCKDB_EXTENSION_DIR", ""),
		TLSMode:       TLSMode(mustGet(&errs, "TLS_MODE", string(TLSSelfSigned))),
		TLSCert:       mustGet(&errs, "TLS_CERT", ""),
		TLSKey:        mustGet(&errs, "TLS_KEY", ""),
		StaticDir:     mustGet(&errs, "STATIC_DIR", ""),
		ProbeDir:      mustGet(&errs, "PROBE_BUILDS", ""),
		SessionTTL:    duration(&errs, "SESSION_TTL", "12h"),
		SessionIdle:   duration(&errs, "SESSION_IDLE", "1h"),
		TrustProxyHdr: mustGet(&errs, "TRUST_PROXY_HEADERS", "false") == "true",
		SetupToken:    mustGet(&errs, "SETUP_TOKEN", ""),
	}
	c.WebhookAllowHTTP = mustGet(&errs, "WEBHOOK_ALLOW_HTTP", "false") == "true"
	c.TenantID = mustGet(&errs, "TENANT_ID", "")
	if c.TenantID != "" && !TenantIDPattern.MatchString(c.TenantID) {
		errs = append(errs, errors.New("TAISCLANN_TENANT_ID must be 3 to 40 lower-case letters, digits and dashes, starting with a letter"))
	}
	c.KeyProvider = mustGet(&errs, "KEY_PROVIDER", "env")
	c.DBKeyWrapped = mustGet(&errs, "DB_KEY_WRAPPED", "")
	c.FieldKey = mustGet(&errs, "FIELD_KEY", "")
	c.BackupDir = mustGet(&errs, "BACKUP_DIR", "")
	c.BackupKey = mustGet(&errs, "BACKUP_KEY", "")
	if h, err := strconv.Atoi(mustGet(&errs, "BACKUP_EVERY_HOURS", "24")); err == nil && h >= 1 && h <= 24*31 {
		c.BackupEvery = time.Duration(h) * time.Hour
	} else {
		errs = append(errs, errors.New("TAISCLANN_BACKUP_EVERY_HOURS must be a whole number of hours from 1 to 744"))
	}
	if d, err := strconv.Atoi(mustGet(&errs, "BACKUP_KEEP_DAYS", "14")); err == nil && d >= 1 && d <= 3650 {
		c.BackupKeepDays = d
	} else {
		errs = append(errs, errors.New("TAISCLANN_BACKUP_KEEP_DAYS must be a whole number of days from 1 to 3650"))
	}
	if c.BackupDir != "" && c.BackupKey == "" {
		errs = append(errs, errors.New("TAISCLANN_BACKUP_DIR is set, so TAISCLANN_BACKUP_KEY (or TAISCLANN_BACKUP_KEY_FILE) is needed: backups are encrypted with a key of their own. Make one with `taisclann gen-key`"))
	}
	c.KeyRef = mustGet(&errs, "KEY_REF", "")
	c.FeedMirror = strings.TrimRight(mustGet(&errs, "FEED_MIRROR", ""), "/")
	for _, m := range strings.Split(mustGet(&errs, "MODULES_OFF", ""), ",") {
		if m = strings.TrimSpace(m); m != "" {
			c.ModulesOff = append(c.ModulesOff, m)
		}
	}
	if v := mustGet(&errs, "TOKEN_MAX_DAYS", "365"); v != "" {
		if _, err := fmt.Sscanf(v, "%d", &c.TokenMaxDays); err != nil || c.TokenMaxDays < 1 || c.TokenMaxDays > 3650 {
			errs = append(errs, errors.New("TAISCLANN_TOKEN_MAX_DAYS must be between 1 and 3650"))
		}
	}
	c.OIDC = OIDC{
		Issuer:        strings.TrimRight(mustGet(&errs, "OIDC_ISSUER", ""), "/"),
		ClientID:      mustGet(&errs, "OIDC_CLIENT_ID", ""),
		ClientSecret:  mustGet(&errs, "OIDC_CLIENT_SECRET", ""),
		RedirectURL:   mustGet(&errs, "OIDC_REDIRECT_URL", ""),
		Scopes:        strings.Fields(mustGet(&errs, "OIDC_SCOPES", "openid profile email")),
		AutoProvision: mustGet(&errs, "OIDC_AUTO_PROVISION", "false") == "true",
		DefaultRole:   mustGet(&errs, "OIDC_DEFAULT_ROLE", "viewer"),
		DisplayName:   mustGet(&errs, "OIDC_DISPLAY_NAME", "single sign-on"),
		ID:            "env",
	}
	if c.OIDC.Enabled() && c.OIDC.RedirectURL == "" {
		c.OIDC.RedirectURL = c.PublicURL + "/api/auth/oidc/callback"
	}

	switch c.StoreEngine {
	case "duckdb":
		if c.KeyProvider != "env" {
			if c.DBKeyWrapped == "" || c.KeyRef == "" {
				errs = append(errs, fmt.Errorf("TAISCLANN_KEY_PROVIDER=%s needs TAISCLANN_DB_KEY_WRAPPED and TAISCLANN_KEY_REF", c.KeyProvider))
			}
			if c.DBKey != "" {
				errs = append(errs, errors.New("set TAISCLANN_DB_KEY or a key provider, not both"))
			}
		} else if c.DBKey == "" {
			errs = append(errs, errors.New("TAISCLANN_DB_KEY (or TAISCLANN_DB_KEY_FILE) is required: the database is always encrypted at rest. Generate a key with `taisclann gen-key`"))
		}
	case "memory":
	default:
		errs = append(errs, fmt.Errorf("TAISCLANN_STORE must be duckdb or memory, not %q", c.StoreEngine))
	}
	switch c.TLSMode {
	case TLSFiles:
		if c.TLSCert == "" || c.TLSKey == "" {
			errs = append(errs, errors.New("TLS_MODE=files needs TAISCLANN_TLS_CERT and TAISCLANN_TLS_KEY"))
		}
	case TLSSelfSigned, TLSProxy:
	default:
		errs = append(errs, fmt.Errorf("TAISCLANN_TLS_MODE must be files, self-signed or proxy, not %q", c.TLSMode))
	}
	if abs, err := filepath.Abs(c.DataDir); err == nil {
		c.DataDir = abs
	}
	return c, errors.Join(errs...)
}

// SecureCookies reports whether cookies should carry the Secure attribute.
// Browsers treat http://localhost as a secure context, so this stays true
// except when the public URL itself is plain http.
func (c Config) SecureCookies() bool { return !strings.HasPrefix(c.PublicURL, "http://") }
