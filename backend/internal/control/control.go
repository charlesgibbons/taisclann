// Package control is Taisclann's control plane, for running Taisclann as a
// service: one isolated instance per customer (a tenant), each with its own
// database, its own key-encryption key at a key service, its own hostname
// and, on Kubernetes, its own namespace (docs/SAAS.md).
//
// The control plane holds no customer data. It keeps a register of tenants,
// creates and destroys their keys, starts, stops, upgrades and removes their
// instances through a driver, watches their health, and serves one shared
// copy of the public security feeds to them all.
package control

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/config"
	"github.com/charlesgibbons/taisclann/backend/internal/keys"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Collections in the control plane's own store.
const (
	CollTenants = "_tenants"
	CollEvents  = "_tenant_events"
)

// Tenant states.
const (
	StateProvisioning = "provisioning"
	StateActive       = "active"
	StateSuspended    = "suspended"
	StateFailed       = "failed"
	StateDeleting     = "deleting"
	StateDeleted      = "deleted"
)

// Tenant is one customer's instance, as the register holds it.
type Tenant struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Hostname   string    `json:"hostname"`
	PublicURL  string    `json:"publicUrl"`
	AdminEmail string    `json:"adminEmail,omitempty"`
	Plan       string    `json:"plan,omitempty"`
	State      string    `json:"state"`
	Error      string    `json:"error,omitempty"`
	Version    string    `json:"version"`
	Driver     string    `json:"driver"`
	KeyRef     string    `json:"keyRef,omitempty"`
	CreatedAt  time.Time `json:"createdAt"`
	// Health, from the last check.
	Healthy      bool      `json:"healthy"`
	LastSeen     time.Time `json:"lastSeen,omitzero"`
	SeenVersion  string    `json:"seenVersion,omitempty"`
	HealthDetail string    `json:"healthDetail,omitempty"`
	// Set when the tenant was deleted: when its key was destroyed.
	ShreddedAt time.Time `json:"shreddedAt,omitzero"`

	wrappedKey string
	setupToken string
}

// Spec is what a driver needs to run one tenant's instance. Secrets go to the
// instance only, never into logs or the register's answers.
type Spec struct {
	ID        string
	Hostname  string
	PublicURL string
	Image     string
	Version   string
	// Env holds TAISCLANN_* settings that are not secret.
	Env map[string]string
	// Secrets holds TAISCLANN_* settings that are: the wrapped database key
	// and the set-up token.
	Secrets map[string]string
}

// Status is what a driver reports about an instance.
type Status struct {
	Running bool
	// URL is where the control plane reaches the instance for health
	// checks (inside the cluster, or a local port).
	URL string
}

// Driver runs tenants' instances somewhere: as local processes, Docker
// containers or Helm releases on Kubernetes.
type Driver interface {
	Name() string
	// Apply creates the instance or brings it to the spec (an upgrade).
	Apply(ctx context.Context, s Spec) error
	Suspend(ctx context.Context, id string) error
	Resume(ctx context.Context, id string) error
	// Remove deletes the instance and its data volume.
	Remove(ctx context.Context, id string) error
	Status(ctx context.Context, id string) (Status, error)
}

// Config is the control plane's own settings.
type Config struct {
	// BaseDomain: a tenant's hostname is <id>.<BaseDomain> unless given.
	BaseDomain string
	// Image and Version of Taisclann that new tenants get.
	Image   string
	Version string
	// KeyProviderName goes to each instance as TAISCLANN_KEY_PROVIDER.
	KeyProviderName string
	// InstanceEnv is added to every instance (the key service's address,
	// the feed mirror, ...).
	InstanceEnv map[string]string
	// AdminTokenHash is the SHA-256 (hex) of the operators' API token.
	AdminTokenHash string
}

// Plane is the control plane.
type Plane struct {
	Cfg    Config
	Store  store.Store
	Keys   keys.Provider
	Driver Driver
	// Health is how instances are checked; tests replace it.
	Health func(ctx context.Context, t Tenant, st Status) (version, tenant string, err error)

	mu sync.Mutex // one change to the register at a time
}

// ErrNotFound is returned for an unknown tenant.
var ErrNotFound = errors.New("no such tenant")

// Problem is an error to show to the operator as it stands.
type Problem struct {
	Status int
	Msg    string
}

func (p *Problem) Error() string { return p.Msg }

func problem(status int, format string, a ...any) error {
	return &Problem{Status: status, Msg: fmt.Sprintf(format, a...)}
}

func randomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// HashToken is how operators' tokens are kept.
func HashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

// CheckAdminToken compares in constant time.
func (p *Plane) CheckAdminToken(t string) bool {
	if p.Cfg.AdminTokenHash == "" || t == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(HashToken(t)), []byte(p.Cfg.AdminTokenHash)) == 1
}

func tenantFrom(d store.Doc) Tenant {
	s := func(k string) string { v, _ := d.Data[k].(string); return v }
	t := Tenant{ID: d.ID, Name: s("name"), Hostname: s("hostname"), PublicURL: s("publicUrl"), AdminEmail: s("adminEmail"),
		Plan: s("plan"), State: s("state"), Error: s("error"), Version: s("version"), Driver: s("driver"), KeyRef: s("keyRef"),
		CreatedAt: d.CreatedAt, Healthy: d.Data["healthy"] == true, SeenVersion: s("seenVersion"), HealthDetail: s("healthDetail"),
		wrappedKey: s("wrappedKey"), setupToken: s("setupToken")}
	t.LastSeen, _ = time.Parse(time.RFC3339, s("lastSeen"))
	t.ShreddedAt, _ = time.Parse(time.RFC3339, s("shreddedAt"))
	return t
}

func (t Tenant) data() map[string]any {
	m := map[string]any{"name": t.Name, "hostname": t.Hostname, "publicUrl": t.PublicURL, "adminEmail": t.AdminEmail, "plan": t.Plan,
		"state": t.State, "error": t.Error, "version": t.Version, "driver": t.Driver, "keyRef": t.KeyRef, "healthy": t.Healthy,
		"seenVersion": t.SeenVersion, "healthDetail": t.HealthDetail, "wrappedKey": t.wrappedKey, "setupToken": t.setupToken}
	if !t.LastSeen.IsZero() {
		m["lastSeen"] = t.LastSeen.UTC().Format(time.RFC3339)
	}
	if !t.ShreddedAt.IsZero() {
		m["shreddedAt"] = t.ShreddedAt.UTC().Format(time.RFC3339)
	}
	return m
}

func (p *Plane) save(ctx context.Context, t Tenant) error {
	_, err := p.Store.Update(ctx, CollTenants, t.ID, t.data(), 0, "control")
	return err
}

func (p *Plane) event(ctx context.Context, id, actor, action, detail string) {
	_, err := p.Store.Create(ctx, CollEvents, "", map[string]any{"tenant": id, "actor": actor, "action": action, "detail": detail,
		"at": time.Now().UTC().Format(time.RFC3339)}, actor)
	if err != nil {
		slog.Error("recording a tenant event", "tenant", id, "err", err)
	}
	slog.Info("tenant", "tenant", id, "action", action, "actor", actor, "detail", detail)
}

// Get returns one tenant.
func (p *Plane) Get(ctx context.Context, id string) (Tenant, error) {
	d, err := p.Store.Get(ctx, CollTenants, id)
	if errors.Is(err, store.ErrNotFound) {
		return Tenant{}, ErrNotFound
	}
	if err != nil {
		return Tenant{}, err
	}
	return tenantFrom(d), nil
}

// List returns every tenant, deleted ones too, by ID.
func (p *Plane) List(ctx context.Context) ([]Tenant, error) {
	docs, err := store.ListAll(ctx, p.Store, CollTenants, store.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]Tenant, 0, len(docs))
	for _, d := range docs {
		out = append(out, tenantFrom(d))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// Events returns a tenant's history, newest first.
func (p *Plane) Events(ctx context.Context, id string) ([]map[string]any, error) {
	docs, err := store.ListAll(ctx, p.Store, CollEvents, store.ListOptions{Filter: map[string]string{"tenant": id}})
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(docs))
	for _, d := range docs {
		out = append(out, map[string]any{"at": d.Data["at"], "actor": d.Data["actor"], "action": d.Data["action"], "detail": d.Data["detail"]})
	}
	sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]["at"]) > fmt.Sprint(out[j]["at"]) })
	return out, nil
}

// NewTenant is what an operator gives to create a tenant.
type NewTenant struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Hostname   string `json:"hostname"`
	AdminEmail string `json:"adminEmail"`
	Plan       string `json:"plan"`
}

// Created is the answer to Create: the set-up token is shown this once.
type Created struct {
	Tenant     Tenant `json:"tenant"`
	SetupToken string `json:"setupToken"`
}

// Create registers a tenant, makes its key-encryption key and a fresh
// database key wrapped by it, and starts its instance. The database key is
// never stored unwrapped, and leaves this process only wrapped.
func (p *Plane) Create(ctx context.Context, n NewTenant, actor string) (Created, error) {
	n.ID = strings.TrimSpace(n.ID)
	n.Name = strings.TrimSpace(n.Name)
	if !config.TenantIDPattern.MatchString(n.ID) {
		return Created{}, problem(400, "a tenant ID is 3 to 40 lower-case letters, digits and dashes, starting with a letter")
	}
	if n.Name == "" || len(n.Name) > 120 {
		return Created{}, problem(400, "give the customer's name")
	}
	host := strings.ToLower(strings.TrimSpace(n.Hostname))
	if host == "" {
		if p.Cfg.BaseDomain == "" {
			return Created{}, problem(400, "give a hostname, or set TAISCLANN_CONTROL_BASE_DOMAIN")
		}
		host = n.ID + "." + p.Cfg.BaseDomain
	}
	if strings.ContainsAny(host, "/:@ ") {
		return Created{}, problem(400, "give a hostname only, such as acme.taisclann.example.org")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	// IDs are never reused, even after deletion: they are in token prefixes
	// and key names.
	if _, err := p.Store.Get(ctx, CollTenants, n.ID); err == nil {
		return Created{}, problem(409, "the tenant ID %s is taken (IDs of deleted tenants are not reused)", n.ID)
	}
	all, err := p.List(ctx)
	if err != nil {
		return Created{}, err
	}
	for _, t := range all {
		if t.Hostname == host && t.State != StateDeleted {
			return Created{}, problem(409, "%s already serves tenant %s", host, t.ID)
		}
	}
	t := Tenant{ID: n.ID, Name: n.Name, Hostname: host, PublicURL: "https://" + host, AdminEmail: strings.TrimSpace(n.AdminEmail),
		Plan: strings.TrimSpace(n.Plan), State: StateProvisioning, Version: p.Cfg.Version, Driver: p.Driver.Name(),
		setupToken: randomToken(24)}
	if _, err := p.Store.Create(ctx, CollTenants, t.ID, t.data(), actor); err != nil {
		return Created{}, err
	}
	p.event(ctx, t.ID, actor, "created", t.Name+" at "+t.Hostname)

	ref, err := p.Keys.CreateKey(ctx, "taisclann-"+t.ID)
	if err != nil {
		return p.fail(ctx, t, actor, "making the key-encryption key", err)
	}
	t.KeyRef = ref
	dk := keys.NewDataKey()
	t.wrappedKey, err = p.Keys.Wrap(ctx, ref, dk)
	clear(dk)
	if err != nil {
		return p.fail(ctx, t, actor, "wrapping the database key", err)
	}
	if err := p.save(ctx, t); err != nil {
		return Created{}, err
	}
	p.event(ctx, t.ID, actor, "key-created", p.Keys.Name()+" "+ref)

	if err := p.Driver.Apply(ctx, p.spec(t)); err != nil {
		return p.fail(ctx, t, actor, "starting the instance", err)
	}
	t.State, t.Error = StateActive, ""
	if err := p.save(ctx, t); err != nil {
		return Created{}, err
	}
	p.event(ctx, t.ID, actor, "started", p.Driver.Name()+" "+t.Version)
	return Created{Tenant: t, SetupToken: t.setupToken}, nil
}

func (p *Plane) fail(ctx context.Context, t Tenant, actor, what string, err error) (Created, error) {
	t.State, t.Error = StateFailed, what+": "+err.Error()
	_ = p.save(ctx, t)
	p.event(ctx, t.ID, actor, "failed", t.Error)
	return Created{Tenant: t}, problem(502, "%s for %s: %v", what, t.ID, err)
}

func (p *Plane) spec(t Tenant) Spec {
	env := map[string]string{
		"TAISCLANN_TENANT_ID":    t.ID,
		"TAISCLANN_PUBLIC_URL":   t.PublicURL,
		"TAISCLANN_KEY_PROVIDER": p.Cfg.KeyProviderName,
		"TAISCLANN_KEY_REF":      t.KeyRef,
	}
	for k, v := range p.Cfg.InstanceEnv {
		if _, set := env[k]; !set {
			env[k] = v
		}
	}
	return Spec{ID: t.ID, Hostname: t.Hostname, PublicURL: t.PublicURL, Image: p.Cfg.Image, Version: t.Version, Env: env,
		Secrets: map[string]string{"TAISCLANN_DB_KEY_WRAPPED": t.wrappedKey, "TAISCLANN_SETUP_TOKEN": t.setupToken}}
}

func (p *Plane) change(ctx context.Context, id, actor string, from []string, do func(*Tenant) error) (Tenant, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	t, err := p.Get(ctx, id)
	if err != nil {
		return t, err
	}
	ok := false
	for _, s := range from {
		ok = ok || t.State == s
	}
	if !ok {
		return t, problem(409, "tenant %s is %s", id, t.State)
	}
	if err := do(&t); err != nil {
		return t, err
	}
	return t, p.save(ctx, t)
}

// Suspend stops the instance; its data and key stay.
func (p *Plane) Suspend(ctx context.Context, id, actor string) (Tenant, error) {
	return p.change(ctx, id, actor, []string{StateActive}, func(t *Tenant) error {
		if err := p.Driver.Suspend(ctx, id); err != nil {
			return problem(502, "suspending: %v", err)
		}
		t.State, t.Healthy = StateSuspended, false
		p.event(ctx, id, actor, "suspended", "")
		return nil
	})
}

// Resume starts a suspended instance again.
func (p *Plane) Resume(ctx context.Context, id, actor string) (Tenant, error) {
	return p.change(ctx, id, actor, []string{StateSuspended}, func(t *Tenant) error {
		if err := p.Driver.Resume(ctx, id); err != nil {
			return problem(502, "resuming: %v", err)
		}
		t.State = StateActive
		p.event(ctx, id, actor, "resumed", "")
		return nil
	})
}

// Retry starts a failed tenant again from where it stopped.
func (p *Plane) Retry(ctx context.Context, id, actor string) (Tenant, error) {
	return p.change(ctx, id, actor, []string{StateFailed}, func(t *Tenant) error {
		if t.KeyRef == "" {
			ref, err := p.Keys.CreateKey(ctx, "taisclann-"+t.ID)
			if err != nil {
				return problem(502, "making the key-encryption key: %v", err)
			}
			t.KeyRef = ref
		}
		if t.wrappedKey == "" {
			dk := keys.NewDataKey()
			w, err := p.Keys.Wrap(ctx, t.KeyRef, dk)
			clear(dk)
			if err != nil {
				return problem(502, "wrapping the database key: %v", err)
			}
			t.wrappedKey = w
		}
		if err := p.Driver.Apply(ctx, p.spec(*t)); err != nil {
			t.Error = "starting the instance: " + err.Error()
			_ = p.save(ctx, *t)
			return problem(502, "%s", t.Error)
		}
		t.State, t.Error = StateActive, ""
		p.event(ctx, id, actor, "started", "after a retry")
		return nil
	})
}

// Upgrade moves a tenant to another version of Taisclann. Taisclann upgrades
// its own database when it starts.
func (p *Plane) Upgrade(ctx context.Context, id, version, actor string) (Tenant, error) {
	version = strings.TrimSpace(version)
	if version == "" || strings.ContainsAny(version, " /:@") || version == "latest" {
		return Tenant{}, problem(400, "give a version, such as 0.5.0 (never latest)")
	}
	return p.change(ctx, id, actor, []string{StateActive, StateSuspended}, func(t *Tenant) error {
		old := t.Version
		t.Version = version
		if err := p.Driver.Apply(ctx, p.spec(*t)); err != nil {
			return problem(502, "upgrading: %v", err)
		}
		if t.State == StateSuspended {
			_ = p.Driver.Suspend(ctx, id)
		}
		p.event(ctx, id, actor, "upgraded", old+" to "+version)
		return nil
	})
}

// Delete crypto-shreds a tenant: its key-encryption key is destroyed first,
// so its database and every backup of it can never be read again, and then
// its instance and volume are removed. The register keeps a record that it
// existed and when it was shredded. confirm must repeat the ID.
func (p *Plane) Delete(ctx context.Context, id, confirm, actor string) (Tenant, error) {
	if confirm != id {
		return Tenant{}, problem(400, "to delete a tenant and destroy its data for good, confirm with its ID")
	}
	return p.change(ctx, id, actor, []string{StateActive, StateSuspended, StateFailed, StateDeleting}, func(t *Tenant) error {
		t.State = StateDeleting
		_ = p.save(ctx, *t)
		p.event(ctx, id, actor, "deleting", "")
		if t.KeyRef != "" {
			if err := p.Keys.Destroy(ctx, t.KeyRef); err != nil {
				_ = p.save(ctx, *t)
				return problem(502, "destroying the key (nothing else was changed; try again): %v", err)
			}
		}
		t.ShreddedAt = time.Now().UTC()
		t.wrappedKey, t.setupToken = "", ""
		p.event(ctx, id, actor, "key-destroyed", t.KeyRef)
		if err := p.Driver.Remove(ctx, id); err != nil {
			// The data is already unreadable; removing the instance can be retried.
			_ = p.save(ctx, *t)
			return problem(502, "the key is destroyed and the data unreadable, but removing the instance failed (try again): %v", err)
		}
		t.State, t.Healthy = StateDeleted, false
		p.event(ctx, id, actor, "deleted", "")
		return nil
	})
}

// CheckHealth asks every active tenant's instance how it is, and checks it
// answers as the tenant it should be.
func (p *Plane) CheckHealth(ctx context.Context) {
	ts, err := p.List(ctx)
	if err != nil {
		slog.Error("health check", "err", err)
		return
	}
	for _, t := range ts {
		if t.State != StateActive {
			continue
		}
		st, err := p.Driver.Status(ctx, t.ID)
		healthy, detail := false, ""
		var version string
		switch {
		case err != nil:
			detail = err.Error()
		case !st.Running:
			detail = "not running"
		default:
			var tenant string
			version, tenant, err = p.Health(ctx, t, st)
			switch {
			case err != nil:
				detail = err.Error()
			case tenant != t.ID:
				detail = fmt.Sprintf("answers as tenant %q: the instance is misconfigured", tenant)
			default:
				healthy = true
			}
		}
		p.mu.Lock()
		cur, err := p.Get(ctx, t.ID)
		if err == nil && cur.State == StateActive {
			if cur.Healthy != healthy {
				p.event(ctx, t.ID, "control", map[bool]string{true: "healthy", false: "unhealthy"}[healthy], detail)
			}
			cur.Healthy, cur.HealthDetail = healthy, detail
			if healthy {
				cur.LastSeen, cur.SeenVersion = time.Now().UTC(), version
			}
			_ = p.save(ctx, cur)
		}
		p.mu.Unlock()
	}
}

// RunHealth checks every interval until ctx ends.
func (p *Plane) RunHealth(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		p.CheckHealth(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
