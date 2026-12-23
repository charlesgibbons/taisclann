// Package adapter is Taisclann's discovery adapter SDK.
//
// An adapter reads one kind of source (Entra ID, a CSV file, a REST API,
// Steampipe...) and turns what it finds into items in the ingest API's
// format. Everything else (batching, run IDs, retries, run reports,
// scheduling, secrets, approval and provenance) is shared, so an adapter only
// has to do three things: read the source, map it to Taisclann's types, and
// choose stable keys.
//
// Each adapter describes itself with a Manifest: its settings, the
// permissions it needs in the source system and scripts for that system's
// administrator. Taisclann's set-up wizard renders any adapter's form from its
// manifest, so a new adapter needs no front-end code.
package adapter

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Item is one discovered thing, in the ingest API's format.
type Item struct {
	Type      string         `json:"type"`
	Key       string         `json:"key"`
	Data      map[string]any `json:"data"`
	Match     []Match        `json:"match,omitempty"`
	Relations []Relation     `json:"relations,omitempty"`
}

// Match names a field used to find an existing fact sheet, in priority order.
type Match struct {
	Field string `json:"field"`
	Value string `json:"value"`
}

// Relation points to another item from the same source, by its key.
type Relation struct {
	Type   string `json:"type"`
	ToType string `json:"toType"`
	ToKey  string `json:"toKey"`
}

// Field is one setting in an adapter's form.
type Field struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	// Type is text, secret, number, bool, select, multiselect, textarea,
	// list (one value per line), url or mapping (YAML or JSON).
	Type        string   `json:"type"`
	Required    bool     `json:"required,omitempty"`
	Default     any      `json:"default,omitempty"`
	Help        string   `json:"help,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
	Options     []string `json:"options,omitempty"`
	// Group places the field on the form: Connection, Scope or Mapping.
	Group string `json:"group,omitempty"`
	// ShowIf hides the field unless another field has one of these values,
	// written "field=value1|value2".
	ShowIf string `json:"showIf,omitempty"`
}

// Secret reports whether the field holds a secret, which is sealed to the
// collector and never shown again.
func (f Field) Secret() bool { return f.Type == "secret" }

// Permission is one permission the adapter needs in the source system.
type Permission struct {
	Name   string `json:"name"`
	Detail string `json:"detail"`
}

// Script helps the source system's administrator grant those permissions.
type Script struct {
	Title    string `json:"title"`
	Language string `json:"language"` // sh, powershell, sql, yaml...
	Body     string `json:"body"`
}

// Manifest describes an adapter.
type Manifest struct {
	Name        string `json:"name"` // lower case, used in source names
	Title       string `json:"title"`
	Category    string `json:"category"` // Identity, Cloud, Generic, Aggregators...
	Description string `json:"description"`
	Version     string `json:"version"`
	// Status is core, community or experimental.
	Status string `json:"status"`
	// Types the adapter may produce.
	Types []string `json:"types"`
	// Runs is "collector" (a collector agent in the right network), or
	// "either" when Taisclann itself can also run it, as for uploaded files.
	Runs        string       `json:"runs"`
	Fields      []Field      `json:"fields"`
	Permissions []Permission `json:"permissions,omitempty"`
	Setup       []Script     `json:"setup,omitempty"`
	DocsURL     string       `json:"docsUrl,omitempty"`
}

// SecretFields lists the keys of the manifest's secret fields.
func (m Manifest) SecretFields() []string {
	var out []string
	for _, f := range m.Fields {
		if f.Secret() {
			out = append(out, f.Key)
		}
	}
	return out
}

// Check is the result of one connection or permission test.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// Result is what Collect reports besides the items.
type Result struct {
	// Types this run covered completely. Approved items of these types that
	// were not seen are flagged as "no longer seen".
	Types    []string `json:"types"`
	Warnings []string `json:"warnings,omitempty"`
}

// ErrStop is returned by an Emitter that wants no more items, for example
// when only a sample is needed. Adapters return it (or any Emit error) as is.
var ErrStop = errors.New("enough items")

// Emitter receives items as an adapter finds them.
type Emitter interface {
	Emit(Item) error
}

// Adapter is implemented by every discovery adapter.
type Adapter interface {
	Manifest() Manifest
	// Check tests the connection and permissions without collecting
	// everything. It should finish in under a minute.
	Check(ctx context.Context, cfg Config) []Check
	// Collect reads the source and emits items.
	Collect(ctx context.Context, cfg Config, out Emitter) (Result, error)
}

// Config holds one connection's settings. Secrets are kept apart so they
// are never logged, stored in plain text or sent back to Taisclann.
type Config struct {
	Values  map[string]any    `json:"values"`
	Secrets map[string]string `json:"-"`
}

func (c Config) raw(key string) any {
	if c.Values == nil {
		return nil
	}
	return c.Values[key]
}

// String returns a setting as trimmed text.
func (c Config) String(key string) string { return strings.TrimSpace(ToString(c.raw(key))) }

// StringOr returns a setting, or def when it is empty.
func (c Config) StringOr(key, def string) string {
	if v := c.String(key); v != "" {
		return v
	}
	return def
}

// Int returns a whole-number setting, or def.
func (c Config) Int(key string, def int) int {
	switch v := c.raw(key).(type) {
	case float64:
		return int(v)
	case int:
		return v
	case int64:
		return int(v)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n
		}
	}
	return def
}

// Bool returns a yes/no setting.
func (c Config) Bool(key string) bool {
	switch v := c.raw(key).(type) {
	case bool:
		return v
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "true", "yes", "1", "on":
			return true
		}
	}
	return false
}

// List returns a list setting. Text is split on new lines and commas.
func (c Config) List(key string) []string {
	var out []string
	switch v := c.raw(key).(type) {
	case []any:
		for _, x := range v {
			if s := strings.TrimSpace(ToString(x)); s != "" {
				out = append(out, s)
			}
		}
	case []string:
		for _, s := range v {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	case string:
		for _, s := range strings.FieldsFunc(v, func(r rune) bool { return r == '\n' || r == ',' }) {
			if s = strings.TrimSpace(s); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// Secret returns a secret setting.
func (c Config) Secret(key string) string {
	if c.Secrets == nil {
		return ""
	}
	return strings.TrimSpace(c.Secrets[key])
}

// Validate checks required settings against the manifest and fills defaults.
func Validate(m Manifest, cfg *Config) error {
	if cfg.Values == nil {
		cfg.Values = map[string]any{}
	}
	var missing []string
	for _, f := range m.Fields {
		if !fieldShown(f, *cfg) {
			continue
		}
		if f.Secret() {
			if f.Required && cfg.Secret(f.Key) == "" {
				missing = append(missing, f.Label)
			}
			continue
		}
		if _, ok := cfg.Values[f.Key]; !ok && f.Default != nil {
			cfg.Values[f.Key] = f.Default
		}
		if f.Required && strings.TrimSpace(ToString(cfg.Values[f.Key])) == "" {
			missing = append(missing, f.Label)
		}
		if f.Type == "select" && cfg.String(f.Key) != "" && len(f.Options) > 0 {
			ok := false
			for _, o := range f.Options {
				if o == cfg.String(f.Key) {
					ok = true
				}
			}
			if !ok {
				return fmt.Errorf("%s must be one of %s", f.Label, strings.Join(f.Options, ", "))
			}
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing: %s", strings.Join(missing, ", "))
	}
	return nil
}

func fieldShown(f Field, cfg Config) bool {
	if f.ShowIf == "" {
		return true
	}
	k, vals, ok := strings.Cut(f.ShowIf, "=")
	if !ok {
		return true
	}
	cur := cfg.String(k)
	for _, v := range strings.Split(vals, "|") {
		if v == cur {
			return true
		}
	}
	return false
}

// ToString converts a decoded JSON or YAML value to text.
func ToString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case uint64:
		return strconv.FormatUint(t, 10)
	case bool:
		return strconv.FormatBool(t)
	case time.Time:
		return t.UTC().Format(time.RFC3339)
	case []byte:
		return string(t)
	default:
		return fmt.Sprint(t)
	}
}

// Compact removes empty values so they do not blank fields in Taisclann.
func Compact(m map[string]any) map[string]any {
	for k, v := range m {
		switch t := v.(type) {
		case nil:
			delete(m, k)
		case string:
			if strings.TrimSpace(t) == "" {
				delete(m, k)
			}
		case []any:
			if len(t) == 0 {
				delete(m, k)
			}
		}
	}
	return m
}

// Registry

var (
	regMu    sync.RWMutex
	registry = map[string]Adapter{}
)

// Register makes an adapter available. Adapters call it from init.
func Register(a Adapter) {
	regMu.Lock()
	defer regMu.Unlock()
	name := a.Manifest().Name
	if _, dup := registry[name]; dup {
		panic("adapter registered twice: " + name)
	}
	registry[name] = a
}

// Get returns a registered adapter.
func Get(name string) (Adapter, bool) {
	regMu.RLock()
	defer regMu.RUnlock()
	a, ok := registry[name]
	return a, ok
}

// Manifests lists every registered adapter, by category then title.
func Manifests() []Manifest {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]Manifest, 0, len(registry))
	for _, a := range registry {
		out = append(out, a.Manifest())
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Title < out[j].Title
	})
	return out
}

// Collected is an Emitter that keeps items in memory, up to Max (or, with
// Sample set, stops quietly after Sample items).
type Collected struct {
	Items  []Item
	Max    int
	Sample int
}

// Emit implements Emitter.
func (c *Collected) Emit(it Item) error {
	if c.Sample > 0 && len(c.Items) >= c.Sample {
		return ErrStop
	}
	max := c.Max
	if max <= 0 {
		max = 500000
	}
	if len(c.Items) >= max {
		return fmt.Errorf("more than %d items: narrow the scope of this connection", max)
	}
	if it.Data == nil {
		it.Data = map[string]any{}
	}
	c.Items = append(c.Items, it)
	return nil
}

// Run collects with an adapter into memory. With sample > 0 it stops after
// that many items and returns no error for stopping early.
func Run(ctx context.Context, a Adapter, cfg Config, sample int) ([]Item, Result, error) {
	if err := Validate(a.Manifest(), &cfg); err != nil {
		return nil, Result{}, err
	}
	out := &Collected{Sample: sample}
	res, err := a.Collect(ctx, cfg, out)
	if errors.Is(err, ErrStop) {
		err = nil
	}
	if err != nil {
		return out.Items, res, err
	}
	// No Types at all (nil) means "whatever was found"; an empty list means
	// the run is not complete for any type.
	if res.Types == nil && sample == 0 {
		seen := map[string]bool{}
		for _, it := range out.Items {
			if !seen[it.Type] {
				seen[it.Type] = true
				res.Types = append(res.Types, it.Type)
			}
		}
		sort.Strings(res.Types)
	}
	return out.Items, res, nil
}
