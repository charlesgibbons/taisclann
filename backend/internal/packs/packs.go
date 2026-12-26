// Package packs reads Taisclann's starter packs: versioned YAML files that
// add a ready-made estate (a demo) or a ready-made structure (a baseline) to
// an instance, so people can see how the tool works before they load their
// own data.
//
// A pack names the levels of its organisation tree, adds fields to fact sheet
// types (such as an NHS trust's Information Asset Owner), and lists records
// with the relations between them. Installing and removing a pack is done by
// the api package, which keeps a record of what each pack created so that it
// can take away exactly that, and only what nobody has changed since.
package packs

import (
	"embed"
	"fmt"
	"io/fs"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
)

//go:embed files/*.yaml
var files embed.FS

// Kinds of pack.
const (
	KindDemo     = "demo"     // a fictional estate, to remove later
	KindBaseline = "baseline" // structure to keep and fill in
)

// Pack is one starter pack.
type Pack struct {
	Key         string `yaml:"key" json:"key"`
	Name        string `yaml:"name" json:"name"`
	Version     int    `yaml:"version" json:"version"`
	Kind        string `yaml:"kind" json:"kind"`
	Summary     string `yaml:"summary" json:"summary"`
	Description string `yaml:"description" json:"description"`
	// Sector is shown as a label: "NHS acute trust", "Retail".
	Sector string `yaml:"sector" json:"sector"`
	// OrganisationLevels rename the levels of the organisation tree.
	OrganisationLevels []string `yaml:"organisationLevels" json:"organisationLevels,omitempty"`
	// Fields are added to fact sheet types that lack them.
	Fields map[string][]model.Field `yaml:"fields" json:"fields,omitempty"`
	// Problems lists what the demo has been given to find, for the preview.
	Problems []string `yaml:"problems" json:"problems,omitempty"`
	Records  []Record `yaml:"records" json:"-"`
}

// Record is one fact sheet. Ref names it inside the pack; Type is its fact
// sheet type; Parent is shorthand for an "is part of" relation; Links holds
// further relations by relation type. Every other key is a field.
type Record struct {
	Ref    string              `json:"ref"`
	Type   string              `json:"type"`
	Parent string              `json:"parent,omitempty"`
	Links  map[string][]string `json:"links,omitempty"`
	Data   map[string]any      `json:"data"`
}

// UnmarshalYAML splits the reserved keys from the fields.
func (r *Record) UnmarshalYAML(b []byte) error {
	var m map[string]any
	if err := yaml.Unmarshal(b, &m); err != nil {
		return err
	}
	r.Data = map[string]any{}
	for k, v := range m {
		switch k {
		case "ref":
			r.Ref = fmt.Sprint(v)
		case "type":
			r.Type = fmt.Sprint(v)
		case "parent":
			r.Parent = fmt.Sprint(v)
		case "links":
			lm, ok := v.(map[string]any)
			if !ok {
				return fmt.Errorf("record %v: links must be a map of relation type to refs", m["ref"])
			}
			r.Links = map[string][]string{}
			for rt, targets := range lm {
				switch t := targets.(type) {
				case string:
					r.Links[rt] = []string{t}
				case []any:
					for _, x := range t {
						r.Links[rt] = append(r.Links[rt], fmt.Sprint(x))
					}
				default:
					return fmt.Errorf("record %v: links.%s must be a ref or a list of refs", m["ref"], rt)
				}
			}
		default:
			r.Data[k] = normalise(v)
		}
	}
	return nil
}

// normalise turns YAML's numbers into the JSON shapes the store holds.
func normalise(v any) any {
	switch t := v.(type) {
	case uint64:
		return float64(t)
	case int64:
		return float64(t)
	case int:
		return float64(t)
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = normalise(x)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for k, x := range t {
			out[k] = normalise(x)
		}
		return out
	}
	return v
}

// Relation is one relation between two records of a pack.
type Relation struct {
	From, Type, To string
}

// Relations lists the pack's relations: each parent as "is part of", then
// the links, in file order.
func (p *Pack) Relations() []Relation {
	var out []Relation
	for _, r := range p.Records {
		if r.Parent != "" {
			out = append(out, Relation{r.Ref, "part_of", r.Parent})
		}
		types := make([]string, 0, len(r.Links))
		for t := range r.Links {
			types = append(types, t)
		}
		sort.Strings(types)
		for _, t := range types {
			for _, to := range r.Links[t] {
				out = append(out, Relation{r.Ref, t, to})
			}
		}
	}
	return out
}

// Counts gives the number of records of each type.
func (p *Pack) Counts() map[string]int {
	out := map[string]int{}
	for _, r := range p.Records {
		out[r.Type]++
	}
	return out
}

var (
	keyRe   = regexp.MustCompile(`^[a-z][a-z0-9-]{1,62}$`)
	refRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,99}$`)
	fieldRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)
	dateRe  = regexp.MustCompile(`^@today((?:[+-]\d{1,3}[ymd])*)$`)
	stepRe  = regexp.MustCompile(`([+-])(\d{1,3})([ymd])`)
)

// Parse reads and checks one pack against the default metamodel.
func Parse(b []byte) (*Pack, error) {
	var p Pack
	if err := yaml.Unmarshal(b, &p); err != nil {
		return nil, err
	}
	return &p, p.Check()
}

// Check reports the first problem with the pack, or nil.
func (p *Pack) Check() error {
	if !keyRe.MatchString(p.Key) {
		return fmt.Errorf("pack key %q must be lowercase letters, digits and dashes", p.Key)
	}
	if strings.TrimSpace(p.Name) == "" || p.Version < 1 {
		return fmt.Errorf("pack %s: needs a name and a version of 1 or more", p.Key)
	}
	if p.Kind != KindDemo && p.Kind != KindBaseline {
		return fmt.Errorf("pack %s: kind must be demo or baseline", p.Key)
	}
	types := map[string]bool{}
	for _, t := range model.DefaultFactSheetTypes() {
		types[t.Key] = true
	}
	relTypes := map[string]bool{}
	for _, t := range model.DefaultRelationTypes() {
		relTypes[t.Key] = true
	}
	seenLevel := map[string]bool{}
	for _, l := range p.OrganisationLevels {
		if strings.TrimSpace(l) == "" || seenLevel[l] {
			return fmt.Errorf("pack %s: organisation levels must be named once each", p.Key)
		}
		seenLevel[l] = true
	}
	for t, fs := range p.Fields {
		if !types[t] {
			return fmt.Errorf("pack %s: fields for unknown type %q", p.Key, t)
		}
		seen := map[string]bool{}
		for _, f := range fs {
			if !fieldRe.MatchString(f.Key) || seen[f.Key] || strings.TrimSpace(f.Label) == "" {
				return fmt.Errorf("pack %s: %s field %q needs a unique key and a label", p.Key, t, f.Key)
			}
			seen[f.Key] = true
		}
	}
	refs := map[string]string{}
	names := map[string]bool{}
	for i, r := range p.Records {
		if !refRe.MatchString(r.Ref) {
			return fmt.Errorf("pack %s: record %d needs a ref of lowercase letters, digits, dots, dashes or underscores", p.Key, i+1)
		}
		if _, dup := refs[r.Ref]; dup {
			return fmt.Errorf("pack %s: ref %q is used twice", p.Key, r.Ref)
		}
		if !types[r.Type] {
			return fmt.Errorf("pack %s: %s has unknown type %q", p.Key, r.Ref, r.Type)
		}
		name, _ := r.Data["name"].(string)
		if strings.TrimSpace(name) == "" {
			return fmt.Errorf("pack %s: %s needs a name", p.Key, r.Ref)
		}
		if names[r.Type+"|"+strings.ToLower(name)] {
			return fmt.Errorf("pack %s: two %s records are called %q", p.Key, r.Type, name)
		}
		names[r.Type+"|"+strings.ToLower(name)] = true
		for k, v := range r.Data {
			if v == nil {
				return fmt.Errorf("pack %s: %s.%s has no value: put quotes round values that contain a comma or a colon", p.Key, r.Ref, k)
			}
			if !fieldRe.MatchString(k) {
				return fmt.Errorf("pack %s: %s has a field %q that is not a valid name", p.Key, r.Ref, k)
			}
			if s, ok := v.(string); ok && strings.HasPrefix(s, "@today") && !dateRe.MatchString(s) {
				return fmt.Errorf("pack %s: %s.%s: %q is not a date such as @today-2y+3m", p.Key, r.Ref, k, s)
			}
		}
		if lvl, ok := r.Data["level"].(string); ok && r.Type == "organisation" && len(p.OrganisationLevels) > 0 && !seenLevel[lvl] {
			return fmt.Errorf("pack %s: %s has level %q, which is not one of the pack's levels", p.Key, r.Ref, lvl)
		}
		refs[r.Ref] = r.Type
	}
	for _, rel := range p.Relations() {
		if !relTypes[rel.Type] {
			return fmt.Errorf("pack %s: %s links with unknown relation type %q", p.Key, rel.From, rel.Type)
		}
		if _, ok := refs[rel.To]; !ok {
			return fmt.Errorf("pack %s: %s links to %q, which is not in the pack", p.Key, rel.From, rel.To)
		}
		if rel.From == rel.To {
			return fmt.Errorf("pack %s: %s links to itself", p.Key, rel.From)
		}
	}
	// A parent chain must not loop.
	parent := map[string]string{}
	for _, r := range p.Records {
		parent[r.Ref] = r.Parent
	}
	for ref := range parent {
		seen := map[string]bool{}
		for at := ref; at != ""; at = parent[at] {
			if seen[at] {
				return fmt.Errorf("pack %s: the parents of %s go round in a loop", p.Key, ref)
			}
			seen[at] = true
		}
	}
	return nil
}

// Resolve gives a record's fields as stored: dates such as "@today-2y+3m"
// become ISO dates counted from now.
func Resolve(data map[string]any, now time.Time) map[string]any {
	out := make(map[string]any, len(data))
	for k, v := range data {
		out[k] = resolveValue(v, now)
	}
	return out
}

func resolveValue(v any, now time.Time) any {
	switch t := v.(type) {
	case string:
		if m := dateRe.FindStringSubmatch(t); m != nil {
			d := now
			for _, step := range stepRe.FindAllStringSubmatch(m[1], -1) {
				n, _ := strconv.Atoi(step[2])
				if step[1] == "-" {
					n = -n
				}
				switch step[3] {
				case "y":
					d = d.AddDate(n, 0, 0)
				case "m":
					d = d.AddDate(0, n, 0)
				case "d":
					d = d.AddDate(0, 0, n)
				}
			}
			return d.Format("2006-01-02")
		}
		return t
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = resolveValue(x, now)
		}
		return out
	}
	return v
}

// All returns the built-in packs, demos first, then by name.
func All() ([]*Pack, error) {
	entries, err := fs.ReadDir(files, "files")
	if err != nil {
		return nil, err
	}
	var out []*Pack
	keys := map[string]bool{}
	for _, e := range entries {
		b, err := files.ReadFile("files/" + e.Name())
		if err != nil {
			return nil, err
		}
		p, err := Parse(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		if keys[p.Key] {
			return nil, fmt.Errorf("%s: pack key %s is used twice", e.Name(), p.Key)
		}
		keys[p.Key] = true
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b *Pack) int {
		if a.Kind != b.Kind {
			return strings.Compare(a.Kind, b.Kind)
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out, nil
}

// Get returns the built-in pack with this key.
func Get(key string) (*Pack, error) {
	all, err := All()
	if err != nil {
		return nil, err
	}
	for _, p := range all {
		if p.Key == key {
			return p, nil
		}
	}
	return nil, fmt.Errorf("no starter pack called %s", key)
}
