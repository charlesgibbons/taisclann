package adapters

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// ImportPlan is what the import wizard saves: how each column of a
// spreadsheet maps onto a fact sheet type. The file adapter turns it into a
// mapping, so a saved import runs like any other file connection.
type ImportPlan struct {
	Type      string       `json:"type"`
	Sheet     string       `json:"sheet,omitempty"`
	HeaderRow int          `json:"headerRow,omitempty"`
	Key       string       `json:"key,omitempty"`   // column; blank: the name column
	Match     []string     `json:"match,omitempty"` // columns, tried in order before the name
	Columns   []PlanColumn `json:"columns"`
	Complete  bool         `json:"complete,omitempty"` // each file is the full list
}

// PlanColumn maps one column.
type PlanColumn struct {
	Column string `json:"column"`
	// Target: "field" (an existing field), "new" (a field the wizard adds to
	// the metamodel first), "relation", or "ignore".
	Target string `json:"target"`
	Field  string `json:"field,omitempty"`
	// Kind says how to read values: text, number, date, datetime, bool or
	// list (split on Split).
	Kind   string            `json:"kind,omitempty"`
	Split  string            `json:"split,omitempty"`
	Values map[string]string `json:"values,omitempty"`
	// For relations: the relation type and the type at the other end.
	Relation string `json:"relation,omitempty"`
	ToType   string `json:"toType,omitempty"`
	// For new fields: what the wizard creates.
	Label     string   `json:"label,omitempty"`
	FieldType string   `json:"fieldType,omitempty"`
	Options   []string `json:"options,omitempty"`
}

// ParseImportPlan reads a plan from a connection's settings.
func ParseImportPlan(v any) (*ImportPlan, error) {
	if v == nil {
		return nil, nil
	}
	var b []byte
	switch x := v.(type) {
	case string:
		if strings.TrimSpace(x) == "" {
			return nil, nil
		}
		b = []byte(x)
	default:
		var err error
		if b, err = json.Marshal(x); err != nil {
			return nil, err
		}
	}
	var p ImportPlan
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("the import mapping is not valid: %v", err)
	}
	return &p, nil
}

// alias is the row key a column is read from: columns are renamed c0, c1…
// so that headings with braces, bars or dots can't upset a template.
func alias(i int) string { return fmt.Sprintf("c%d", i) }

// Compile turns the plan into a mapping over aliased rows (see Rows).
func (p ImportPlan) Compile() (adapter.Mapping, error) {
	if strings.TrimSpace(p.Type) == "" {
		return adapter.Mapping{}, errors.New("choose the fact sheet type")
	}
	index := map[string]int{}
	for i, c := range p.Columns {
		index[c.Column] = i
	}
	rule := adapter.Rule{Type: p.Type, Fields: map[string]any{}, Values: map[string]map[string]string{}, Lists: map[string]string{}}
	var related []adapter.Rule
	nameCol := -1
	for i, c := range p.Columns {
		switch c.Target {
		case "", "ignore":
		case "field", "new":
			f := strings.TrimSpace(c.Field)
			if f == "" {
				return adapter.Mapping{}, fmt.Errorf("column %q: choose a field", c.Column)
			}
			if _, dup := rule.Fields[f]; dup {
				return adapter.Mapping{}, fmt.Errorf("two columns fill the %s field: map one of them elsewhere", f)
			}
			rule.Fields[f] = "{" + alias(i) + filterFor(c.Kind) + "}"
			if c.Kind == "list" {
				rule.Lists[f] = splitOr(c.Split, ";")
			}
			if len(c.Values) > 0 {
				rule.Values[f] = c.Values
			}
			if f == "name" {
				nameCol = i
			}
		case "relation":
			if c.Relation == "" || c.ToType == "" {
				return adapter.Mapping{}, fmt.Errorf("column %q: choose the relationship and the type it points to", c.Column)
			}
			split := c.Split
			rule.Relations = append(rule.Relations, adapter.RelationRule{Type: c.Relation, ToType: c.ToType, ToKey: "{" + alias(i) + "}", Split: split})
			// The items at the other end, matched by name to the register
			// in the review queue, or proposed as new ones.
			related = append(related, adapter.Rule{Type: c.ToType, When: alias(i), Each: "{" + alias(i) + "}", Split: split,
				Key: "{_each}", Fields: map[string]any{"name": "{_each}"}, Match: []string{"name"}})
		default:
			return adapter.Mapping{}, fmt.Errorf("column %q: unknown target %q", c.Column, c.Target)
		}
	}
	if nameCol < 0 {
		return adapter.Mapping{}, errors.New("map one column to the name field")
	}
	keyCol := nameCol
	if p.Key != "" {
		i, ok := index[p.Key]
		if !ok {
			return adapter.Mapping{}, fmt.Errorf("the key column %q is not in the file", p.Key)
		}
		keyCol = i
	}
	rule.Key = "{" + alias(keyCol) + "}"
	for _, m := range p.Match {
		i, ok := index[m]
		if !ok {
			continue
		}
		c := p.Columns[i]
		if (c.Target == "field" || c.Target == "new") && c.Field != "name" {
			rule.Match = append(rule.Match, c.Field)
		}
	}
	rule.Match = append(rule.Match, "name")
	complete := p.Complete
	m := adapter.Mapping{Items: append([]adapter.Rule{rule}, related...), Complete: &complete}
	return m, m.Check()
}

func splitOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func filterFor(kind string) string {
	switch kind {
	case "number":
		return "|number"
	case "date":
		return "|date"
	case "datetime":
		return "|datetime"
	case "bool":
		return "|bool"
	}
	return ""
}

// Rows renames each row's columns to the plan's aliases. Columns the plan
// names but the file lacks are left empty.
func (p ImportPlan) Rows(rows []map[string]any) []map[string]any {
	out := make([]map[string]any, len(rows))
	for n, r := range rows {
		a := make(map[string]any, len(p.Columns))
		for i, c := range p.Columns {
			if v, ok := r[c.Column]; ok {
				a[alias(i)] = v
			}
		}
		out[n] = a
	}
	return out
}

// MissingColumns lists the plan's columns that the file's headings lack.
func (p ImportPlan) MissingColumns(headers []string) []string {
	have := map[string]bool{}
	for _, h := range headers {
		have[h] = true
	}
	var out []string
	for _, c := range p.Columns {
		if c.Target != "ignore" && c.Target != "" && !have[c.Column] {
			out = append(out, c.Column)
		}
	}
	return out
}
