package adapter

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/goccy/go-yaml"
)

// Mapping turns rows (a CSV line, a JSON object from an API, a SQL row) into
// items. It is written in YAML or JSON:
//
//	items:
//	  - type: server
//	    when: "assetType == 'Windows server'"
//	    key: "{id}"
//	    match: [serialNumber, name]
//	    fields:
//	      name: "{name|lower}"
//	      os: "{os.name}"
//	      lastPatched: "{lastPatch|date}"
//	      kind: Virtual machine
//	    relations:
//	      - type: runs_on
//	        toType: server
//	        toKey: "{hostId}"
//
// Templates put a value from the row in braces. A path uses dots for nested
// values and [n] for list items; a column name may contain spaces. A template
// that is a single placeholder keeps the value's type (number, list...).
// Filters: lower, upper, trim, date (to YYYY-MM-DD; day first, as in the UK,
// when ambiguous), datetime, number, bool, first (of a list), join (a list,
// with ", "), split (text, on commas), default:text.
type Mapping struct {
	Items []Rule `json:"items"`
	// Complete says whether one run returns everything for the mapped types,
	// so missing items can be flagged. Default true.
	Complete *bool `json:"complete,omitempty"`
}

// Rule maps rows to one type.
type Rule struct {
	// From limits the rule to one named request or query (REST, Steampipe).
	From      string         `json:"from,omitempty"`
	Type      string         `json:"type"`
	When      string         `json:"when,omitempty"`
	Key       string         `json:"key"`
	Match     []string       `json:"match,omitempty"`
	Fields    map[string]any `json:"fields"`
	Relations []RelationRule `json:"relations,omitempty"`
	// Each makes one item per value of a template (split by Split, when
	// set), with the value available as {_each}: one row naming several
	// servers becomes an item for each server.
	Each  string `json:"each,omitempty"`
	Split string `json:"split,omitempty"`
	// Values translates a field's values after rendering, ignoring case and
	// spaces at the ends: {"criticality": {"High": "C1 Business critical"}}.
	// A value with no entry is kept as it is.
	Values map[string]map[string]string `json:"values,omitempty"`
	// Lists splits a field's text into a list on the given separator.
	Lists map[string]string `json:"lists,omitempty"`
}

// RelationRule produces relations. With Split, one row can name several
// targets, separated by that text.
type RelationRule struct {
	Type   string `json:"type"`
	ToType string `json:"toType"`
	ToKey  string `json:"toKey"`
	Split  string `json:"split,omitempty"`
	When   string `json:"when,omitempty"`
}

// ParseMapping reads a mapping from YAML or JSON. It also accepts a bare list
// of rules.
func ParseMapping(text string) (Mapping, error) {
	var m Mapping
	text = strings.TrimSpace(text)
	if text == "" {
		return m, errors.New("the mapping is empty")
	}
	var raw any
	if err := yaml.Unmarshal([]byte(text), &raw); err != nil {
		return m, fmt.Errorf("mapping is not valid YAML or JSON: %v", firstLineOf(err.Error()))
	}
	if list, ok := raw.([]any); ok {
		raw = map[string]any{"items": list}
	}
	if err := Remarshal(raw, &m); err != nil {
		return m, fmt.Errorf("mapping: %v", err)
	}
	return m, m.Check()
}

// Check validates a mapping without data.
func (m Mapping) Check() error {
	if len(m.Items) == 0 {
		return errors.New("the mapping has no items rules")
	}
	for i, r := range m.Items {
		if r.Type == "" || r.Key == "" {
			return fmt.Errorf("rule %d needs a type and a key", i+1)
		}
		if _, ok := r.Fields["name"]; !ok {
			return fmt.Errorf("rule %d (%s) must map the name field", i+1, r.Type)
		}
		if r.When != "" {
			if _, err := parseCondition(r.When); err != nil {
				return fmt.Errorf("rule %d: %v", i+1, err)
			}
		}
		for _, v := range append([]any{r.Key, r.Type}, mapValues(r.Fields)...) {
			if s, ok := v.(string); ok {
				if _, err := parseTemplate(s); err != nil {
					return fmt.Errorf("rule %d: %v", i+1, err)
				}
			}
		}
	}
	return nil
}

func mapValues(m map[string]any) []any {
	out := make([]any, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	return out
}

// For keeps the rules that apply to one named request or query.
func (m Mapping) For(name string) Mapping {
	out := Mapping{Complete: m.Complete}
	for _, r := range m.Items {
		if r.From == "" || r.From == name {
			out.Items = append(out.Items, r)
		}
	}
	return out
}

// IsComplete reports the mapping's Complete setting.
func (m Mapping) IsComplete() bool { return m.Complete == nil || *m.Complete }

// Types lists the types the mapping produces (unless templated).
func (m Mapping) Types() []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range m.Items {
		if !strings.Contains(r.Type, "{") && !seen[r.Type] {
			seen[r.Type] = true
			out = append(out, r.Type)
		}
	}
	sort.Strings(out)
	return out
}

// Apply maps one row. A row may produce several items (one per matching rule).
func (m Mapping) Apply(row map[string]any) ([]Item, error) {
	var out []Item
	for _, r := range m.Items {
		if r.When != "" {
			c, err := parseCondition(r.When)
			if err != nil {
				return nil, err
			}
			if !c.eval(row) {
				continue
			}
		}
		if r.Each == "" {
			it, ok, err := r.apply(row)
			if err != nil {
				return nil, err
			}
			if ok {
				out = append(out, it)
			}
			continue
		}
		var vals []string
		switch v := Render(r.Each, row).(type) {
		case []any:
			for _, x := range v {
				vals = append(vals, ToString(x))
			}
		default:
			if r.Split != "" {
				vals = strings.Split(ToString(v), r.Split)
			} else {
				vals = []string{ToString(v)}
			}
		}
		seen := map[string]bool{}
		for _, v := range vals {
			v = strings.TrimSpace(v)
			if v == "" || seen[v] {
				continue
			}
			seen[v] = true
			each := make(map[string]any, len(row)+1)
			for k, x := range row {
				each[k] = x
			}
			each["_each"] = v
			it, ok, err := r.apply(each)
			if err != nil {
				return nil, err
			}
			if ok {
				out = append(out, it)
			}
		}
	}
	return out, nil
}

// apply maps one row with one rule; ok is false when the row has no key.
func (r Rule) apply(row map[string]any) (Item, bool, error) {
	{
		key := strings.TrimSpace(ToString(Render(r.Key, row)))
		if key == "" {
			return Item{}, false, nil // rows without a key cannot be tracked between runs
		}
		it := Item{Type: strings.TrimSpace(ToString(Render(r.Type, row))), Key: key, Data: map[string]any{}}
		for f, v := range r.Fields {
			if s, ok := v.(string); ok {
				it.Data[f] = Render(s, row)
			} else {
				it.Data[f] = v
			}
		}
		for f, sep := range r.Lists {
			if s, ok := it.Data[f].(string); ok && sep != "" {
				var l []any
				for _, x := range strings.Split(s, sep) {
					if x = strings.TrimSpace(x); x != "" {
						l = append(l, x)
					}
				}
				it.Data[f] = l
			}
		}
		for f, vm := range r.Values {
			switch v := it.Data[f].(type) {
			case string:
				it.Data[f] = translate(vm, v)
			case []any:
				for i, x := range v {
					if s, ok := x.(string); ok {
						v[i] = translate(vm, s)
					}
				}
			}
		}
		Compact(it.Data)
		if ToString(it.Data["name"]) == "" {
			it.Data["name"] = key
		}
		for _, f := range r.Match {
			if v := strings.TrimSpace(ToString(it.Data[f])); v != "" {
				it.Match = append(it.Match, Match{Field: f, Value: v})
			}
		}
		for _, rr := range r.Relations {
			if rr.When != "" {
				c, err := parseCondition(rr.When)
				if err != nil {
					return Item{}, false, err
				}
				if !c.eval(row) {
					continue
				}
			}
			targets := []string{}
			switch v := Render(rr.ToKey, row).(type) {
			case []any:
				for _, x := range v {
					targets = append(targets, ToString(x))
				}
			default:
				s := ToString(v)
				if rr.Split != "" {
					targets = strings.Split(s, rr.Split)
				} else {
					targets = []string{s}
				}
			}
			for _, t := range targets {
				if t = strings.TrimSpace(t); t != "" && rr.Type != "" && rr.ToType != "" {
					it.Relations = append(it.Relations, Relation{Type: rr.Type, ToType: rr.ToType, ToKey: t})
				}
			}
		}
		return it, true, nil
	}
}

func translate(vm map[string]string, v string) string {
	in := strings.ToLower(strings.TrimSpace(v))
	for from, to := range vm {
		if strings.ToLower(strings.TrimSpace(from)) == in {
			return to
		}
	}
	return v
}

// Templates

type part struct {
	lit     string
	path    []string
	filters []string
	isVar   bool
}

var (
	cacheMu   sync.Mutex
	tmplCache = map[string][]part{}
	condCache = map[string]cond{}
)

func parseTemplate(s string) ([]part, error) {
	cacheMu.Lock()
	p, ok := tmplCache[s]
	cacheMu.Unlock()
	if ok {
		return p, nil
	}
	var parts []part
	rest := s
	for rest != "" {
		i := strings.IndexByte(rest, '{')
		if i < 0 {
			parts = append(parts, part{lit: rest})
			break
		}
		if i > 0 {
			parts = append(parts, part{lit: rest[:i]})
		}
		j := strings.IndexByte(rest[i:], '}')
		if j < 0 {
			return nil, fmt.Errorf("unclosed { in %q", s)
		}
		expr := strings.TrimSpace(rest[i+1 : i+j])
		if expr == "" {
			return nil, fmt.Errorf("empty {} in %q", s)
		}
		segs := strings.Split(expr, "|")
		parts = append(parts, part{isVar: true, path: splitPath(strings.TrimSpace(segs[0])), filters: trimAll(segs[1:])})
		rest = rest[i+j+1:]
	}
	cacheMu.Lock()
	if len(tmplCache) < 10000 {
		tmplCache[s] = parts
	}
	cacheMu.Unlock()
	return parts, nil
}

func trimAll(s []string) []string {
	out := make([]string, 0, len(s))
	for _, x := range s {
		out = append(out, strings.TrimSpace(x))
	}
	return out
}

// splitPath splits a.b[0].c into a, b, 0, c.
func splitPath(p string) []string {
	p = strings.TrimPrefix(strings.TrimPrefix(p, "$"), ".")
	var out []string
	for _, seg := range strings.Split(p, ".") {
		for {
			i := strings.IndexByte(seg, '[')
			if i < 0 || !strings.HasSuffix(seg, "]") {
				break
			}
			if i > 0 {
				out = append(out, seg[:i])
			}
			out = append(out, strings.Split(strings.TrimSuffix(seg[i+1:], "]"), "][")...)
			seg = ""
			break
		}
		if seg != "" {
			out = append(out, seg)
		}
	}
	return out
}

// Lookup reads a path from a row. A key that contains dots (as CSV headers
// may) is tried whole first.
func Lookup(row any, path []string) any {
	cur := row
	for i := 0; i < len(path); i++ {
		switch t := cur.(type) {
		case map[string]any:
			if v, ok := t[strings.Join(path[i:], ".")]; ok && i < len(path)-1 {
				return v
			}
			v, ok := t[path[i]]
			if !ok {
				// Case-insensitive fallback, as column names vary.
				for k, x := range t {
					if strings.EqualFold(k, path[i]) {
						v, ok = x, true
						break
					}
				}
			}
			if !ok {
				return nil
			}
			cur = v
		case []any:
			n, err := strconv.Atoi(path[i])
			if err != nil || n < 0 || n >= len(t) {
				return nil
			}
			cur = t[n]
		default:
			return nil
		}
	}
	return cur
}

// LookupPath is Lookup with a dotted path.
func LookupPath(row any, path string) any {
	if strings.TrimSpace(path) == "" || path == "$" || path == "." {
		return row
	}
	return Lookup(row, splitPath(path))
}

// lookupOr reads a path, then any "or:<other path>" filters at the front in
// turn while the value is empty: {name|or:text|lower}. It returns the value
// and the filters left to apply.
func lookupOr(row map[string]any, path []string, filters []string) (any, []string) {
	v := Lookup(row, path)
	for len(filters) > 0 {
		name, arg, _ := strings.Cut(filters[0], ":")
		if strings.ToLower(strings.TrimSpace(name)) != "or" {
			break
		}
		if v == nil || strings.TrimSpace(ToString(v)) == "" {
			v = Lookup(row, splitPath(strings.TrimSpace(arg)))
		}
		filters = filters[1:]
	}
	return v, filters
}

// Render fills a template from a row.
func Render(tmpl string, row map[string]any) any {
	parts, err := parseTemplate(tmpl)
	if err != nil {
		return tmpl
	}
	if len(parts) == 1 && parts[0].isVar {
		return applyFilters(lookupOr(row, parts[0].path, parts[0].filters))
	}
	var b strings.Builder
	for _, p := range parts {
		if !p.isVar {
			b.WriteString(p.lit)
			continue
		}
		v := applyFilters(lookupOr(row, p.path, p.filters))
		if l, ok := v.([]any); ok {
			v = joinList(l)
		}
		b.WriteString(ToString(v))
	}
	return b.String()
}

func joinList(l []any) string {
	s := make([]string, 0, len(l))
	for _, x := range l {
		if t := ToString(x); t != "" {
			s = append(s, t)
		}
	}
	return strings.Join(s, ", ")
}

func applyFilters(v any, filters []string) any {
	for _, f := range filters {
		name, arg, _ := strings.Cut(f, ":")
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "lower":
			v = strings.ToLower(ToString(v))
		case "upper":
			v = strings.ToUpper(ToString(v))
		case "trim":
			v = strings.TrimSpace(ToString(v))
		case "date":
			v = NormaliseDate(ToString(v), false)
		case "datetime":
			v = NormaliseDate(ToString(v), true)
		case "number":
			s := strings.ReplaceAll(strings.TrimSpace(ToString(v)), ",", "")
			if n, err := strconv.ParseFloat(s, 64); err == nil {
				v = n
			} else {
				v = nil
			}
		case "bool":
			switch strings.ToLower(strings.TrimSpace(ToString(v))) {
			case "true", "yes", "y", "1":
				v = "Yes"
			case "false", "no", "n", "0":
				v = "No"
			default:
				v = nil
			}
		case "first":
			if l, ok := v.([]any); ok {
				if len(l) == 0 {
					v = nil
				} else {
					v = l[0]
				}
			}
		case "join":
			if l, ok := v.([]any); ok {
				v = joinList(l)
			}
		case "split":
			if s := ToString(v); s != "" {
				var l []any
				for _, x := range strings.Split(s, ",") {
					if x = strings.TrimSpace(x); x != "" {
						l = append(l, x)
					}
				}
				v = l
			}
		case "default":
			if v == nil || strings.TrimSpace(ToString(v)) == "" {
				v = arg
			}
		case "map":
			// map:from=to;from=to translates values (case and spaces at
			// the ends ignored). A value with no entry becomes empty, so
			// a following |default:x can supply one.
			in := strings.ToLower(strings.TrimSpace(ToString(v)))
			v = nil
			for _, pair := range strings.Split(arg, ";") {
				from, to, ok := strings.Cut(pair, "=")
				if ok && strings.ToLower(strings.TrimSpace(from)) == in {
					v = strings.TrimSpace(to)
					break
				}
			}
		}
	}
	return v
}

var (
	reISODate  = regexp.MustCompile(`^(\d{4})-(\d{1,2})-(\d{1,2})`)
	reSlash    = regexp.MustCompile(`^(\d{1,2})[/.-](\d{1,2})[/.-](\d{4})`)
	dateLayout = []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05Z07:00", "2006-01-02 15:04:05",
		time.RFC1123Z, time.RFC1123, "2 Jan 2006", "2 January 2006", "Jan 2, 2006", "January 2, 2006", "20060102"}
)

// NormaliseDate turns common date formats into YYYY-MM-DD (or RFC 3339 with
// withTime). Ambiguous dd/mm/yyyy dates are read day first, as in the UK,
// unless the first number cannot be a month day. Unrecognised text is
// returned unchanged.
func NormaliseDate(s string, withTime bool) any {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && len(s) >= 10 && len(s) <= 13 {
		t := time.Unix(n, 0)
		if len(s) == 13 {
			t = time.UnixMilli(n)
		}
		return fmtDate(t, withTime)
	}
	for _, l := range dateLayout {
		if t, err := time.Parse(l, s); err == nil {
			return fmtDate(t, withTime)
		}
	}
	if m := reISODate.FindStringSubmatch(s); m != nil {
		if t, ok := ymd(m[1], m[2], m[3]); ok {
			return fmtDate(t, withTime)
		}
	}
	if m := reSlash.FindStringSubmatch(s); m != nil {
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[2])
		day, month := a, b
		if b > 12 && a <= 12 {
			day, month = b, a // clearly month first
		}
		if t, ok := ymd(m[3], strconv.Itoa(month), strconv.Itoa(day)); ok {
			return fmtDate(t, withTime)
		}
	}
	return s
}

func ymd(y, m, d string) (time.Time, bool) {
	yy, _ := strconv.Atoi(y)
	mm, _ := strconv.Atoi(m)
	dd, _ := strconv.Atoi(d)
	if mm < 1 || mm > 12 || dd < 1 || dd > 31 {
		return time.Time{}, false
	}
	t := time.Date(yy, time.Month(mm), dd, 0, 0, 0, 0, time.UTC)
	if t.Day() != dd {
		return time.Time{}, false
	}
	return t, true
}

func fmtDate(t time.Time, withTime bool) string {
	if withTime {
		return t.UTC().Format(time.RFC3339)
	}
	return t.UTC().Format("2006-01-02")
}

// Conditions: "path == 'text'", "path != 3", "path =~ 'regex'", "path !~ 're'",
// "path" (has a value), "!path" (has none), joined with " and " or " or ".

type cond struct {
	any   []cond // or
	all   []cond // and
	path  []string
	op    string
	value string
	re    *regexp.Regexp
}

func parseCondition(s string) (cond, error) {
	cacheMu.Lock()
	c, ok := condCache[s]
	cacheMu.Unlock()
	if ok {
		return c, nil
	}
	c, err := parseOr(strings.TrimSpace(s))
	cacheMu.Lock()
	if err == nil && len(condCache) < 1000 {
		condCache[s] = c
	}
	cacheMu.Unlock()
	return c, err
}

func parseOr(s string) (cond, error) {
	parts := splitOutsideQuotes(s, " or ")
	if len(parts) > 1 {
		c := cond{}
		for _, p := range parts {
			x, err := parseAnd(p)
			if err != nil {
				return c, err
			}
			c.any = append(c.any, x)
		}
		return c, nil
	}
	return parseAnd(s)
}

func parseAnd(s string) (cond, error) {
	parts := splitOutsideQuotes(s, " and ")
	if len(parts) > 1 {
		c := cond{}
		for _, p := range parts {
			x, err := parseOne(p)
			if err != nil {
				return c, err
			}
			c.all = append(c.all, x)
		}
		return c, nil
	}
	return parseOne(s)
}

func parseOne(s string) (cond, error) {
	s = strings.TrimSpace(s)
	for _, op := range []string{"==", "!=", "=~", "!~", ">=", "<=", ">", "<"} {
		if i := indexOutsideQuotes(s, op); i > 0 {
			c := cond{path: splitPath(strings.TrimSpace(s[:i])), op: op, value: unquote(strings.TrimSpace(s[i+len(op):]))}
			if op == "=~" || op == "!~" {
				re, err := regexp.Compile(c.value)
				if err != nil {
					return c, fmt.Errorf("bad regular expression in %q: %v", s, err)
				}
				c.re = re
			}
			return c, nil
		}
	}
	if s == "" {
		return cond{}, errors.New("empty condition")
	}
	if strings.HasPrefix(s, "!") {
		return cond{path: splitPath(strings.TrimSpace(s[1:])), op: "empty"}, nil
	}
	return cond{path: splitPath(s), op: "set"}, nil
}

func unquote(s string) string {
	if len(s) >= 2 && (s[0] == '\'' && s[len(s)-1] == '\'' || s[0] == '"' && s[len(s)-1] == '"') {
		return s[1 : len(s)-1]
	}
	return s
}

func indexOutsideQuotes(s, sub string) int {
	var q rune
	for i, r := range s {
		switch {
		case q != 0:
			if r == q {
				q = 0
			}
		case r == '\'' || r == '"':
			q = r
		case strings.HasPrefix(s[i:], sub):
			return i
		}
	}
	return -1
}

func splitOutsideQuotes(s, sep string) []string {
	var out []string
	for {
		i := indexOutsideQuotes(s, sep)
		if i < 0 {
			return append(out, s)
		}
		out = append(out, s[:i])
		s = s[i+len(sep):]
	}
}

func (c cond) eval(row map[string]any) bool {
	if len(c.any) > 0 {
		for _, x := range c.any {
			if x.eval(row) {
				return true
			}
		}
		return false
	}
	if len(c.all) > 0 {
		for _, x := range c.all {
			if !x.eval(row) {
				return false
			}
		}
		return true
	}
	v := Lookup(row, c.path)
	sv := ToString(v)
	if l, ok := v.([]any); ok {
		sv = joinList(l)
	}
	switch c.op {
	case "set":
		return strings.TrimSpace(sv) != "" && sv != "false"
	case "empty":
		return strings.TrimSpace(sv) == "" || sv == "false"
	case "==":
		return strings.EqualFold(sv, c.value)
	case "!=":
		return !strings.EqualFold(sv, c.value)
	case "=~":
		return c.re.MatchString(sv)
	case "!~":
		return !c.re.MatchString(sv)
	}
	a, err1 := strconv.ParseFloat(sv, 64)
	b, err2 := strconv.ParseFloat(c.value, 64)
	if err1 != nil || err2 != nil {
		return false
	}
	switch c.op {
	case ">":
		return a > b
	case "<":
		return a < b
	case ">=":
		return a >= b
	case "<=":
		return a <= b
	}
	return false
}

// FieldName turns a column heading such as "Operating System" into a
// fact sheet attribute name such as "operatingSystem".
func FieldName(heading string) string {
	words := strings.FieldsFunc(heading, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	var b strings.Builder
	for i, w := range words {
		w = strings.ToLower(w)
		if i > 0 {
			w = strings.ToUpper(w[:1]) + w[1:]
		}
		b.WriteString(w)
	}
	s := b.String()
	if s == "" || !unicode.IsLetter(rune(s[0])) {
		s = "f" + s
	}
	if len(s) > 60 {
		s = s[:60]
	}
	return s
}

// Remarshal copies one value into another through JSON.
func Remarshal(in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// Normalise converts values decoded from YAML (which may hold integer types
// and map[string]any with non-string keys) into JSON-compatible values.
func Normalise(v any) any {
	var out any
	if err := Remarshal(v, &out); err != nil {
		return v
	}
	return out
}

func firstLineOf(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
