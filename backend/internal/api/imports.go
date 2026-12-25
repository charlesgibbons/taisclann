package api

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
	"github.com/charlesgibbons/taisclann/backend/internal/adapters"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/sheets"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// The import wizard (Data → Import): read a spreadsheet, suggest how its
// columns map onto a fact sheet type, and preview what an import would do.
// Saving creates a file connection carrying the plan, whose runs go to the
// review queue like any other discovery source; these endpoints change
// nothing themselves.

const maxImportFile = 15 << 20

type importFile struct {
	FileName string `json:"fileName"`
	// Content is the file's text, or "base64:" and its bytes (Excel).
	Content string `json:"content"`
}

func (f importFile) bytes() ([]byte, error) {
	b := []byte(f.Content)
	if rest, ok := strings.CutPrefix(f.Content, "base64:"); ok {
		d, err := base64.StdEncoding.DecodeString(rest)
		if err != nil {
			return nil, errors.New("the file is damaged: choose it again")
		}
		b = d
	}
	if len(b) == 0 {
		return nil, errors.New("the file is empty")
	}
	if len(b) > maxImportFile {
		return nil, fmt.Errorf("the file is larger than %d MB", maxImportFile>>20)
	}
	return b, nil
}

// grids reads the file into its sheets: one for a CSV or pasted table,
// every visible worksheet for Excel.
func (f importFile) grids() ([]sheets.Sheet, string, error) {
	b, err := f.bytes()
	if err != nil {
		return nil, "", err
	}
	ext := strings.ToLower(filepath.Ext(f.FileName))
	switch {
	case sheets.IsXLSX(b):
		all, err := sheets.ReadXLSX(b)
		return all, "xlsx", err
	case ext == ".xls":
		return nil, "", errors.New("old Excel files (.xls) can't be read: save it as .xlsx or CSV")
	case ext == ".json" || ext == ".yaml" || ext == ".yml":
		return nil, "", errors.New("JSON and YAML files are imported through Discovery → Add connection → Spreadsheet or file")
	}
	s, err := sheets.ReadCSV(b, "")
	if err != nil {
		return nil, "", err
	}
	if f.FileName != "" {
		s.Name = filepath.Base(f.FileName)
	}
	return []sheets.Sheet{s}, "csv", nil
}

type importTable struct {
	rows    []map[string]any
	headers []string
	lines   []int
	sheet   string
	header  int
	format  string
}

func (f importFile) table(sheet string, headerRow int) (importTable, error) {
	all, format, err := f.grids()
	if err != nil {
		return importTable{}, err
	}
	s, err := sheets.Pick(all, sheet)
	if err != nil {
		return importTable{}, err
	}
	if headerRow <= 0 {
		headerRow = sheets.GuessHeaderRow(s.Rows)
	}
	rows, headers, lines, err := sheets.Table(s.Rows, headerRow)
	if err != nil {
		return importTable{}, err
	}
	return importTable{rows: rows, headers: headers, lines: lines, sheet: s.Name, header: headerRow, format: format}, nil
}

// POST /api/imports/inspect: the sheets, the first rows of each and the
// header row that looks right, plus earlier imports whose columns match.
func (s *Server) inspectImport(w http.ResponseWriter, r *http.Request) {
	var in importFile
	if !readJSON(w, r, &in, maxConfigBytes) {
		return
	}
	all, format, err := in.grids()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	type sheetView struct {
		Name      string     `json:"name"`
		RowCount  int        `json:"rowCount"`
		HeaderRow int        `json:"headerRow"`
		Rows      [][]string `json:"rows"`
	}
	out := make([]sheetView, 0, len(all))
	for _, sh := range all {
		rows := sh.Rows[:min(len(sh.Rows), 25)]
		cut := make([][]string, len(rows))
		for i, row := range rows {
			cut[i] = append([]string{}, row[:min(len(row), 40)]...) // never null: blank rows are []
		}
		out = append(out, sheetView{Name: sh.Name, RowCount: len(sh.Rows), HeaderRow: sheets.GuessHeaderRow(sh.Rows), Rows: cut})
	}
	// Earlier imports matching the first sheet's headings.
	var templates []map[string]any
	if len(all) > 0 {
		if _, headers, _, err := sheets.Table(all[0].Rows, out[0].HeaderRow); err == nil {
			templates = s.matchingImports(r.Context(), headers)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"format": format, "sheets": out, "templates": templates})
}

// matchingImports lists import connections whose mapped columns are mostly
// in these headings, best first.
func (s *Server) matchingImports(ctx context.Context, headers []string) []map[string]any {
	docs, err := store.ListAll(ctx, s.Store, model.CollSources, store.ListOptions{})
	if err != nil {
		return nil
	}
	have := map[string]bool{}
	for _, h := range headers {
		have[strings.ToLower(h)] = true
	}
	var out []map[string]any
	for _, d := range docs {
		cfg, _ := d.Data["config"].(map[string]any)
		if str(d.Data["adapter"]) != "file" || cfg == nil {
			continue
		}
		plan, err := adapters.ParseImportPlan(cfg["importPlan"])
		if err != nil || plan == nil {
			continue
		}
		used, hit := 0, 0
		var missing []string
		for _, c := range plan.Columns {
			if c.Target == "ignore" || c.Target == "" {
				continue
			}
			used++
			if have[strings.ToLower(c.Column)] {
				hit++
			} else {
				missing = append(missing, c.Column)
			}
		}
		if used == 0 || hit*10 < used*6 {
			continue
		}
		out = append(out, map[string]any{"name": d.ID, "displayName": str(d.Data["displayName"]), "type": plan.Type,
			"plan": plan, "score": float64(hit) / float64(used), "missing": missing, "lastRunAt": d.Data["lastRunAt"]})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i]["score"].(float64) > out[j]["score"].(float64) })
	return out
}

type columnsRequest struct {
	importFile
	Sheet     string               `json:"sheet"`
	HeaderRow int                  `json:"headerRow"`
	Type      string               `json:"type"`
	Plan      *adapters.ImportPlan `json:"plan"` // an earlier import's, to reuse
}

type columnProfile struct {
	Column     string              `json:"column"`
	Filled     int                 `json:"filled"`
	Samples    []string            `json:"samples"`
	Distinct   []valueCount        `json:"distinct"`   // up to 30 values, most common first
	Unique     bool                `json:"unique"`     // every filled value differs
	Kind       string              `json:"kind"`       // what the values look like
	Suggestion adapters.PlanColumn `json:"suggestion"` // how to map it
	Why        string              `json:"why"`        // why that suggestion
}

type valueCount struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// POST /api/imports/columns: each column's values and a suggested mapping
// onto the chosen type.
func (s *Server) importColumns(w http.ResponseWriter, r *http.Request) {
	var in columnsRequest
	if !readJSON(w, r, &in, maxConfigBytes) {
		return
	}
	t, err := in.table(in.Sheet, in.HeaderRow)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	types, err := s.factSheetTypes(r.Context())
	if err != nil {
		storeErr(w, err)
		return
	}
	typ := findType(types, in.Type)
	if typ == nil {
		writeErr(w, http.StatusBadRequest, "choose a fact sheet type")
		return
	}
	relTypes, _ := store.ListAll(r.Context(), s.Store, model.CollRelationTypes, store.ListOptions{})
	relKeys := map[string]bool{}
	for _, d := range relTypes {
		relKeys[str(d.Data["key"])] = true
	}
	profiles := make([]columnProfile, 0, len(t.headers))
	taken := map[string]bool{}
	reuse := map[string]adapters.PlanColumn{}
	if in.Plan != nil && in.Plan.Type == in.Type {
		for _, c := range in.Plan.Columns {
			reuse[strings.ToLower(c.Column)] = c
		}
	}
	for _, h := range t.headers {
		p := profile(h, t.rows)
		if c, ok := reuse[strings.ToLower(h)]; ok {
			c.Column = h
			p.Suggestion, p.Why = c, "as in the earlier import"
		} else {
			p.Suggestion, p.Why = suggest(p, typ, types, relKeys, taken, len(t.rows))
		}
		if p.Suggestion.Target == "field" || p.Suggestion.Target == "new" {
			taken[p.Suggestion.Field] = true
		}
		profiles = append(profiles, p)
	}
	// The key: an earlier import's, else a column of unique IDs.
	key := ""
	var match []string
	if in.Plan != nil && in.Plan.Type == in.Type {
		key, match = in.Plan.Key, in.Plan.Match
	} else {
		for _, p := range profiles {
			if p.Unique && p.Filled == len(t.rows) && idLike(p.Column) {
				key = p.Column
				match = []string{p.Column}
				break
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sheet": t.sheet, "headerRow": t.header, "rowCount": len(t.rows), "headers": t.headers,
		"columns": profiles, "key": key, "match": match, "format": t.format})
}

func findType(types []map[string]any, key string) map[string]any {
	for _, t := range types {
		if str(t["key"]) == key {
			return t
		}
	}
	return nil
}

func typeFields(t map[string]any) []model.Field {
	var out []model.Field
	_ = adapter.Remarshal(t["fields"], &out)
	return out
}

func profile(h string, rows []map[string]any) columnProfile {
	p := columnProfile{Column: h}
	counts := map[string]int{}
	var vals []string
	for _, r := range rows {
		v := strings.TrimSpace(sheets.ToString(r[h]))
		if v == "" {
			continue
		}
		p.Filled++
		if counts[v] == 0 && len(p.Samples) < 5 {
			p.Samples = append(p.Samples, truncate(v, 80))
		}
		counts[v]++
		vals = append(vals, v)
	}
	for v, n := range counts {
		p.Distinct = append(p.Distinct, valueCount{Value: v, Count: n})
	}
	sort.Slice(p.Distinct, func(i, j int) bool {
		if p.Distinct[i].Count != p.Distinct[j].Count {
			return p.Distinct[i].Count > p.Distinct[j].Count
		}
		return p.Distinct[i].Value < p.Distinct[j].Value
	})
	p.Unique = p.Filled > 0 && len(counts) == p.Filled
	if len(p.Distinct) > 30 {
		p.Distinct = p.Distinct[:30]
	}
	p.Kind = valueKind(vals, len(counts))
	return p
}

var (
	reISO      = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	reISOTime  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}`)
	reNumber   = regexp.MustCompile(`^[£$€]?\s*-?[\d,]*\.?\d+\s*%?$`)
	boolWords  = map[string]bool{"yes": true, "no": true, "y": true, "n": true, "true": true, "false": true}
	idPatterns = regexp.MustCompile(`(^|[^a-z])(id|ref|reference|code|key|number|no|tag)$`)
)

// valueKind says what a column's filled values look like: date, datetime,
// number, bool, list, choice (a few values, repeated), longtext or text.
func valueKind(vals []string, distinct int) string {
	if len(vals) == 0 {
		return "empty"
	}
	// Most values must fit: a register's "not known" or "TBC" among
	// dates shouldn't make the column text (the preview flags those).
	all := func(ok func(string) bool) bool {
		bad := 0
		for _, v := range vals {
			if !ok(v) {
				bad++
			}
		}
		return len(vals)-bad >= min(2, len(vals)) && bad <= max(1, len(vals)/5) && (bad == 0 || len(vals) >= 3)
	}
	isDate := func(v string) bool {
		if reNumber.MatchString(v) {
			return false
		}
		d := sheets.ToString(adapter.NormaliseDate(v, false))
		return reISO.MatchString(d)
	}
	switch {
	case all(func(v string) bool { return reISOTime.MatchString(v) && !strings.HasSuffix(v, "00:00:00") }):
		return "datetime"
	case all(isDate):
		return "date"
	case all(func(v string) bool { return reNumber.MatchString(v) }):
		return "number"
	case all(func(v string) bool { return boolWords[strings.ToLower(v)] }):
		return "bool"
	}
	semi := 0
	long := 0
	for _, v := range vals {
		if strings.Contains(v, ";") {
			semi++
		}
		if len(v) > 80 {
			long++
		}
	}
	switch {
	case semi*4 >= len(vals):
		return "list"
	case long*3 >= len(vals):
		return "longtext"
	case distinct >= 2 && distinct <= 12 && len(vals) >= distinct*2:
		return "choice"
	}
	return "text"
}

func norm(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func idLike(h string) bool {
	return idPatterns.MatchString(strings.ToLower(strings.TrimSpace(h))) || strings.HasSuffix(norm(h), "id")
}

// synonyms maps a normalised heading to the fields it usually means, best
// first; the first that the type has wins.
var synonyms = map[string][]string{
	"owner": {"businessOwner", "owners", "contractOwner"}, "appowner": {"businessOwner"}, "systemowner": {"businessOwner"},
	"businessowner": {"businessOwner"}, "informationassetowner": {"businessOwner"}, "iao": {"businessOwner"}, "serviceowner": {"businessOwner"},
	"technicalowner": {"technicalOwner"}, "itowner": {"technicalOwner"}, "techowner": {"technicalOwner"}, "supportowner": {"technicalOwner"},
	"technicalcontact": {"technicalOwner"}, "itcontact": {"technicalOwner"},
	"supplier": {"vendor"}, "vendor": {"vendor"}, "manufacturer": {"vendor", "manufacturer"}, "provider": {"vendor"}, "company": {"vendor"},
	"description": {"description"}, "purpose": {"description"}, "summary": {"description"}, "details": {"description"},
	"criticality": {"criticality"}, "businesscriticality": {"criticality"}, "priority": {"criticality"}, "tier": {"criticality"},
	"status": {"lifecycle"}, "lifecyclestatus": {"lifecycle"}, "phase": {"lifecycle"}, "stage": {"lifecycle"},
	"hosting": {"hosting"}, "hosted": {"hosting"}, "deployment": {"hosting"}, "hostingtype": {"hosting"},
	"users": {"users"}, "usercount": {"users"}, "noofusers": {"users"}, "numberofusers": {"users"}, "activeusers": {"users", "activeUsers"},
	"cost": {"annualCost"}, "annualcost": {"annualCost"}, "yearlycost": {"annualCost"}, "licencecost": {"annualCost"}, "licensecost": {"annualCost"},
	"contractend": {"contractEnd"}, "contractexpiry": {"contractEnd"}, "expiry": {"contractEnd", "renewalDate"}, "renewal": {"renewalDate", "contractEnd"},
	"renewaldate": {"renewalDate", "contractEnd"}, "enddate": {"contractEnd"},
	"version": {"version"}, "release": {"version"}, "url": {"url"}, "link": {"url"}, "website": {"url"}, "weburl": {"url"},
	"tags": {"tags"}, "labels": {"tags"}, "categories": {"tags"},
	"os": {"os"}, "operatingsystem": {"os"}, "osversion": {"osVersion"},
	"ip": {"ipAddress"}, "ipaddress": {"ipAddress"}, "classification": {"dataClassification"}, "dataclassification": {"dataClassification"},
	"sensitivity": {"dataClassification"}, "lastpatched": {"lastPatched"}, "patched": {"lastPatched"}, "lastupdated": {"lastPatched"},
	"rto": {"rtoHours"}, "rpo": {"rpoHours"},
}

var nameWords = []string{"name", "title", "application", "applicationname", "app", "appname", "system", "systemname", "service",
	"servicename", "product", "productname", "software", "softwarename", "hostname", "servername", "computername", "devicename"}

// relationFor guesses the relation type from one type to another.
func relationFor(from, to string, relKeys map[string]bool) string {
	want := map[string]string{"server": "runs_on", "virtual_machine": "runs_on", "cluster": "runs_on", "organisation": "used_by",
		"capability": "supports_capability", "network_device": "connects_through", "supplier": "supported_by", "vendor": "supported_by",
		"database": "depends_on", "person": "owned_by"}[to]
	if from == to {
		want = "depends_on"
	}
	if want != "" && relKeys[want] {
		return want
	}
	if relKeys["depends_on"] {
		return "depends_on"
	}
	for k := range relKeys {
		return k
	}
	return ""
}

func suggest(p columnProfile, typ map[string]any, types []map[string]any, relKeys map[string]bool, taken map[string]bool, rows int) (adapters.PlanColumn, string) {
	c := adapters.PlanColumn{Column: p.Column}
	fields := typeFields(typ)
	byKey := map[string]model.Field{}
	for _, f := range fields {
		byKey[f.Key] = f
	}
	n := norm(p.Column)
	use := func(f model.Field, why string) (adapters.PlanColumn, string) {
		c.Target, c.Field = "field", f.Key
		c.Kind = kindForField(f, p)
		if c.Kind == "list" {
			c.Split = guessSplit(p)
		}
		if f.Type == "select" {
			c.Values = suggestValues(p, f.Options)
		}
		return c, why
	}
	if p.Kind == "empty" || (rows >= 10 && p.Filled*10 < rows) {
		c.Target = "ignore"
		return c, "almost always empty"
	}
	// 1. The heading is a field's key or label.
	for _, f := range fields {
		if !taken[f.Key] && (norm(f.Key) == n || norm(f.Label) == n) {
			return use(f, "same name as the field")
		}
	}
	// 2. The name.
	tlabel := norm(str(typ["label"]))
	if !taken["name"] && (slices.Contains(nameWords, n) || n == tlabel || n == tlabel+"name") {
		if f, ok := byKey["name"]; ok {
			return use(f, "looks like the name")
		}
	}
	// 3. Words that usually mean a field.
	for _, k := range synonyms[n] {
		if f, ok := byKey[k]; ok && !taken[k] {
			return use(f, "usually means "+f.Label)
		}
	}
	// 4. Another type's name: a relationship to it.
	for _, t := range types {
		tk, label, plural := str(t["key"]), norm(str(t["label"])), norm(str(t["plural"]))
		if tk == str(typ["key"]) && n != plural {
			continue
		}
		if n == label || n == plural || n == norm(tk) || n == label+"s" || n == label+"name" || n == label+"names" ||
			(tk == "organisation" && (n == "department" || n == "departments" || n == "team" || n == "teams" || n == "businessunit")) {
			c.Target, c.Relation, c.ToType = "relation", relationFor(str(typ["key"]), tk, relKeys), tk
			if c.Relation == "" {
				break
			}
			c.Split = guessSplit(p)
			return c, "names " + strings.ToLower(str(t["plural"]))
		}
	}
	// 5. A new field shaped like the values.
	key := adapter.FieldName(p.Column)
	for i := 2; byKey[key].Key != "" || taken[key]; i++ {
		key = adapter.FieldName(p.Column) + strconv.Itoa(i)
	}
	c.Target, c.Field, c.Label = "new", key, truncate(strings.TrimSpace(p.Column), 60)
	switch p.Kind {
	case "date", "datetime":
		c.FieldType, c.Kind = "date", "date"
	case "number":
		c.FieldType, c.Kind = "number", "number"
	case "bool":
		c.FieldType, c.Kind, c.Options = "select", "bool", []string{"Yes", "No"}
	case "list":
		c.FieldType, c.Kind, c.Split = "tags", "list", guessSplit(p)
	case "choice":
		c.FieldType = "select"
		for _, d := range p.Distinct {
			c.Options = append(c.Options, d.Value)
		}
		sort.Strings(c.Options)
	case "longtext":
		c.FieldType = "textarea"
	default:
		c.FieldType = "text"
	}
	return c, "a new field"
}

func kindForField(f model.Field, p columnProfile) string {
	switch f.Type {
	case "date":
		return "date"
	case "number":
		return "number"
	case "tags":
		return "list"
	}
	if p.Kind == "bool" && f.Type == "select" {
		return "bool"
	}
	return "text"
}

func guessSplit(p columnProfile) string {
	semi, comma := 0, 0
	for _, d := range p.Distinct {
		semi += strings.Count(d.Value, ";")
		comma += strings.Count(d.Value, ",")
	}
	if comma > semi {
		return ","
	}
	return ";"
}

// suggestValues maps a column's values onto a choice field's options: the
// same text, an option that starts with it or contains it, or high/medium/
// low onto the first, middle and last of an ordered list.
func suggestValues(p columnProfile, options []string) map[string]string {
	if len(options) == 0 {
		return nil
	}
	out := map[string]string{}
	for _, d := range p.Distinct {
		v := strings.TrimSpace(d.Value)
		nv := norm(v)
		if slices.ContainsFunc(options, func(o string) bool { return strings.EqualFold(o, v) }) {
			continue // already right
		}
		match := ""
		for _, o := range options {
			no := norm(o)
			if nv != "" && (strings.HasPrefix(no, nv) || strings.Contains(no, nv) || strings.HasPrefix(nv, no)) {
				match = o
				break
			}
		}
		if match == "" && len(options) >= 3 {
			switch nv {
			case "high", "veryhigh", "critical", "1", "tier1", "gold":
				match = options[0]
			case "medium", "moderate", "2", "tier2", "silver":
				match = options[len(options)/2-1+len(options)%2]
			case "low", "verylow", "3", "tier3", "bronze":
				match = options[len(options)-1]
			}
		}
		if match != "" {
			out[v] = match
		}
	}
	return out
}

type previewRequest struct {
	importFile
	Plan adapters.ImportPlan `json:"plan"`
}

type previewRow struct {
	Line     int      `json:"line"`
	Key      string   `json:"key"`
	Name     string   `json:"name"`
	Status   string   `json:"status"` // create, update, unchanged, skipped
	Changes  []string `json:"changes,omitempty"`
	Existing string   `json:"existing,omitempty"` // the fact sheet it matches
}

type previewProblem struct {
	Line    int    `json:"line"`
	Column  string `json:"column"`
	Value   string `json:"value"`
	Message string `json:"message"`
}

// POST /api/imports/preview: what sending the file to the review queue
// would propose, row by row, with values that won't read.
func (s *Server) previewImport(w http.ResponseWriter, r *http.Request) {
	var in previewRequest
	if !readJSON(w, r, &in, maxConfigBytes) {
		return
	}
	ctx := r.Context()
	t, err := in.table(in.Plan.Sheet, in.Plan.HeaderRow)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if missing := in.Plan.MissingColumns(t.headers); len(missing) > 0 {
		writeErr(w, http.StatusBadRequest, "the file has no column called "+strings.Join(missing, ", "))
		return
	}
	mapping, err := in.Plan.Compile()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	types, err := s.factSheetTypes(ctx)
	if err != nil {
		storeErr(w, err)
		return
	}
	typ := findType(types, in.Plan.Type)
	if typ == nil {
		writeErr(w, http.StatusBadRequest, "unknown fact sheet type "+in.Plan.Type)
		return
	}
	fields := map[string]model.Field{}
	for _, f := range typeFields(typ) {
		fields[f.Key] = f
	}
	for _, c := range in.Plan.Columns {
		if c.Target == "new" {
			if _, exists := fields[c.Field]; !exists {
				fields[c.Field] = model.Field{Key: c.Field, Label: c.Label, Type: c.FieldType, Options: c.Options}
			}
		}
	}

	counts := map[string]int{"create": 0, "update": 0, "unchanged": 0, "skipped": 0}
	var sample []previewRow
	var problems []previewProblem
	problemCount := 0
	addProblem := func(p previewProblem) {
		problemCount++
		if len(problems) < 200 {
			problems = append(problems, p)
		}
	}
	seenKeys := map[string]int{}
	related := map[string]map[string]bool{} // type -> names
	aliased := in.Plan.Rows(t.rows)
	for i, row := range aliased {
		line := t.lines[i]
		mainItems, err := adapter.Mapping{Items: mapping.Items[:1]}.Apply(row)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("row %d: %v", line, err))
			return
		}
		relItems, err := adapter.Mapping{Items: mapping.Items[1:]}.Apply(row)
		if err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("row %d: %v", line, err))
			return
		}
		for _, it := range relItems {
			if related[it.Type] == nil {
				related[it.Type] = map[string]bool{}
			}
			related[it.Type][it.Key] = true
		}
		var main *adapter.Item
		if len(mainItems) > 0 {
			main = &mainItems[0]
		}
		if main == nil {
			counts["skipped"]++
			col := in.Plan.Key
			if col == "" {
				col = nameColumn(in.Plan)
			}
			addProblem(previewProblem{Line: line, Column: col, Message: "no value in the key column: the row is left out"})
			if len(sample) < 100 {
				sample = append(sample, previewRow{Line: line, Status: "skipped"})
			}
			continue
		}
		if prev, dup := seenKeys[main.Key]; dup {
			addProblem(previewProblem{Line: line, Column: in.Plan.Key, Value: main.Key, Message: fmt.Sprintf("the same key as row %d: the later row wins", prev)})
		}
		seenKeys[main.Key] = line
		// Values that won't read.
		for ci, c := range in.Plan.Columns {
			if c.Target != "field" && c.Target != "new" {
				continue
			}
			raw := strings.TrimSpace(sheets.ToString(row[fmt.Sprintf("c%d", ci)]))
			if raw == "" {
				continue
			}
			v := main.Data[c.Field]
			f := fields[c.Field]
			switch {
			case c.Kind == "date" || c.Kind == "datetime":
				if sv, ok := v.(string); ok && !reISO.MatchString(sv) && !reISOTime.MatchString(sv) {
					addProblem(previewProblem{Line: line, Column: c.Column, Value: raw, Message: "can't read this as a date: it will be kept as written"})
				}
			case c.Kind == "number" && v == nil:
				addProblem(previewProblem{Line: line, Column: c.Column, Value: raw, Message: "not a number: it will be left out"})
			case c.Kind == "bool" && v == nil:
				addProblem(previewProblem{Line: line, Column: c.Column, Value: raw, Message: "not yes or no: it will be left out"})
			case f.Type == "select" && len(f.Options) > 0:
				if sv, ok := v.(string); ok && !slices.ContainsFunc(f.Options, func(o string) bool { return strings.EqualFold(o, sv) }) {
					addProblem(previewProblem{Line: line, Column: c.Column, Value: raw, Message: "not one of the field's choices: map it under Values"})
				}
			}
		}
		pr := previewRow{Line: line, Key: main.Key, Name: str(main.Data["name"])}
		match := make([]ingestMatch, 0, len(main.Match))
		for _, m := range main.Match {
			match = append(match, ingestMatch{Field: m.Field, Value: m.Value})
		}
		if existing, ok := s.findCandidate(ctx, in.Plan.Type, match); ok {
			pr.Existing = existing.ID
			for k, v := range main.Data {
				if !isEmpty(v) && !jsonEqual(v, existing.Data[k]) {
					pr.Changes = append(pr.Changes, k)
				}
			}
			sort.Strings(pr.Changes)
			pr.Status = "update"
			if len(pr.Changes) == 0 {
				pr.Status = "unchanged"
			}
		} else {
			pr.Status = "create"
		}
		counts[pr.Status]++
		if len(sample) < 100 {
			sample = append(sample, pr)
		}
	}
	rel := []map[string]any{}
	for typKey, names := range related {
		existing := 0
		for name := range names {
			if _, ok := s.findCandidate(ctx, typKey, []ingestMatch{{Field: "name", Value: name}}); ok {
				existing++
			}
		}
		rel = append(rel, map[string]any{"type": typKey, "total": len(names), "existing": existing, "new": len(names) - existing})
	}
	sort.Slice(rel, func(i, j int) bool { return str(rel[i]["type"]) < str(rel[j]["type"]) })
	writeJSON(w, http.StatusOK, map[string]any{"rows": len(t.rows), "counts": counts, "related": rel, "sample": sample,
		"problems": problems, "problemCount": problemCount, "sheet": t.sheet, "headerRow": t.header})
}

func nameColumn(p adapters.ImportPlan) string {
	for _, c := range p.Columns {
		if (c.Target == "field" || c.Target == "new") && c.Field == "name" {
			return c.Column
		}
	}
	return ""
}
