package adapters

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
	"github.com/charlesgibbons/taisclann/backend/internal/sheets"
)

// File adapter: CSV, Excel, JSON or YAML, either uploaded through the wizard
// or the import wizard (run by Taisclann itself) or read from a folder by a
// collector.

func init() { adapter.Register(fileAdapter{}) }

// MaxFileBytes caps one input file.
const MaxFileBytes = 20 << 20

type fileAdapter struct{}

const fileMappingExample = `# Optional: overrides the simple settings above.
items:
  - type: application
    key: "{App ID}"
    match: [name]
    fields:
      name: "{Application}"
      vendor: "{Supplier}"
      lastPatched: "{Last patched|date}"
      activeUsers: "{Users|number}"
    relations:
      - type: used_by
        toType: organisation
        toKey: "{Departments}"
        split: ";"
  - type: organisation
    when: "Departments"
    key: "{Departments}"
    fields:
      name: "{Departments}"`

func (fileAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "file", Title: "Spreadsheet or file (Excel, CSV, JSON, YAML)", Category: "Generic", Version: "1.1.0", Status: "core", Runs: "either",
		Description: "Spreadsheets, exports from other tools, spend reports and legacy registers. Upload a file, or let a collector read a folder. Data → Import maps a spreadsheet's columns for you.",
		Types:       []string{"any"},
		Fields: []adapter.Field{
			{Key: "source", Label: "Where is the file?", Type: "select", Options: []string{"upload", "folder"}, Default: "upload", Group: "Connection",
				Help: "upload: Taisclann reads the file you upload. folder: a collector reads files from its /data/inputs folder on every run."},
			{Key: "content", Label: "File", Type: "file", ShowIf: "source=upload", Group: "Connection", Help: "Up to 15 MB"},
			{Key: "fileName", Label: "File name", Type: "text", ShowIf: "source=upload", Group: "Connection"},
			{Key: "path", Label: "File or pattern", Type: "text", ShowIf: "source=folder", Group: "Connection", Placeholder: "/data/inputs/applications*.csv",
				Help: "On the collector. Every matching file is read on each run."},
			{Key: "format", Label: "Format", Type: "select", Options: []string{"auto", "csv", "xlsx", "json", "yaml"}, Default: "auto", Group: "Connection"},
			{Key: "sheet", Label: "Sheet (Excel)", Type: "text", Group: "Connection", Help: "Blank for the first visible sheet"},
			{Key: "headerRow", Label: "Header row (CSV and Excel)", Type: "number", Group: "Connection", Help: "The row with the column headings; blank or 0 to find it"},
			{Key: "delimiter", Label: "CSV delimiter", Type: "select", Options: []string{"auto", ",", ";", "tab", "|"}, Default: "auto", Group: "Connection"},
			{Key: "itemsPath", Label: "Where the list is (JSON/YAML)", Type: "text", Group: "Connection", Placeholder: "data.items", Help: "Blank when the file is itself a list"},
			{Key: "type", Label: "Fact sheet type", Type: "text", Group: "Mapping", Placeholder: "application", Help: "Every row becomes this type"},
			{Key: "keyColumn", Label: "Key column", Type: "text", Group: "Mapping", Help: "A column whose value never changes for a row, such as an ID. Name is used if blank."},
			{Key: "nameColumn", Label: "Name column", Type: "text", Group: "Mapping", Placeholder: "Name"},
			{Key: "matchColumns", Label: "Match on", Type: "list", Group: "Mapping", Help: "Columns used to find existing fact sheets, in order. The name is always tried last."},
			{Key: "mapping", Label: "Advanced mapping", Type: "mapping", Group: "Mapping", Placeholder: fileMappingExample},
			{Key: "importPlan", Label: "Column mapping", Type: "importPlan", Group: "Mapping", Help: "Set by Data → Import, which maps each column; it takes the place of the settings above"},
			{Key: "complete", Label: "Each file is the full list", Type: "bool", Default: true, Group: "Mapping",
				Help: "Items missing from a later file are flagged as no longer seen"},
		},
	}
}

// readFiles returns the inputs for a run as (name, bytes).
func readFiles(cfg adapter.Config) ([]string, [][]byte, error) {
	if cfg.StringOr("source", "upload") == "upload" {
		c := cfg.String("content")
		if c == "" {
			return nil, nil, errors.New("upload a file")
		}
		if len(c) > MaxFileBytes {
			return nil, nil, fmt.Errorf("the file is larger than %d MB", MaxFileBytes>>20)
		}
		b := []byte(c)
		if rest, ok := strings.CutPrefix(c, "base64:"); ok { // binary files, such as Excel workbooks
			d, err := base64.StdEncoding.DecodeString(rest)
			if err != nil {
				return nil, nil, errors.New("the uploaded file is damaged: upload it again")
			}
			b = d
		}
		if len(b) > MaxFileBytes {
			return nil, nil, fmt.Errorf("the file is larger than %d MB", MaxFileBytes>>20)
		}
		return []string{cfg.StringOr("fileName", "upload")}, [][]byte{b}, nil
	}
	pattern := cfg.String("path")
	if pattern == "" {
		return nil, nil, errors.New("set the file or pattern to read")
	}
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return nil, nil, fmt.Errorf("bad pattern: %v", err)
	}
	sort.Strings(matches)
	if len(matches) == 0 {
		return nil, nil, fmt.Errorf("no files match %s", pattern)
	}
	var names []string
	var data [][]byte
	for _, m := range matches {
		st, err := os.Stat(m)
		if err != nil || st.IsDir() {
			continue
		}
		if st.Size() > MaxFileBytes {
			return nil, nil, fmt.Errorf("%s is larger than %d MB", m, MaxFileBytes>>20)
		}
		b, err := os.ReadFile(m)
		if err != nil {
			return nil, nil, err
		}
		names, data = append(names, m), append(data, b)
	}
	return names, data, nil
}

func detectFormat(name string, b []byte, setting string) string {
	if setting != "" && setting != "auto" {
		return setting
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".json":
		return "json"
	case ".yaml", ".yml":
		return "yaml"
	case ".csv", ".tsv", ".txt":
		return "csv"
	case ".xlsx", ".xlsm":
		return "xlsx"
	case ".xls":
		return "xls"
	}
	if sheets.IsXLSX(b) {
		return "xlsx"
	}
	t := bytes.TrimSpace(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")))
	if len(t) > 0 && (t[0] == '[' || t[0] == '{') {
		return "json"
	}
	return "csv"
}

// ParseRows reads a CSV, Excel, JSON or YAML document into rows. For CSV
// and Excel, sheet picks the worksheet (blank: the first visible one) and
// headerRow the row of headings (0: find it).
func ParseRows(name string, b []byte, format, delimiter, itemsPath, sheet string, headerRow int) ([]map[string]any, []string, error) {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	switch detectFormat(name, b, format) {
	case "csv":
		s, err := sheets.ReadCSV(b, delimiter)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %v", filepath.Base(name), err)
		}
		return table(name, s, headerRow, false)
	case "xlsx":
		all, err := sheets.ReadXLSX(b)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %v", filepath.Base(name), err)
		}
		s, err := sheets.Pick(all, sheet)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %v", filepath.Base(name), err)
		}
		return table(name, s, headerRow, true)
	case "xls":
		return nil, nil, fmt.Errorf("%s: old Excel files (.xls) can't be read: save it as .xlsx or CSV", filepath.Base(name))
	default:
		var doc any
		if err := yaml.Unmarshal(b, &doc); err != nil { // YAML is a superset of JSON
			return nil, nil, fmt.Errorf("%s: %v", filepath.Base(name), strings.SplitN(err.Error(), "\n", 2)[0])
		}
		doc = adapter.Normalise(doc)
		list, ok := adapter.LookupPath(doc, itemsPath).([]any)
		if !ok {
			if m, isMap := adapter.LookupPath(doc, itemsPath).(map[string]any); isMap {
				list = []any{m}
			} else {
				return nil, nil, fmt.Errorf("%s: no list found at %q", filepath.Base(name), itemsPath)
			}
		}
		rows := make([]map[string]any, 0, len(list))
		cols := map[string]bool{}
		for _, x := range list {
			if m, ok := x.(map[string]any); ok {
				rows = append(rows, m)
				for k := range m {
					cols[k] = true
				}
			}
		}
		names := make([]string, 0, len(cols))
		for k := range cols {
			names = append(names, k)
		}
		sort.Strings(names)
		return rows, names, nil
	}
}

// table reads a grid's rows under its header row. A CSV's header row is the
// first unless set (as before); an Excel sheet's is found when not set,
// since workbooks often have a title above the table.
func table(name string, s sheets.Sheet, headerRow int, guess bool) ([]map[string]any, []string, error) {
	if len(s.Rows) == 0 {
		return nil, nil, errors.New("the file is empty")
	}
	if headerRow <= 0 {
		headerRow = 1
		if guess {
			headerRow = sheets.GuessHeaderRow(s.Rows)
		}
	}
	rows, headers, _, err := sheets.Table(s.Rows, headerRow)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %v", filepath.Base(name), err)
	}
	return rows, headers, nil
}

// fileMapping builds the mapping from the advanced setting, or the simple ones.
func fileMapping(cfg adapter.Config, columns []string) (adapter.Mapping, error) {
	if plan, err := ParseImportPlan(cfg.Values["importPlan"]); err != nil || plan != nil {
		if err != nil {
			return adapter.Mapping{}, err
		}
		if missing := plan.MissingColumns(columns); len(missing) > 0 {
			return adapter.Mapping{}, fmt.Errorf("the file has no column called %s: open Data → Import to map this file's columns", strings.Join(missing, ", "))
		}
		return plan.Compile()
	}
	if text := cfg.String("mapping"); text != "" {
		return adapter.ParseMapping(text)
	}
	typ := cfg.String("type")
	if typ == "" {
		return adapter.Mapping{}, errors.New("set the fact sheet type, or write an advanced mapping")
	}
	find := func(want string) string {
		for _, c := range columns {
			if strings.EqualFold(c, want) || adapter.FieldName(c) == adapter.FieldName(want) {
				return c
			}
		}
		return ""
	}
	nameCol := cfg.String("nameColumn")
	if nameCol == "" {
		nameCol = find("name")
	}
	if nameCol == "" || find(nameCol) == "" {
		return adapter.Mapping{}, fmt.Errorf("no name column: set the name column (columns are %s)", strings.Join(columns, ", "))
	}
	nameCol = find(nameCol)
	keyCol := nameCol
	if k := cfg.String("keyColumn"); k != "" {
		if keyCol = find(k); keyCol == "" {
			return adapter.Mapping{}, fmt.Errorf("key column %q is not in the file", k)
		}
	}
	rule := adapter.Rule{Type: typ, Key: "{" + keyCol + "}", Fields: map[string]any{"name": "{" + nameCol + "}"}}
	for _, c := range columns {
		if c == nameCol || c == "" {
			continue
		}
		f := adapter.FieldName(c)
		if f == "name" {
			continue
		}
		tmpl := "{" + c + "}"
		lc := strings.ToLower(c)
		if strings.Contains(lc, "date") || strings.Contains(lc, "patched") || strings.HasSuffix(lc, " on") {
			tmpl = "{" + c + "|date}"
		}
		rule.Fields[f] = tmpl
	}
	for _, m := range cfg.List("matchColumns") {
		if c := find(m); c != "" {
			rule.Match = append(rule.Match, adapter.FieldName(c))
		}
	}
	rule.Match = append(rule.Match, "name")
	complete := cfg.Bool("complete")
	return adapter.Mapping{Items: []adapter.Rule{rule}, Complete: &complete}, nil
}

// parseFor reads one file with a connection's settings; an import plan's
// sheet and header row win over the plain settings.
func parseFor(cfg adapter.Config, name string, b []byte) ([]map[string]any, []string, error) {
	sheet, headerRow := cfg.String("sheet"), cfg.Int("headerRow", 0)
	if plan, _ := ParseImportPlan(cfg.Values["importPlan"]); plan != nil {
		if plan.Sheet != "" {
			sheet = plan.Sheet
		}
		if plan.HeaderRow > 0 {
			headerRow = plan.HeaderRow
		}
	}
	return ParseRows(name, b, cfg.String("format"), cfg.String("delimiter"), cfg.String("itemsPath"), sheet, headerRow)
}

func (fileAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	names, files, err := readFiles(cfg)
	if err != nil {
		return []adapter.Check{{Name: "Read the file", OK: false, Detail: err.Error()}}
	}
	out := []adapter.Check{{Name: "Read the file", OK: true, Detail: fmt.Sprintf("%d file(s)", len(files))}}
	total := 0
	var cols []string
	for i, b := range files {
		rows, c, err := parseFor(cfg, names[i], b)
		if err != nil {
			return append(out, adapter.Check{Name: "Parse " + filepath.Base(names[i]), OK: false, Detail: err.Error()})
		}
		total += len(rows)
		if cols == nil {
			cols = c
		}
	}
	out = append(out, adapter.Check{Name: "Parse", OK: total > 0, Detail: fmt.Sprintf("%d rows; columns: %s", total, strings.Join(cols, ", "))})
	m, err := fileMapping(cfg, cols)
	out = append(out, check("Mapping", err, fmt.Sprintf("%d rule(s)", len(m.Items))))
	return out
}

func (fileAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	names, files, err := readFiles(cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	var mapping *adapter.Mapping
	res := adapter.Result{}
	for i, b := range files {
		rows, cols, err := parseFor(cfg, names[i], b)
		if err != nil {
			return res, err
		}
		if plan, _ := ParseImportPlan(cfg.Values["importPlan"]); plan != nil {
			rows = plan.Rows(rows)
		}
		if mapping == nil {
			m, err := fileMapping(cfg, cols)
			if err != nil {
				return res, err
			}
			mapping = &m
			if m.IsComplete() {
				res.Types = m.Types()
			}
		}
		for n, row := range rows {
			if err := ctx.Err(); err != nil {
				return res, err
			}
			items, err := mapping.Apply(row)
			if err != nil {
				return res, fmt.Errorf("%s row %d: %v", filepath.Base(names[i]), n+2, err)
			}
			for _, it := range items {
				if err := out.Emit(it); err != nil {
					return res, err
				}
			}
		}
	}
	if mapping != nil && !mapping.IsComplete() {
		res.Types = nil
	}
	if res.Types == nil {
		res.Types = []string{}
	}
	return res, nil
}
