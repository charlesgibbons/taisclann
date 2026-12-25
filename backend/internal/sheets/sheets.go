// Package sheets reads spreadsheets into grids of text: Excel workbooks
// (.xlsx, read with the standard library: a workbook is a zip of XML files)
// and CSV. Dates come out as YYYY-MM-DD (with a time when there is one),
// whatever the cell's display format, so a mapping reads them the same way
// from either kind of file.
package sheets

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"strconv"
	"strings"
	"time"
)

// Limits for one workbook, so a hostile file cannot exhaust memory.
const (
	MaxRows       = 100000
	MaxColumns    = 500
	maxPartBytes  = 200 << 20 // one XML part, uncompressed
	maxTotalBytes = 400 << 20
)

// Sheet is one worksheet (or a whole CSV file) as rows of cells.
type Sheet struct {
	Name string     `json:"name"`
	Rows [][]string `json:"rows"`
}

// IsXLSX reports whether b looks like a zip file (an .xlsx workbook).
func IsXLSX(b []byte) bool { return bytes.HasPrefix(b, []byte("PK\x03\x04")) }

// ReadCSV reads a CSV file into one sheet, guessing the delimiter from the
// first line unless one is given (",", ";", "|" or "tab").
func ReadCSV(b []byte, delimiter string) (Sheet, error) {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	r := csv.NewReader(bytes.NewReader(b))
	r.LazyQuotes = true
	r.FieldsPerRecord = -1
	switch delimiter {
	case ",", ";", "|":
		r.Comma = rune(delimiter[0])
	case "tab", "\t":
		r.Comma = '\t'
	default:
		first, _, _ := bytes.Cut(b, []byte("\n"))
		best, n := ',', 0
		for _, c := range []rune{',', ';', '\t', '|'} {
			if k := bytes.Count(first, []byte(string(c))); k > n {
				best, n = c, k
			}
		}
		r.Comma = best
	}
	var rows [][]string
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Sheet{}, err
		}
		if len(rows) >= MaxRows {
			return Sheet{}, fmt.Errorf("more than %d rows", MaxRows)
		}
		if len(rec) > MaxColumns {
			rec = rec[:MaxColumns]
		}
		for i := range rec {
			rec[i] = strings.TrimSpace(rec[i])
		}
		rows = append(rows, rec)
	}
	return Sheet{Name: "CSV", Rows: rows}, nil
}

// ReadXLSX reads every worksheet of an Excel workbook.
func ReadXLSX(b []byte) ([]Sheet, error) {
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, errors.New("not an Excel workbook (.xlsx)")
	}
	files := map[string]*zip.File{}
	var total uint64
	for _, f := range zr.File {
		files[strings.TrimPrefix(f.Name, "/")] = f
		total += f.UncompressedSize64
	}
	if total > maxTotalBytes {
		return nil, errors.New("the workbook is too large once unpacked")
	}
	read := func(name string) ([]byte, error) {
		f := files[name]
		if f == nil {
			return nil, nil
		}
		if f.UncompressedSize64 > maxPartBytes {
			return nil, fmt.Errorf("%s is too large", name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		return io.ReadAll(io.LimitReader(rc, maxPartBytes+1))
	}

	wbXML, err := read("xl/workbook.xml")
	if err != nil || wbXML == nil {
		if files["xl/workbook.bin"] != nil {
			return nil, errors.New("binary workbooks (.xlsb) can't be read: save it as .xlsx")
		}
		return nil, errors.New("not an Excel workbook (.xlsx): no xl/workbook.xml")
	}
	var wb struct {
		Pr struct {
			Date1904 string `xml:"date1904,attr"`
		} `xml:"workbookPr"`
		Sheets []struct {
			Name  string `xml:"name,attr"`
			State string `xml:"state,attr"`
			RID   string `xml:"http://schemas.openxmlformats.org/officeDocument/2006/relationships id,attr"`
		} `xml:"sheets>sheet"`
	}
	if err := xml.Unmarshal(wbXML, &wb); err != nil {
		return nil, fmt.Errorf("workbook.xml: %v", err)
	}
	date1904 := wb.Pr.Date1904 == "1" || wb.Pr.Date1904 == "true"

	targets := map[string]string{}
	if relXML, _ := read("xl/_rels/workbook.xml.rels"); relXML != nil {
		var rels struct {
			Rel []struct {
				ID     string `xml:"Id,attr"`
				Target string `xml:"Target,attr"`
			} `xml:"Relationship"`
		}
		if err := xml.Unmarshal(relXML, &rels); err == nil {
			for _, r := range rels.Rel {
				t := r.Target
				if strings.HasPrefix(t, "/") {
					t = strings.TrimPrefix(t, "/")
				} else {
					t = path.Join("xl", t)
				}
				targets[r.ID] = t
			}
		}
	}

	shared, err := sharedStrings(read)
	if err != nil {
		return nil, err
	}
	dateStyles, err := dateStyleIndexes(read)
	if err != nil {
		return nil, err
	}

	var out []Sheet
	for i, s := range wb.Sheets {
		if s.State == "hidden" || s.State == "veryHidden" {
			continue
		}
		target := targets[s.RID]
		if target == "" {
			target = fmt.Sprintf("xl/worksheets/sheet%d.xml", i+1)
		}
		data, err := read(target)
		if err != nil {
			return nil, err
		}
		if data == nil {
			continue // a chart sheet, or a broken link
		}
		rows, err := readSheet(data, shared, dateStyles, date1904)
		if err != nil {
			return nil, fmt.Errorf("sheet %q: %v", s.Name, err)
		}
		out = append(out, Sheet{Name: s.Name, Rows: rows})
	}
	if len(out) == 0 {
		return nil, errors.New("the workbook has no visible worksheets")
	}
	return out, nil
}

// richText is a shared or inline string: plain, or runs of formatted text.
type richText struct {
	T string `xml:"t"`
	R []struct {
		T string `xml:"t"`
	} `xml:"r"`
}

func (r richText) String() string {
	if len(r.R) == 0 {
		return r.T
	}
	var b strings.Builder
	b.WriteString(r.T)
	for _, x := range r.R {
		b.WriteString(x.T)
	}
	return b.String()
}

func sharedStrings(read func(string) ([]byte, error)) ([]string, error) {
	data, err := read("xl/sharedStrings.xml")
	if err != nil || data == nil {
		return nil, err
	}
	var sst struct {
		SI []richText `xml:"si"`
	}
	if err := xml.Unmarshal(data, &sst); err != nil {
		return nil, fmt.Errorf("sharedStrings.xml: %v", err)
	}
	out := make([]string, len(sst.SI))
	for i, s := range sst.SI {
		out[i] = s.String()
	}
	return out, nil
}

// dateStyleIndexes returns the cell styles whose number format shows a date
// or time, so their numbers can be turned into dates.
func dateStyleIndexes(read func(string) ([]byte, error)) (map[int]string, error) {
	data, err := read("xl/styles.xml")
	if err != nil || data == nil {
		return map[int]string{}, err
	}
	var st struct {
		NumFmts []struct {
			ID   int    `xml:"numFmtId,attr"`
			Code string `xml:"formatCode,attr"`
		} `xml:"numFmts>numFmt"`
		Xfs []struct {
			NumFmtID int `xml:"numFmtId,attr"`
		} `xml:"cellXfs>xf"`
	}
	if err := xml.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("styles.xml: %v", err)
	}
	custom := map[int]string{}
	for _, f := range st.NumFmts {
		custom[f.ID] = f.Code
	}
	out := map[int]string{}
	for i, x := range st.Xfs {
		if kind := formatKind(x.NumFmtID, custom[x.NumFmtID]); kind != "" {
			out[i] = kind
		}
	}
	return out, nil
}

// formatKind says whether a number format shows a "date", a "datetime", a
// "time", or nothing of the kind ("").
func formatKind(id int, code string) string {
	switch {
	case id >= 14 && id <= 17, id == 30, id == 36, id >= 50 && id <= 58:
		return "date"
	case id == 22:
		return "datetime"
	case id >= 18 && id <= 21, id >= 45 && id <= 47:
		return "time"
	}
	if code == "" {
		return ""
	}
	// Drop quoted text, escapes and colours, then look for date letters.
	var b strings.Builder
	inQuote := false
	for i := 0; i < len(code); i++ {
		c := code[i]
		switch {
		case c == '"':
			inQuote = !inQuote
		case inQuote:
		case c == '\\' || c == '_' || c == '*':
			i++
		case c == '[':
			if j := strings.IndexByte(code[i:], ']'); j > 0 {
				i += j
			}
		default:
			b.WriteByte(c)
		}
	}
	f := strings.ToLower(b.String())
	hasDate := strings.ContainsAny(f, "dy") || (strings.Contains(f, "m") && !strings.ContainsAny(f, "hs"))
	hasTime := strings.ContainsAny(f, "hs")
	switch {
	case hasDate && hasTime:
		return "datetime"
	case hasDate:
		return "date"
	case hasTime:
		return "time"
	}
	return ""
}

func readSheet(data []byte, shared []string, dateStyles map[int]string, date1904 bool) ([][]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var rows [][]string
	type cell struct {
		Ref string   `xml:"r,attr"`
		T   string   `xml:"t,attr"`
		S   string   `xml:"s,attr"`
		V   string   `xml:"v"`
		Is  richText `xml:"is"`
	}
	nextRow := 0
	var cur []string
	inRow := false
	col := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "row":
				idx := nextRow
				for _, a := range t.Attr {
					if a.Name.Local == "r" {
						if n, err := strconv.Atoi(a.Value); err == nil && n >= 1 {
							idx = n - 1
						}
					}
				}
				if idx >= MaxRows {
					return nil, fmt.Errorf("more than %d rows", MaxRows)
				}
				for len(rows) < idx {
					rows = append(rows, nil) // rows Excel left out are empty
				}
				nextRow = idx + 1
				cur, inRow, col = nil, true, 0
			case "c":
				if !inRow {
					continue
				}
				var c cell
				if err := dec.DecodeElement(&c, &t); err != nil {
					return nil, err
				}
				if c.Ref != "" {
					if n := columnIndex(c.Ref); n >= 0 {
						col = n
					}
				}
				if col >= MaxColumns {
					col++
					continue
				}
				for len(cur) <= col {
					cur = append(cur, "")
				}
				cur[col] = strings.TrimSpace(cellText(c.T, c.S, c.V, c.Is, shared, dateStyles, date1904))
				col++
			}
		case xml.EndElement:
			if t.Name.Local == "row" && inRow {
				rows = append(rows, trimRight(cur))
				inRow = false
			}
		}
	}
	// Drop empty rows at the end.
	for len(rows) > 0 && len(rows[len(rows)-1]) == 0 {
		rows = rows[:len(rows)-1]
	}
	return rows, nil
}

func trimRight(r []string) []string {
	for len(r) > 0 && r[len(r)-1] == "" {
		r = r[:len(r)-1]
	}
	return r
}

func cellText(t, s, v string, is richText, shared []string, dateStyles map[int]string, date1904 bool) string {
	switch t {
	case "s":
		if i, err := strconv.Atoi(v); err == nil && i >= 0 && i < len(shared) {
			return shared[i]
		}
		return ""
	case "inlineStr":
		return is.String()
	case "str", "e":
		return v
	case "b":
		if v == "1" {
			return "TRUE"
		}
		return "FALSE"
	case "d": // ISO 8601 date, rare (Strict workbooks)
		if tm, err := time.Parse(time.RFC3339, v); err == nil {
			return fmtTime(tm, "datetime")
		}
		return v
	}
	if v == "" {
		return ""
	}
	if si, err := strconv.Atoi(s); err == nil {
		if kind, ok := dateStyles[si]; ok {
			if f, err := strconv.ParseFloat(v, 64); err == nil {
				return fmtTime(serialToTime(f, date1904), kind)
			}
		}
	}
	// Plain numbers: Excel stores 0.1 as 0.1000000000000000055; show the
	// shortest form that reads back the same.
	if f, err := strconv.ParseFloat(v, 64); err == nil {
		if f == math.Trunc(f) && math.Abs(f) < 1e15 {
			return strconv.FormatInt(int64(f), 10)
		}
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return v
}

// serialToTime turns an Excel serial date into a time. In the 1900 system
// day 1 is 1 January 1900, and Excel counts a 29 February 1900 that never
// was, so the epoch is 30 December 1899 for every date after it.
func serialToTime(f float64, date1904 bool) time.Time {
	base := time.Date(1899, 12, 30, 0, 0, 0, 0, time.UTC)
	if date1904 {
		base = time.Date(1904, 1, 1, 0, 0, 0, 0, time.UTC)
	} else if f < 60 {
		base = base.AddDate(0, 0, 1)
	}
	days := math.Floor(f)
	secs := math.Round((f - days) * 86400)
	return base.AddDate(0, 0, int(days)).Add(time.Duration(secs) * time.Second)
}

func fmtTime(t time.Time, kind string) string {
	switch kind {
	case "time":
		return t.Format("15:04:05")
	case "datetime":
		if t.Hour() == 0 && t.Minute() == 0 && t.Second() == 0 {
			return t.Format("2006-01-02")
		}
		return t.Format("2006-01-02 15:04:05")
	}
	return t.Format("2006-01-02")
}

// columnIndex turns a cell reference such as "AB12" into a zero-based column.
func columnIndex(ref string) int {
	n := 0
	seen := false
	for _, c := range ref {
		if c >= 'A' && c <= 'Z' {
			n = n*26 + int(c-'A'+1)
			seen = true
		} else if c >= 'a' && c <= 'z' {
			n = n*26 + int(c-'a'+1)
			seen = true
		} else {
			break
		}
	}
	if !seen {
		return -1
	}
	return n - 1
}

// Pick returns the named sheet, or the first one when name is blank.
func Pick(all []Sheet, name string) (Sheet, error) {
	if name == "" {
		return all[0], nil
	}
	for _, s := range all {
		if strings.EqualFold(s.Name, name) {
			return s, nil
		}
	}
	names := make([]string, len(all))
	for i, s := range all {
		names[i] = s.Name
	}
	return Sheet{}, fmt.Errorf("no sheet called %q (sheets: %s)", name, strings.Join(names, ", "))
}

// GuessHeaderRow returns the 1-based row that most looks like headings: the
// first of the first 20 rows whose cells are mostly filled with short,
// distinct text and that is followed by a row of data.
func GuessHeaderRow(rows [][]string) int {
	widest := 0
	for i := 0; i < len(rows) && i < 20; i++ {
		widest = max(widest, filled(rows[i]))
	}
	if widest == 0 {
		return 1
	}
	for i := 0; i < len(rows) && i < 20; i++ {
		r := rows[i]
		n := filled(r)
		if n*2 < widest || n == 0 {
			continue // a title line or a blank row above the table
		}
		seen := map[string]bool{}
		text := 0
		for _, c := range r {
			c = strings.TrimSpace(c)
			if c == "" {
				continue
			}
			if _, err := strconv.ParseFloat(c, 64); err != nil && len(c) <= 60 && !looksLikeDate(c) {
				text++
			}
			seen[strings.ToLower(c)] = true
		}
		if text*10 >= n*8 && len(seen)*2 >= n && i+1 < len(rows) {
			return i + 1
		}
	}
	return 1
}

func looksLikeDate(s string) bool {
	return len(s) >= 8 && s[0] >= '0' && s[0] <= '9' && strings.ContainsAny(s, "-/") && strings.Count(s, "-")+strings.Count(s, "/") == 2
}

func filled(r []string) int {
	n := 0
	for _, c := range r {
		if strings.TrimSpace(c) != "" {
			n++
		}
	}
	return n
}

// Table turns a grid into named rows, using the given 1-based header row.
// Blank headings get "Column B" style names, repeated headings a number, and
// empty rows are left out. It returns the rows, the headings in order, and
// the 1-based sheet row number of each data row.
func Table(rows [][]string, headerRow int) ([]map[string]any, []string, []int, error) {
	if headerRow < 1 {
		headerRow = 1
	}
	if headerRow > len(rows) {
		return nil, nil, nil, errors.New("the sheet has no rows at the header row")
	}
	head := rows[headerRow-1]
	width := len(head)
	for _, r := range rows[headerRow:] {
		width = max(width, len(r))
	}
	headers := make([]string, width)
	seen := map[string]int{}
	for i := 0; i < width; i++ {
		h := ""
		if i < len(head) {
			h = strings.Join(strings.Fields(head[i]), " ")
		}
		if h == "" {
			h = "Column " + ColumnLetter(i)
		}
		key := strings.ToLower(h)
		if n := seen[key]; n > 0 {
			seen[key] = n + 1
			h = fmt.Sprintf("%s (%d)", h, n+1)
		} else {
			seen[key] = 1
		}
		headers[i] = h
	}
	var out []map[string]any
	var lines []int
	for n, r := range rows[headerRow:] {
		row := map[string]any{}
		empty := true
		for i, v := range r {
			if i < width {
				row[headers[i]] = v
				if v != "" {
					empty = false
				}
			}
		}
		if !empty {
			out = append(out, row)
			lines = append(lines, headerRow+n+1)
		}
	}
	// Headings with no value in any row and a made-up name are left out.
	keep := headers[:0:0]
	for i, h := range headers {
		if strings.HasPrefix(h, "Column ") && (i >= len(head) || strings.TrimSpace(head[i]) == "") {
			used := false
			for _, row := range out {
				if ToString(row[h]) != "" {
					used = true
					break
				}
			}
			if !used {
				for _, row := range out {
					delete(row, h)
				}
				continue
			}
		}
		keep = append(keep, h)
	}
	return out, keep, lines, nil
}

// ColumnLetter turns a zero-based column number into Excel's letters.
func ColumnLetter(i int) string {
	s := ""
	for i++; i > 0; i = (i - 1) / 26 {
		s = string(rune('A'+(i-1)%26)) + s
	}
	return s
}

// ToString renders a cell value as text.
func ToString(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}
