package sheets

import (
	"archive/zip"
	"bytes"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// testdata/register.xlsx was written by openpyxl: a title line, a blank
// row, headings on row 3, dates in two formats, a blank heading, a second
// sheet and a hidden one.
func TestReadXLSX(t *testing.T) {
	b, err := os.ReadFile("testdata/register.xlsx")
	if err != nil {
		t.Fatal(err)
	}
	if !IsXLSX(b) {
		t.Fatal("not detected as a workbook")
	}
	all, err := ReadXLSX(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 || all[0].Name != "Applications" || all[1].Name != "Servers" {
		t.Fatalf("sheets: %+v (the hidden one should be left out)", names(all))
	}
	apps := all[0]
	if got := GuessHeaderRow(apps.Rows); got != 3 {
		t.Fatalf("header row %d, rows %q", got, apps.Rows[:4])
	}
	rows, headers, lines, err := Table(apps.Rows, 3)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"App ID", "Application", "App Owner", "Criticality", "Go-live", "Last reviewed", "Users", "Cost", "Cloud?", "Servers", "Notes", "Owner"}
	if !reflect.DeepEqual(headers, want) {
		t.Fatalf("headers %q", headers)
	}
	if len(rows) != 3 || !reflect.DeepEqual(lines, []int{4, 5, 6}) {
		t.Fatalf("rows %d, lines %v", len(rows), lines)
	}
	r := rows[0]
	for k, v := range map[string]string{"Go-live": "2019-04-01", "Last reviewed": "2026-11-03 14:30:00", "Users": "2400", "Cost": "0.1",
		"Cloud?": "TRUE", "Servers": "srv-epr-01; srv-epr-02", "Owner": "IT"} {
		if r[k] != v {
			t.Errorf("%s = %q, want %q", k, r[k], v)
		}
	}
	if rows[1]["Last reviewed"] != "2026-06-01" || rows[1]["Cost"] != "12500.5" || rows[1]["Cloud?"] != "FALSE" {
		t.Errorf("row 2: %v", rows[1])
	}
	if rows[2]["Go-live"] != "not known" || rows[2]["Users"] != "about 900" {
		t.Errorf("row 3: %v", rows[2])
	}
}

func names(all []Sheet) []string {
	var out []string
	for _, s := range all {
		out = append(out, s.Name)
	}
	return out
}

func TestReadCSVAndHeaderGuess(t *testing.T) {
	s, err := ReadCSV([]byte("\xef\xbb\xbfName;Owner;Name\nPayroll;HR;x\n\nEPR;IT;y\n"), "")
	if err != nil {
		t.Fatal(err)
	}
	rows, headers, lines, err := Table(s.Rows, GuessHeaderRow(s.Rows))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(headers, []string{"Name", "Owner", "Name (2)"}) || len(rows) != 2 || lines[1] != 3 { // encoding/csv skips blank lines
		t.Fatalf("%q %v %v", headers, rows, lines)
	}
}

func TestSerialDates(t *testing.T) {
	for serial, want := range map[float64]string{1: "1900-01-01", 59: "1900-02-28", 61: "1900-03-01", 45000: "2023-03-15", 45000.5: "2023-03-15 12:00:00"} {
		kind := "date"
		if serial != float64(int(serial)) {
			kind = "datetime"
		}
		if got := fmtTime(serialToTime(serial, false), kind); got != want {
			t.Errorf("%v: %s, want %s", serial, got, want)
		}
	}
	if got := serialToTime(0, true); !got.Equal(time.Date(1904, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("1904 epoch: %v", got)
	}
}

func TestFormatKind(t *testing.T) {
	for code, want := range map[string]string{"dd/mm/yyyy": "date", "d mmm yy": "date", "hh:mm": "time", "yyyy-mm-dd hh:mm": "datetime",
		"0.00": "", "#,##0": "", `"Day "0`: "", "[Red]0.00": "", "mm:ss": "time", "General": ""} {
		if got := formatKind(200, code); got != want {
			t.Errorf("%q: %q, want %q", code, got, want)
		}
	}
	if formatKind(14, "") != "date" || formatKind(22, "") != "datetime" || formatKind(2, "") != "" {
		t.Error("built-in formats")
	}
}

// A minimal hand-written workbook: inline strings, gaps in rows and columns,
// rich text, and a sheet target with an absolute path.
func TestHandWrittenWorkbook(t *testing.T) {
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	put := func(name, body string) {
		w, _ := z.Create(name)
		_, _ = w.Write([]byte(body))
	}
	put("xl/workbook.xml", `<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Data" sheetId="1" r:id="rId1"/></sheets></workbook>`)
	put("xl/_rels/workbook.xml.rels", `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Target="/xl/worksheets/data.xml"/></Relationships>`)
	put("xl/sharedStrings.xml", `<sst><si><t>Name</t></si><si><r><t>Pay</t></r><r><t>roll</t></r></si></sst>`)
	put("xl/worksheets/data.xml", `<worksheet><sheetData>
		<row r="1"><c r="A1" t="s"><v>0</v></c><c r="C1" t="inlineStr"><is><t>Owner</t></is></c></row>
		<row r="3"><c r="A3" t="s"><v>1</v></c><c r="C3" t="str"><v>HR</v></c></row>
	</sheetData></worksheet>`)
	_ = z.Close()
	all, err := ReadXLSX(buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	rows, headers, lines, _ := Table(all[0].Rows, 1)
	if !reflect.DeepEqual(headers, []string{"Name", "Owner"}) || len(rows) != 1 || rows[0]["Name"] != "Payroll" || rows[0]["Owner"] != "HR" || lines[0] != 3 {
		t.Fatalf("%q %v %v (rows %q)", headers, rows, lines, all[0].Rows)
	}
}

func TestRejectsWhatIsNotAWorkbook(t *testing.T) {
	if _, err := ReadXLSX([]byte("name,owner\n")); err == nil || !strings.Contains(err.Error(), "not an Excel") {
		t.Fatalf("err %v", err)
	}
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	w, _ := z.Create("xl/workbook.bin")
	_, _ = w.Write([]byte("x"))
	_ = z.Close()
	if _, err := ReadXLSX(buf.Bytes()); err == nil || !strings.Contains(err.Error(), ".xlsb") {
		t.Fatalf("xlsb: %v", err)
	}
}

func TestColumnLetters(t *testing.T) {
	for i, want := range map[int]string{0: "A", 25: "Z", 26: "AA", 701: "ZZ", 702: "AAA"} {
		if got := ColumnLetter(i); got != want {
			t.Errorf("%d: %s", i, got)
		}
		if got := columnIndex(want + "12"); got != i {
			t.Errorf("%s: %d", want, got)
		}
	}
}
