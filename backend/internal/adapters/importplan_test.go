package adapters_test

import (
	"encoding/base64"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
	"github.com/charlesgibbons/taisclann/backend/internal/adapters"
)

// The import wizard's plan, run by the file adapter over an Excel workbook
// (the sheets package's fixture: headings on row 3 under a title).
func TestImportPlanOverExcel(t *testing.T) {
	b, err := os.ReadFile("../sheets/testdata/register.xlsx")
	if err != nil {
		t.Fatal(err)
	}
	plan := adapters.ImportPlan{Type: "application", Sheet: "Applications", HeaderRow: 3, Key: "App ID", Match: []string{"App ID"},
		Columns: []adapters.PlanColumn{
			{Column: "App ID", Target: "new", Field: "appId", FieldType: "text", Label: "App ID"},
			{Column: "Application", Target: "field", Field: "name"},
			{Column: "App Owner", Target: "field", Field: "businessOwner"},
			{Column: "Criticality", Target: "field", Field: "criticality", Values: map[string]string{"High": "C1 Business critical", "medium": "C2 Mission critical", "LOW": "C4 Administrative"}},
			{Column: "Go-live", Target: "field", Field: "goLive", Kind: "date"},
			{Column: "Users", Target: "new", Field: "users", Kind: "number"},
			{Column: "Cloud?", Target: "new", Field: "cloud", Kind: "bool"},
			{Column: "Servers", Target: "relation", Relation: "runs_on", ToType: "server", Split: ";"},
			{Column: "Notes", Target: "ignore"},
			{Column: "Owner", Target: "field", Field: "tags", Kind: "list", Split: ","},
		}}
	cfg := adapter.Config{Values: map[string]any{"source": "upload", "fileName": "register.xlsx",
		"content": "base64:" + base64.StdEncoding.EncodeToString(b), "importPlan": plan}}
	items := byKey(run(t, "file", cfg))
	epr := items["application/APP-001"]
	want := map[string]any{"name": "Electronic Patient Record", "appId": "APP-001", "businessOwner": "Dr A Patel", "criticality": "C1 Business critical",
		"goLive": "2019-04-01", "users": 2400.0, "cloud": "Yes", "tags": []any{"IT"}}
	if !reflect.DeepEqual(epr.Data, want) {
		t.Fatalf("EPR: %#v", epr.Data)
	}
	if len(epr.Match) != 2 || epr.Match[0].Field != "appId" || epr.Match[1].Field != "name" {
		t.Fatalf("match %+v", epr.Match)
	}
	if len(epr.Relations) != 2 || epr.Relations[1].ToKey != "srv-epr-02" || epr.Relations[0].Type != "runs_on" {
		t.Fatalf("relations %+v", epr.Relations)
	}
	if s := items["server/srv-epr-02"]; s.Data["name"] != "srv-epr-02" || len(s.Match) != 1 {
		t.Fatalf("related server: %+v", s)
	}
	if _, ok := items["server/"]; ok {
		t.Fatal("an empty Servers cell made a server")
	}
	hub := items["application/APP-003"]
	if hub.Data["criticality"] != "C4 Administrative" || hub.Data["goLive"] != "not known" || hub.Data["users"] != nil {
		t.Fatalf("Learning Hub: %#v (unreadable values: dates kept as written for the preview to flag, numbers left out)", hub.Data)
	}
	if len(items) != 6 { // 3 applications and 3 servers
		t.Fatalf("%d items: %v", len(items), keys(items))
	}

	// A later file without one of the mapped columns says which.
	plan.Columns = append(plan.Columns, adapters.PlanColumn{Column: "Department", Target: "field", Field: "department"})
	cfg.Values["importPlan"] = plan
	a, _ := adapter.Get("file")
	if _, _, err := adapter.Run(t.Context(), a, cfg, 0); err == nil || !strings.Contains(err.Error(), "no column called Department") {
		t.Fatalf("err %v", err)
	}
}

func keys(m map[string]adapter.Item) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestImportPlanNeedsAName(t *testing.T) {
	_, err := adapters.ImportPlan{Type: "application", Columns: []adapters.PlanColumn{{Column: "A", Target: "field", Field: "vendor"}}}.Compile()
	if err == nil || !strings.Contains(err.Error(), "name field") {
		t.Fatalf("err %v", err)
	}
	_, err = adapters.ImportPlan{Type: "application", Columns: []adapters.PlanColumn{{Column: "A", Target: "field", Field: "name"}, {Column: "B", Target: "field", Field: "name"}}}.Compile()
	if err == nil || !strings.Contains(err.Error(), "two columns") {
		t.Fatalf("err %v", err)
	}
}

// Headings that would confuse a template (braces, bars, dots) still work.
func TestImportPlanAwkwardHeadings(t *testing.T) {
	csv := "App {name}|x,v1.2 owner\nPayroll,HR\n"
	plan := adapters.ImportPlan{Type: "application", Columns: []adapters.PlanColumn{{Column: "App {name}|x", Target: "field", Field: "name"}, {Column: "v1.2 owner", Target: "field", Field: "businessOwner"}}}
	items := run(t, "file", adapter.Config{Values: map[string]any{"source": "upload", "fileName": "a.csv", "content": csv, "importPlan": plan}})
	if len(items) != 1 || items[0].Data["name"] != "Payroll" || items[0].Data["businessOwner"] != "HR" {
		t.Fatalf("%+v", items)
	}
}
