package adapter

import (
	"reflect"
	"testing"
)

func TestRenderAndFilters(t *testing.T) {
	row := map[string]any{
		"id": 42.0, "Host Name": "LON-PRD-WEB-01", "os": map[string]any{"name": "Ubuntu", "version": "24.04"},
		"ips": []any{"10.0.0.1", "10.0.0.2"}, "patched": "03/04/2026", "users": "1,234", "flag": "yes", "empty": "",
		"dotted.key": "whole key",
	}
	cases := map[string]any{
		"{id}":                    42.0,
		"srv-{id}":                "srv-42",
		"{Host Name|lower}":       "lon-prd-web-01",
		"{os.name} {os.version}":  "Ubuntu 24.04",
		"{ips[1]}":                "10.0.0.2",
		"{ips|first}":             "10.0.0.1",
		"{ips|join}":              "10.0.0.1, 10.0.0.2",
		"{patched|date}":          "2026-04-03", // UK: day first
		"{users|number}":          1234.0,
		"{flag|bool}":             "Yes",
		"{empty|default:unknown}": "unknown",
		"{missing}":               nil,
		"{dotted.key}":            "whole key",
		"{OS.NAME}":               "Ubuntu", // case-insensitive keys
	}
	for tmpl, want := range cases {
		if got := Render(tmpl, row); !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %#v, want %#v", tmpl, got, want)
		}
	}
}

func TestNormaliseDate(t *testing.T) {
	cases := map[string]any{
		"2026-12-01":           "2026-12-01",
		"2026-12-01T10:00:00Z": "2026-12-01",
		"01/12/2026":           "2026-12-01", // day first
		"12/25/2026":           "2026-12-25", // clearly month first
		"1 December 2026":      "2026-12-01",
		"1764547200":           "2025-12-01",
		"31/02/2026":           "31/02/2026", // impossible: left alone
		"not a date":           "not a date",
		"":                     nil,
	}
	for in, want := range cases {
		if got := NormaliseDate(in, false); !reflect.DeepEqual(got, want) {
			t.Errorf("%q = %#v, want %#v", in, got, want)
		}
	}
}

func TestConditions(t *testing.T) {
	row := map[string]any{"kind": "Windows Server", "cpu": 8.0, "tags": []any{"prod"}, "off": false}
	cases := map[string]bool{
		"kind == 'windows server'":           true,
		"kind != 'Linux'":                    true,
		"kind =~ '^Windows'":                 true,
		"kind !~ 'Linux'":                    true,
		"cpu > 4":                            true,
		"cpu <= 4":                           false,
		"tags":                               true,
		"!missing":                           true,
		"off":                                false,
		"kind == 'Linux' or cpu >= 8":        true,
		"kind =~ 'Windows' and cpu < 2":      false,
		"kind == 'a and b'":                  false,
		"kind == 'Windows Server' and !gone": true,
	}
	for expr, want := range cases {
		c, err := parseCondition(expr)
		if err != nil {
			t.Fatalf("%s: %v", expr, err)
		}
		if got := c.eval(row); got != want {
			t.Errorf("%s = %v, want %v", expr, got, want)
		}
	}
	if _, err := parseCondition("kind =~ '('"); err == nil {
		t.Error("bad regular expression accepted")
	}
}

func TestMappingApply(t *testing.T) {
	m, err := ParseMapping(`
items:
  - type: application
    when: "Status != 'Retired'"
    key: "{App ID}"
    match: [appCode, name]
    fields:
      name: "{Application}"
      appCode: "{App ID}"
      lastPatched: "{Last patched|date}"
      users: "{Users|number}"
      hosting: SaaS
    relations:
      - type: used_by
        toType: organisation
        toKey: "{Departments}"
        split: ";"
  - type: organisation
    key: "{Owner}"
    when: Owner
    fields: {name: "{Owner}"}
`)
	if err != nil {
		t.Fatal(err)
	}
	items, err := m.Apply(map[string]any{"App ID": "A1", "Application": "Payroll", "Last patched": "05/11/2026",
		"Users": "120", "Departments": "Finance; HR", "Owner": "Finance", "Status": "Live"})
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 2 {
		t.Fatalf("want 2 items, got %d", len(items))
	}
	app := items[0]
	if app.Key != "A1" || app.Data["name"] != "Payroll" || app.Data["lastPatched"] != "2026-11-05" || app.Data["users"] != 120.0 || app.Data["hosting"] != "SaaS" {
		t.Fatalf("app = %+v", app)
	}
	if len(app.Match) != 2 || app.Match[0] != (Match{Field: "appCode", Value: "A1"}) {
		t.Fatalf("match = %+v", app.Match)
	}
	if len(app.Relations) != 2 || app.Relations[1].ToKey != "HR" {
		t.Fatalf("relations = %+v", app.Relations)
	}
	retired, _ := m.Apply(map[string]any{"App ID": "A2", "Application": "Old", "Status": "Retired"})
	if len(retired) != 0 {
		t.Fatalf("when condition ignored: %+v", retired)
	}
	noKey, _ := m.Apply(map[string]any{"Application": "No key"})
	if len(noKey) != 0 {
		t.Fatal("rows without a key must be skipped")
	}
	if got := m.Types(); !reflect.DeepEqual(got, []string{"application", "organisation"}) {
		t.Fatalf("types = %v", got)
	}

	for _, bad := range []string{"", "items: []", "items: [{type: x}]", "items: [{type: x, key: '{id}', fields: {os: '{os}'}}]", "{{"} {
		if _, err := ParseMapping(bad); err == nil {
			t.Errorf("accepted bad mapping %q", bad)
		}
	}
}

func TestFieldName(t *testing.T) {
	for in, want := range map[string]string{"Operating System": "operatingSystem", "IP address": "ipAddress", "2nd owner": "f2ndOwner", "name": "name"} {
		if got := FieldName(in); got != want {
			t.Errorf("%q = %q, want %q", in, got, want)
		}
	}
}

func TestValidate(t *testing.T) {
	m := Manifest{Fields: []Field{
		{Key: "url", Label: "URL", Type: "url", Required: true},
		{Key: "mode", Label: "Mode", Type: "select", Options: []string{"a", "b"}, Default: "a"},
		{Key: "token", Label: "Token", Type: "secret", Required: true, ShowIf: "mode=b"},
	}}
	cfg := Config{Values: map[string]any{"url": "https://x"}}
	if err := Validate(m, &cfg); err != nil || cfg.String("mode") != "a" {
		t.Fatalf("defaults: %v %v", err, cfg.Values)
	}
	cfg = Config{Values: map[string]any{"url": "https://x", "mode": "b"}}
	if err := Validate(m, &cfg); err == nil {
		t.Fatal("missing shown secret accepted")
	}
	cfg = Config{Values: map[string]any{"url": "https://x", "mode": "c"}}
	if err := Validate(m, &cfg); err == nil {
		t.Fatal("bad option accepted")
	}
	if got := (Config{Values: map[string]any{"l": "a, b\nc"}}).List("l"); !reflect.DeepEqual(got, []string{"a", "b", "c"}) {
		t.Fatalf("list = %v", got)
	}
}

func TestMapFilter(t *testing.T) {
	m, err := ParseMapping(`items:
  - type: application
    key: "{id}"
    fields:
      name: "{id}"
      criticality: "{crit|map:1 - most critical=C1 Business critical;2 - somewhat critical=C2 Important|default:C3 Supporting}"`)
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{"1 - most critical": "C1 Business critical", " 2 - Somewhat Critical ": "C2 Important", "4 - not critical": "C3 Supporting"} {
		items, err := m.Apply(map[string]any{"id": "x", "crit": in})
		if err != nil || len(items) != 1 || items[0].Data["criticality"] != want {
			t.Fatalf("%q: %v %v", in, items, err)
		}
	}
}
