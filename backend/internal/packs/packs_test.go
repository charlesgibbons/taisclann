package packs

import (
	"strings"
	"testing"
	"time"
)

func TestBuiltInPacks(t *testing.T) {
	all, err := All()
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]*Pack{}
	for _, p := range all {
		keys[p.Key] = p
		if len(p.Records) < 20 || len(p.Relations()) < 20 {
			t.Errorf("%s: only %d records and %d relations", p.Key, len(p.Records), len(p.Relations()))
		}
		if p.Summary == "" || p.Description == "" || p.Sector == "" {
			t.Errorf("%s: needs a summary, description and sector", p.Key)
		}
		for _, r := range p.Records {
			for k, v := range r.Data {
				if v == nil {
					t.Errorf("%s: %s.%s is empty: a comma or colon in an unquoted value?", p.Key, r.Ref, k)
				}
			}
		}
	}
	acute := keys["example-acute-trust"]
	if acute == nil || keys["example-pet-shop"] == nil {
		t.Fatalf("missing a built-in pack: %v", keys)
	}
	c := acute.Counts()
	if c["organisation"] < 30 || c["application"] < 20 || c["server"] < 20 {
		t.Errorf("acute trust counts: %v", c)
	}
	// Discovered department names land on the right part of the tree.
	found := map[string]string{}
	for _, r := range acute.Records {
		if names, ok := r.Data["departmentNames"].([]any); ok {
			for _, d := range names {
				found[d.(string)] = r.Data["name"].(string)
			}
		}
	}
	for _, d := range []string{"Clinical Services", "Digital Services", "Finance", "HR", "Estates", "Pharmacy"} {
		if found[d] == "" {
			t.Errorf("no organisation claims the lab's department %q", d)
		}
	}
}

func TestCheck(t *testing.T) {
	base := "key: t1\nname: T\nversion: 1\nkind: demo\nrecords:\n"
	for _, c := range []struct{ yaml, want string }{
		{base + "  - {ref: a, type: nonsense, name: A}\n", "unknown type"},
		{base + "  - {ref: a, type: server, name: A, links: {runs_on: [b]}}\n", "not in the pack"},
		{base + "  - {ref: a, type: server, name: A, links: {flies_to: [a]}}\n", "unknown relation type"},
		{base + "  - {ref: a, type: server, name: A}\n  - {ref: a, type: server, name: B}\n", "used twice"},
		{base + "  - {ref: a, type: server, name: A}\n  - {ref: b, type: server, name: a}\n", "two server records"},
		{base + "  - {ref: a, type: organisation, name: A, parent: b}\n  - {ref: b, type: organisation, name: B, parent: a}\n", "loop"},
		{base + "  - {ref: a, type: server, name: A, supportEnd: \"@today+2w\"}\n", "not a date"},
		{base + "  - {ref: a, type: server, name: Big, Old}\n", "has no value"},
		{"key: t1\nname: T\nversion: 1\nkind: demo\norganisationLevels: [One]\nrecords:\n  - {ref: a, type: organisation, name: A, level: Two}\n", "not one of the pack's levels"},
		{"key: T1\nname: T\nversion: 1\nkind: demo\n", "lowercase"},
		{"key: t1\nname: T\nversion: 1\nkind: other\n", "demo or baseline"},
	} {
		_, err := Parse([]byte(c.yaml))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("want an error with %q, got %v for\n%s", c.want, err, c.yaml)
		}
	}
}

func TestResolveDates(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	got := Resolve(map[string]any{"a": "@today", "b": "@today-2y+3m", "c": "@today+45d", "d": "2027-01-12", "e": []any{"@today-1m"}, "n": 4.0}, now)
	want := map[string]any{"a": "2026-12-25", "b": "2025-03-25", "c": "2027-02-08", "d": "2027-01-12"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %v, want %v", k, got[k], v)
		}
	}
	if got["e"].([]any)[0] != "2026-11-25" || got["n"] != 4.0 {
		t.Errorf("lists and numbers: %v", got)
	}
}

func TestPackFields(t *testing.T) {
	p, err := Get("example-acute-trust")
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, f := range p.Fields["application"] {
		if f.Key == "clinicalSafetyCase" {
			found = len(f.Options) == 4 && f.Type == "select" && f.Group == "Clinical safety"
		}
		if f.Key == "informationAssetOwner" && (!f.Recommended || f.Help == "") {
			t.Errorf("recommended or help lost: %+v", f)
		}
	}
	if !found {
		t.Errorf("clinicalSafetyCase field not read: %+v", p.Fields["application"])
	}
}
