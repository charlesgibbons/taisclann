package store

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestFieldEncryption(t *testing.T) {
	ctx := context.Background()
	inner := NewMemory()
	sens := func(c string) map[string]bool {
		if c == "application" {
			return map[string]bool{"contractValue": true, "notes": true}
		}
		return nil
	}
	key, err := FieldKeyFrom("a-field-key-0123456789abcdefghijklmnop")
	if err != nil {
		t.Fatal(err)
	}
	s, err := WithFieldEncryption(inner, key, sens)
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.Create(ctx, "application", "", map[string]any{"name": "PACS", "contractValue": 125000.0, "notes": "Break clause in 2028", "vendor": "Example"}, "t")
	if err != nil {
		t.Fatal(err)
	}
	if d.Data["contractValue"] != 125000.0 || d.Data["notes"] != "Break clause in 2028" {
		t.Fatalf("plain values back: %v", d.Data)
	}
	raw, _ := inner.Get(ctx, "application", d.ID)
	b, _ := json.Marshal(raw.Data)
	if strings.Contains(string(b), "Break clause") || strings.Contains(string(b), "125000") || !strings.Contains(string(b), FieldPrefix) {
		t.Fatalf("stored in the clear: %s", b)
	}
	if raw.Data["vendor"] != "Example" {
		t.Fatal("an ordinary field was encrypted")
	}
	// A value moved to another record does not open there.
	other, _ := s.Create(ctx, "application", "", map[string]any{"name": "RIS"}, "t")
	o, _ := inner.Get(ctx, "application", other.ID)
	o.Data["notes"] = raw.Data["notes"]
	_, _ = inner.Update(ctx, "application", other.ID, o.Data, 0, "t")
	if got, _ := s.Get(ctx, "application", other.ID); got.Data["notes"] != Restricted {
		t.Fatalf("a moved value opened: %v", got.Data["notes"])
	}
	// Update keeps them encrypted; list decrypts.
	d.Data["notes"] = "Renewed"
	if _, err := s.Update(ctx, "application", d.ID, d.Data, 0, "t"); err != nil {
		t.Fatal(err)
	}
	list, _, _ := s.List(ctx, "application", ListOptions{})
	found := false
	for _, x := range list {
		if x.ID == d.ID && x.Data["notes"] == "Renewed" {
			found = true
		}
	}
	if !found {
		t.Fatal("list did not decrypt")
	}
	// Another key opens nothing.
	k2, _ := FieldKeyFrom("another-field-key-0123456789abcdefghijk")
	s2, _ := WithFieldEncryption(inner, k2, sens)
	if got, _ := s2.Get(ctx, "application", d.ID); got.Data["notes"] != Restricted {
		t.Fatal("opened with another key")
	}

	// Masked: hidden for people without permission, and kept on save.
	m := Masked(s, sens)
	got, _ := m.Get(ctx, "application", d.ID)
	if got.Data["notes"] != Restricted || got.Data["contractValue"] != Restricted || got.Data["vendor"] != "Example" {
		t.Fatalf("masked: %v", got.Data)
	}
	full, _ := s.Get(ctx, "application", d.ID)
	in := map[string]any{"name": "PACS", "notes": Restricted, "vendor": "New vendor"}
	KeepRestricted(in, full.Data)
	if in["notes"] != "Renewed" {
		t.Fatalf("KeepRestricted: %v", in)
	}
}
