package store

import (
	"context"
	"errors"
	"testing"
)

// contract runs the same behavioural checks against any Store.
func contract(t *testing.T, s Store) {
	ctx := context.Background()
	a, err := s.Create(ctx, "application", "", map[string]any{"name": "Payroll", "criticality": "C1", "users": 250.0, "ok": true, "tags": []any{"hr"}}, "u1")
	if err != nil {
		t.Fatal(err)
	}
	if a.Version != 1 || a.CreatedBy != "u1" {
		t.Fatalf("create: %+v", a)
	}
	if _, err := s.Create(ctx, "application", a.ID, map[string]any{"name": "dup"}, "u1"); !errors.Is(err, ErrExists) {
		t.Fatalf("duplicate id: %v", err)
	}
	_, _ = s.Create(ctx, "application", "", map[string]any{"name": "alpha", "criticality": "C2"}, "u1")
	_, _ = s.Create(ctx, "server", "", map[string]any{"name": "srv1"}, "u1")

	got, err := s.Get(ctx, "application", a.ID)
	if err != nil || got.Data["name"] != "Payroll" {
		t.Fatalf("get: %v %+v", err, got)
	}
	if _, err := s.Get(ctx, "application", "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}

	for _, tc := range []struct {
		opts ListOptions
		want int
	}{
		{ListOptions{}, 2},
		{ListOptions{Filter: map[string]string{"criticality": "C1"}}, 1},
		{ListOptions{Filter: map[string]string{"users": "250"}}, 1},
		{ListOptions{Filter: map[string]string{"ok": "true"}}, 1},
		{ListOptions{Query: "PAYROLL"}, 1},
		{ListOptions{Query: "nothing-matches"}, 0},
	} {
		docs, total, err := s.List(ctx, "application", tc.opts)
		if err != nil || total != tc.want || len(docs) != tc.want {
			t.Fatalf("list %+v: got %d/%d err %v", tc.opts, len(docs), total, err)
		}
	}
	docs, _, _ := s.List(ctx, "application", ListOptions{Sort: "name"})
	if docs[0].Data["name"] != "alpha" {
		t.Fatalf("sort asc: %v", docs[0].Data["name"])
	}
	docs, _, _ = s.List(ctx, "application", ListOptions{Sort: "-name"})
	if docs[0].Data["name"] != "Payroll" {
		t.Fatalf("sort desc: %v", docs[0].Data["name"])
	}
	docs, total, _ := s.List(ctx, "application", ListOptions{Limit: 1, Offset: 1, Sort: "name"})
	if len(docs) != 1 || total != 2 {
		t.Fatalf("paging: %d %d", len(docs), total)
	}
	if _, _, err := s.List(ctx, "application", ListOptions{Filter: map[string]string{"x') OR 1=1 --": "a"}}); !errors.Is(err, ErrBadField) {
		t.Fatalf("injection in field name not refused: %v", err)
	}
	if _, _, err := s.List(ctx, "application; DROP TABLE x", ListOptions{}); !errors.Is(err, ErrBadCollection) {
		t.Fatalf("bad collection not refused: %v", err)
	}
	// Values are bound parameters, so quotes are harmless.
	if _, _, err := s.List(ctx, "application", ListOptions{Query: "'; DROP TABLE documents; --"}); err != nil {
		t.Fatalf("quoted query: %v", err)
	}

	u, err := s.Update(ctx, "application", a.ID, map[string]any{"name": "Payroll 2"}, 1, "u2")
	if err != nil || u.Version != 2 || u.UpdatedBy != "u2" {
		t.Fatalf("update: %v %+v", err, u)
	}
	if _, err := s.Update(ctx, "application", a.ID, map[string]any{"name": "stale"}, 1, "u2"); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale update: %v", err)
	}
	if _, err := s.Update(ctx, "application", "missing", map[string]any{"name": "x"}, 0, "u2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("update missing: %v", err)
	}
	colls, err := s.Collections(ctx)
	if err != nil || colls["application"] != 2 || colls["server"] != 1 {
		t.Fatalf("collections: %v %v", colls, err)
	}
	if err := s.Delete(ctx, "application", a.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, "application", a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("double delete: %v", err)
	}
}

func TestMemoryStore(t *testing.T) { contract(t, NewMemory()) }
