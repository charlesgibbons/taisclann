//go:build !nodb

package store

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func extDir(t *testing.T) string {
	ext := os.Getenv("TAISCLANN_DUCKDB_EXTENSION_DIR")
	if ext == "" {
		ext = t.TempDir()
		if err := InstallExtensions(context.Background(), ext); err != nil {
			t.Skipf("cannot install DuckDB extensions (offline?): %v", err)
		}
	}
	return ext
}

// TestCopyAndRotate copies a live database under a new key, checks the copy
// opens only with that key and holds every document, and that a new DuckDB
// version backs the file up before opening it.
func TestCopyAndRotate(t *testing.T) {
	ctx := context.Background()
	ext := extDir(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "taisclann.duckdb")
	oldKey := "old-key-0123456789abcdefghijklmnopqrstuv"
	newKey := "new-key-0123456789abcdefghijklmnopqrstuv"
	s, err := OpenDuckDB(ctx, path, oldKey, ext)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		if _, err := s.Create(ctx, "server", "", map[string]any{"name": "srv", "n": float64(i)}, "t"); err != nil {
			t.Fatal(err)
		}
	}
	_, _ = s.Create(ctx, "application", "", map[string]any{"name": "PACS"}, "t")
	cp := filepath.Join(dir, "copy.duckdb")
	if err := s.CopyTo(ctx, cp, newKey); err != nil {
		t.Fatal(err)
	}
	if err := s.CopyTo(ctx, cp, newKey); err == nil {
		t.Fatal("overwrote an existing copy")
	}
	counts, err := VerifyDuckDB(ctx, cp, newKey, ext)
	if err != nil {
		t.Fatal(err)
	}
	if counts["server"] != 50 || counts["application"] != 1 {
		t.Fatalf("copy counts %v", counts)
	}
	if _, err := VerifyDuckDB(ctx, cp, oldKey, ext); err == nil {
		t.Fatal("the copy opened with the old key")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	// Pretend the file was last opened by another DuckDB version.
	if err := os.WriteFile(path+".engine", []byte("v1.5.6\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err = OpenDuckDB(ctx, path, oldKey, ext)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ents, _ := os.ReadDir(dir)
	var backups int
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "taisclann.duckdb.before-") && !strings.HasSuffix(e.Name(), ".wal") {
			backups++
		}
	}
	if backups != 1 {
		t.Fatalf("backups before a version change: %d", backups)
	}
	if n, _ := s.Collections(ctx); n["server"] != 50 {
		t.Fatal(n)
	}
}
