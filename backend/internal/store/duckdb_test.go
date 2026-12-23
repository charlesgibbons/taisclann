//go:build !nodb

package store

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

// TestDuckDBStore runs the store contract against a real encrypted DuckDB
// file, then checks the file holds no plaintext and refuses a wrong key.
// It needs the httpfs extension: set TAISCLANN_DUCKDB_EXTENSION_DIR to a
// directory prepared with `taisclann install-extensions` (the container build
// does this), or leave it unset to download into a temporary directory.
func TestDuckDBStore(t *testing.T) {
	ctx := context.Background()
	ext := os.Getenv("TAISCLANN_DUCKDB_EXTENSION_DIR")
	if ext == "" {
		ext = t.TempDir()
		if err := InstallExtensions(ctx, ext); err != nil {
			t.Skipf("cannot install DuckDB extensions (offline?): %v", err)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "test.duckdb")
	key := "test-key-0123456789abcdefghijklmnopqrstuv"

	s, err := OpenDuckDB(ctx, path, key, ext)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Info().EncryptedAtRest {
		t.Fatal("not reported as encrypted")
	}
	contract(t, s)
	_, _ = s.Create(ctx, "secret", "", map[string]any{"name": "PLAINTEXT-CANARY-VALUE"}, "u")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	for _, f := range []string{path, path + ".wal"} {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if bytes.Contains(b, []byte("PLAINTEXT-CANARY-VALUE")) || bytes.Contains(b, []byte("Payroll")) {
			t.Fatalf("%s contains plaintext", f)
		}
	}

	if _, err := OpenDuckDB(ctx, path, "wrong-key-0123456789abcdefghijklmnopqrs", ext); err == nil {
		t.Fatal("opened with the wrong key")
	}
	if _, err := OpenDuckDB(ctx, path, "short", ext); err == nil {
		t.Fatal("accepted a short key")
	}
	if _, err := OpenDuckDB(ctx, path, "bad'key-0123456789abcdefghijklmnopqrstuv", ext); err == nil {
		t.Fatal("accepted a key with a quote")
	}

	s2, err := OpenDuckDB(ctx, path, key, ext)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s2.Close()
	docs, total, err := s2.List(ctx, "secret", ListOptions{})
	if err != nil || total != 1 || docs[0].Data["name"] != "PLAINTEXT-CANARY-VALUE" {
		t.Fatalf("data did not persist: %v %d", err, total)
	}
}
