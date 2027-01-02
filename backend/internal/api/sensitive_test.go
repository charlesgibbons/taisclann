package api

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/config"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

func TestSensitiveFields(t *testing.T) {
	raw := store.NewMemory()
	cfg := config.Config{PublicURL: "https://example.test", SessionTTL: time.Hour, SessionIdle: time.Hour, StoreEngine: "memory",
		TLSMode: config.TLSSelfSigned, FieldKeyBytes: []byte("0123456789abcdef0123456789abcdef")}
	srv := New(cfg, raw)
	ts := httptest.NewTLSServer(srv.Handler())
	t.Cleanup(ts.Close)
	admin := setupAdmin(t, ts)

	// Mark a field of applications sensitive.
	mm := admin.json("GET", "/api/metamodel", nil, 200)
	var app map[string]any
	for _, x := range mm["types"].([]any) {
		if x.(map[string]any)["key"] == "application" {
			app = x.(map[string]any)
		}
	}
	app["fields"] = append(app["fields"].([]any), map[string]any{"key": "contractValue", "label": "Contract value", "type": "number", "sensitive": true})
	admin.json("PUT", "/api/metamodel/types/application", app, 200)

	d := admin.json("POST", "/api/fs/application", map[string]any{"data": map[string]any{"name": "PACS", "contractValue": 250000, "vendor": "Example Imaging"}}, 201)
	id := d["id"].(string)
	if d["data"].(map[string]any)["contractValue"] != 250000.0 {
		t.Fatalf("an administrator sees it: %v", d["data"])
	}
	// Stored encrypted.
	rd, _ := raw.Get(context.Background(), "application", id)
	if s, _ := rd.Data["contractValue"].(string); !strings.HasPrefix(s, store.FieldPrefix) {
		t.Fatalf("stored as %v", rd.Data["contractValue"])
	}

	// A viewer sees it masked everywhere, and cannot search by it.
	admin.json("POST", "/api/users", map[string]any{"email": "viewer@example.org", "displayName": "V", "roles": []string{"viewer"}, "password": "viewer passphrase 123"}, 201)
	v := newClient(t, ts)
	v.json("POST", "/api/auth/login", map[string]any{"email": "viewer@example.org", "password": "viewer passphrase 123"}, 200)
	v.refreshCSRF()
	got := v.json("GET", "/api/fs/application/"+id, nil, 200)["doc"].(map[string]any)["data"].(map[string]any)
	if got["contractValue"] != store.Restricted || got["vendor"] != "Example Imaging" {
		t.Fatalf("viewer sees %v", got)
	}
	_, list := v.do("GET", "/api/fs/application", nil)
	if strings.Contains(string(list), "250000") {
		t.Fatal("list shows the value")
	}
	// An editor without sensitive:read saving the form keeps the value.
	admin.json("POST", "/api/users", map[string]any{"email": "editor@example.org", "displayName": "E", "roles": []string{"editor"}, "password": "editor passphrase 123"}, 201)
	e := newClient(t, ts)
	e.json("POST", "/api/auth/login", map[string]any{"email": "editor@example.org", "password": "editor passphrase 123"}, 200)
	e.refreshCSRF()
	doc := e.json("GET", "/api/fs/application/"+id, nil, 200)["doc"].(map[string]any)
	data := doc["data"].(map[string]any)
	data["vendor"] = "New vendor"
	e.json("PUT", "/api/fs/application/"+id, map[string]any{"data": data, "version": doc["version"]}, 200)
	if a := admin.json("GET", "/api/fs/application/"+id, nil, 200)["doc"].(map[string]any)["data"].(map[string]any); a["contractValue"] != 250000.0 || a["vendor"] != "New vendor" {
		t.Fatalf("after the editor saved: %v", a)
	}
	code, body := e.do("GET", "/api/export/csv/application", nil)
	if code != 200 || strings.Contains(string(body), "250000") {
		t.Fatal("export shows the value")
	}
	if code, body := e.do("POST", "/api/ask/estate_query", map[string]any{"find": "application", "where": []any{map[string]any{"field": "contractValue", "op": "equals", "value": "250000"}}}); code == 200 {
		t.Fatalf("searched a sensitive field: %s", body)
	}

	// Unmarking decrypts in storage.
	app["fields"] = app["fields"].([]any)[:len(app["fields"].([]any))-1]
	app["fields"] = append(app["fields"].([]any), map[string]any{"key": "contractValue", "label": "Contract value", "type": "number"})
	admin.json("PUT", "/api/metamodel/types/application", app, 200)
	deadline := time.Now().Add(5 * time.Second)
	for {
		rd, _ = raw.Get(context.Background(), "application", id)
		if rd.Data["contractValue"] == 250000.0 {
			break
		}
		if time.Now().After(deadline) {
			b, _ := json.Marshal(rd.Data)
			t.Fatalf("still encrypted: %s", b)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestBackups(t *testing.T) {
	ext := os.Getenv("TAISCLANN_DUCKDB_EXTENSION_DIR")
	if ext == "" {
		t.Skip("set TAISCLANN_DUCKDB_EXTENSION_DIR to test backups against DuckDB")
	}
	ctx := context.Background()
	dir := t.TempDir()
	db, err := store.OpenDuckDB(ctx, filepath.Join(dir, "taisclann.duckdb"), "db-key-0123456789abcdefghijklmnopqrstuvw", ext)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	bk := filepath.Join(dir, "backups")
	cfg := config.Config{PublicURL: "https://example.test", SessionTTL: time.Hour, SessionIdle: time.Hour, TLSMode: config.TLSSelfSigned,
		BackupDir: bk, BackupKey: "backup-key-0123456789abcdefghijklmnopqrs", BackupEvery: 24 * time.Hour, BackupKeepDays: 7}
	srv := New(cfg, db)
	ts := httptest.NewTLSServer(srv.Handler())
	t.Cleanup(ts.Close)
	admin := setupAdmin(t, ts)
	info := admin.json("POST", "/api/backups", map[string]any{}, 201)
	if info["verified"] != true || info["documents"].(float64) < 5 {
		t.Fatalf("backup %v", info)
	}
	file := filepath.Join(bk, info["file"].(string))
	if _, err := store.VerifyDuckDB(ctx, file, "db-key-0123456789abcdefghijklmnopqrstuvw", ext); err == nil {
		t.Fatal("the backup opened with the database key")
	}
	if _, err := store.VerifyDuckDB(ctx, file, cfg.BackupKey, ext); err != nil {
		t.Fatal(err)
	}
	// An old backup goes; the newest stays.
	old := info
	old["file"], old["at"] = "taisclann-20200101-000000.duckdb", "2020-01-01T00:00:00Z"
	b, _ := json.Marshal(old)
	_ = os.WriteFile(filepath.Join(bk, "taisclann-20200101-000000.duckdb"), []byte("x"), 0o600)
	_ = os.WriteFile(filepath.Join(bk, "taisclann-20200101-000000.duckdb.json"), b, 0o600)
	time.Sleep(1100 * time.Millisecond)
	admin.json("POST", "/api/backups", map[string]any{}, 201)
	list := admin.json("GET", "/api/backups", nil, 200)
	if n := len(list["backups"].([]any)); n != 2 {
		t.Fatalf("backups kept: %d", n)
	}
	if _, err := os.Stat(filepath.Join(bk, "taisclann-20200101-000000.duckdb")); err == nil {
		t.Fatal("the old backup was kept")
	}
}
