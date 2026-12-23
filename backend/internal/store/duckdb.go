//go:build !nodb

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	_ "github.com/duckdb/duckdb-go/v2" // registers the "duckdb" database/sql driver
)

// DuckDB stores documents in a single encrypted DuckDB database file.
//
// DuckDB's database encryption (AES-256-GCM, available since DuckDB 1.4)
// covers the main database file, its write-ahead log and temporary files.
// The key is held only in process memory; it is never written to disk or logged.
type DuckDB struct {
	db      *sql.DB
	path    string
	version string
}

const table = "tc.main.documents"

// keyRe limits key characters so the key can be inlined in ATTACH safely
// (ATTACH options cannot be bound as parameters).
var keyRe = regexp.MustCompile(`^[A-Za-z0-9+/=_-]{32,256}$`)

// ExtensionDir is where the container image installs DuckDB extensions at
// build time. It sits outside the data volume.
const ExtensionDir = "/opt/taisclann/duckdb-extensions"

// InstallExtensions downloads the DuckDB extensions Taisclann needs into dir.
// It is run once while building the container image, never at runtime.
func InstallExtensions(ctx context.Context, dir string) error {
	db, err := sql.Open("duckdb", "")
	if err != nil {
		return err
	}
	defer db.Close()
	if strings.ContainsAny(dir, "'\x00") {
		return errors.New("extension directory must not contain quotes")
	}
	for _, stmt := range []string{
		fmt.Sprintf("SET extension_directory = '%s'", dir),
		"INSTALL httpfs",
		"LOAD httpfs",
	} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("%s: %w", stmt, err)
		}
	}
	return nil
}

// OpenDuckDB opens (or creates) the encrypted database at path.
// extDir is the DuckDB extension directory (see ExtensionDir).
func OpenDuckDB(ctx context.Context, path, key, extDir string) (*DuckDB, error) {
	if !keyRe.MatchString(key) {
		return nil, errors.New("database encryption key must be 32-256 characters of base64 or hex; generate one with `taisclann gen-key`")
	}
	if strings.ContainsAny(path, "'\x00") {
		return nil, errors.New("database path must not contain quotes")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}

	// An in-memory catalogue is opened first; the real database is attached
	// with its key, so it is never opened unencrypted.
	db, err := sql.Open("duckdb", "")
	if err != nil {
		return nil, err
	}

	// DuckDB only writes encrypted databases with a secure random number
	// generator, which comes from OpenSSL in the httpfs extension. Without it,
	// DuckDB refuses to write. The container image installs httpfs at build
	// time, so nothing is downloaded at runtime. We never fall back to DuckDB's
	// "force_mbedtls_unsafe" mode.
	if extDir != "" {
		if strings.ContainsAny(extDir, "'\x00") {
			_ = db.Close()
			return nil, errors.New("extension directory must not contain quotes")
		}
		if _, err := db.ExecContext(ctx, fmt.Sprintf("SET extension_directory = '%s'", extDir)); err != nil {
			_ = db.Close()
			return nil, err
		}
	}
	if _, err := db.ExecContext(ctx, "LOAD httpfs"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("loading DuckDB httpfs extension (needed to write encrypted data securely; run `taisclann install-extensions` or use the container image): %w", err)
	}
	slog.Info("DuckDB httpfs extension loaded for OpenSSL-backed encryption")

	attach := fmt.Sprintf("ATTACH '%s' AS tc (ENCRYPTION_KEY '%s', ENCRYPTION_CIPHER 'GCM')", abs, key)
	if _, err := db.ExecContext(ctx, attach); err != nil {
		_ = db.Close()
		// Never echo the statement: it contains the key.
		msg := err.Error()
		msg = strings.ReplaceAll(msg, key, "[redacted]")
		return nil, fmt.Errorf("opening encrypted database: %s", msg)
	}

	// Defence in depth: the application never runs user-supplied SQL, but stop
	// DuckDB from fetching or auto-loading extensions at runtime anyway.
	for _, stmt := range []string{
		"SET autoinstall_known_extensions = false",
		"SET autoload_known_extensions = false",
	} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			slog.Warn("could not apply DuckDB hardening setting", "stmt", stmt, "err", err)
		}
	}

	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS `+table+` (
		collection VARCHAR NOT NULL,
		id         VARCHAR NOT NULL,
		data       JSON NOT NULL,
		version    INTEGER NOT NULL,
		created_at TIMESTAMP NOT NULL,
		updated_at TIMESTAMP NOT NULL,
		created_by VARCHAR,
		updated_by VARCHAR,
		PRIMARY KEY (collection, id)
	)`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("creating documents table: %w", err)
	}

	var version string
	_ = db.QueryRowContext(ctx, "SELECT version()").Scan(&version)
	return &DuckDB{db: db, path: abs, version: version}, nil
}

func (s *DuckDB) Info() Info {
	return Info{Engine: "duckdb", EngineVersion: s.version, EncryptedAtRest: true,
		EncryptionCipher: "AES-256-GCM", Path: s.path, PersistsToDisk: true}
}

func (s *DuckDB) Close() error {
	_, _ = s.db.Exec("CHECKPOINT tc")
	return s.db.Close()
}

const selectCols = `id, CAST(data AS VARCHAR), version, created_at, updated_at, coalesce(created_by, ''), coalesce(updated_by, '')`

type scanner interface{ Scan(dest ...any) error }

func scanDoc(sc scanner, collection string, extra ...any) (Doc, error) {
	var d Doc
	var raw string
	dest := append([]any{&d.ID, &raw, &d.Version, &d.CreatedAt, &d.UpdatedAt, &d.CreatedBy, &d.UpdatedBy}, extra...)
	if err := sc.Scan(dest...); err != nil {
		return Doc{}, err
	}
	d.Collection = collection
	d.Data = map[string]any{}
	if err := json.Unmarshal([]byte(raw), &d.Data); err != nil {
		return Doc{}, fmt.Errorf("decoding document %s/%s: %w", collection, d.ID, err)
	}
	d.CreatedAt = d.CreatedAt.UTC()
	d.UpdatedAt = d.UpdatedAt.UTC()
	return d, nil
}

func (s *DuckDB) Get(ctx context.Context, collection, id string) (Doc, error) {
	if !ValidCollection(collection) {
		return Doc{}, ErrBadCollection
	}
	row := s.db.QueryRowContext(ctx, `SELECT `+selectCols+` FROM `+table+` WHERE collection = ? AND id = ?`, collection, id)
	d, err := scanDoc(row, collection)
	if errors.Is(err, sql.ErrNoRows) {
		return Doc{}, ErrNotFound
	}
	return d, err
}

func (s *DuckDB) List(ctx context.Context, collection string, opts ListOptions) ([]Doc, int, error) {
	if !ValidCollection(collection) {
		return nil, 0, ErrBadCollection
	}
	where := []string{"collection = ?"}
	args := []any{collection}
	for f, v := range opts.Filter {
		if !ValidField(f) {
			return nil, 0, ErrBadField
		}
		where = append(where, "json_extract_string(data, ?) = ?")
		args = append(args, "$."+f, v)
	}
	if q := strings.ToLower(strings.TrimSpace(opts.Query)); q != "" {
		where = append(where, "contains(lower(CAST(data AS VARCHAR)), ?)")
		args = append(args, q)
	}

	order := "updated_at DESC"
	if opts.Sort != "" {
		field := strings.TrimPrefix(opts.Sort, "-")
		if !ValidField(field) {
			return nil, 0, ErrBadField
		}
		dir := "ASC"
		if strings.HasPrefix(opts.Sort, "-") {
			dir = "DESC"
		}
		// The field name is validated above, so it is safe to inline the path.
		order = fmt.Sprintf("lower(json_extract_string(data, '$.%s')) %s NULLS LAST, id", field, dir)
	}
	limit := opts.Limit
	if limit <= 0 || limit > 5000 {
		limit = 5000
	}
	query := `SELECT ` + selectCols + `, count(*) OVER () FROM ` + table +
		` WHERE ` + strings.Join(where, " AND ") + ` ORDER BY ` + order + ` LIMIT ? OFFSET ?`
	args = append(args, limit, max(opts.Offset, 0))

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []Doc
	total := 0
	for rows.Next() {
		var t int64
		d, err := scanDoc(rows, collection, &t)
		if err != nil {
			return nil, 0, err
		}
		total = int(t)
		out = append(out, d)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if len(out) == 0 && opts.Offset > 0 {
		// Past the end: still report the real total.
		args = args[:len(args)-2]
		cq := `SELECT count(*) FROM ` + table + ` WHERE ` + strings.Join(where, " AND ")
		_ = s.db.QueryRowContext(ctx, cq, args...).Scan(&total)
	}
	return out, total, nil
}

func (s *DuckDB) Create(ctx context.Context, collection, id string, data map[string]any, actor string) (Doc, error) {
	if !ValidCollection(collection) {
		return Doc{}, ErrBadCollection
	}
	if id == "" {
		id = NewID()
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return Doc{}, err
	}
	now := time.Now().UTC()
	_, err = s.db.ExecContext(ctx, `INSERT INTO `+table+
		` (collection, id, data, version, created_at, updated_at, created_by, updated_by)
		 VALUES (?, ?, CAST(? AS JSON), 1, ?, ?, ?, ?)`,
		collection, id, string(raw), now, now, actor, actor)
	if err != nil {
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "duplicate key") || strings.Contains(msg, "constraint") {
			return Doc{}, ErrExists
		}
		return Doc{}, err
	}
	return s.Get(ctx, collection, id)
}

func (s *DuckDB) Update(ctx context.Context, collection, id string, data map[string]any, expectedVersion int, actor string) (Doc, error) {
	if !ValidCollection(collection) {
		return Doc{}, ErrBadCollection
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return Doc{}, err
	}
	var newVersion int
	err = s.db.QueryRowContext(ctx, `UPDATE `+table+`
		SET data = CAST(? AS JSON), version = version + 1, updated_at = ?, updated_by = ?
		WHERE collection = ? AND id = ? AND (? = 0 OR version = ?)
		RETURNING version`,
		string(raw), time.Now().UTC(), actor, collection, id, expectedVersion, expectedVersion).Scan(&newVersion)
	if errors.Is(err, sql.ErrNoRows) {
		if _, gerr := s.Get(ctx, collection, id); errors.Is(gerr, ErrNotFound) {
			return Doc{}, ErrNotFound
		}
		return Doc{}, ErrConflict
	}
	if err != nil {
		return Doc{}, err
	}
	return s.Get(ctx, collection, id)
}

func (s *DuckDB) Delete(ctx context.Context, collection, id string) error {
	if !ValidCollection(collection) {
		return ErrBadCollection
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM `+table+` WHERE collection = ? AND id = ?`, collection, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *DuckDB) Collections(ctx context.Context) (map[string]int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT collection, count(*) FROM `+table+` GROUP BY collection`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var c string
		var n int64
		if err := rows.Scan(&c, &n); err != nil {
			return nil, err
		}
		out[c] = int(n)
	}
	return out, rows.Err()
}
