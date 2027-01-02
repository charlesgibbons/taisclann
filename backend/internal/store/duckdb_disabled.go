//go:build nodb

package store

import (
	"context"
	"errors"
)

// ExtensionDir mirrors the DuckDB build's constant.
const ExtensionDir = "/opt/taisclann/duckdb-extensions"

// DuckDB is unavailable in builds made with the "nodb" tag (used for fast unit
// tests on machines without the DuckDB native library).
type DuckDB struct{ Memory }

var errNoDB = errors.New("this binary was built with the nodb tag; DuckDB storage is not available")

func OpenDuckDB(context.Context, string, string, string) (*DuckDB, error) { return nil, errNoDB }

func InstallExtensions(context.Context, string) error { return errNoDB }

func (*DuckDB) CopyTo(context.Context, string, string) error { return errNoDB }
func (*DuckDB) Path() string                                 { return "" }
func (*DuckDB) ExtensionDirectory() string                   { return "" }

func VerifyDuckDB(context.Context, string, string, string) (map[string]int, error) {
	return nil, errNoDB
}
