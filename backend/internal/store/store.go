// Package store is Taisclann's schemaless document store.
//
// Every record is a JSON document that belongs to a collection. The store does
// not enforce a schema: the metamodel (fact sheet types) only drives the user
// interface and the completeness score. Collections whose names start with an
// underscore are reserved for the system (users, roles, sessions, audit).
package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"
	"time"
)

// Doc is one stored document.
type Doc struct {
	ID         string         `json:"id"`
	Collection string         `json:"collection"`
	Data       map[string]any `json:"data"`
	Version    int            `json:"version"`
	CreatedAt  time.Time      `json:"createdAt"`
	UpdatedAt  time.Time      `json:"updatedAt"`
	CreatedBy  string         `json:"createdBy"`
	UpdatedBy  string         `json:"updatedBy"`
}

// ListOptions narrows a List call.
type ListOptions struct {
	// Query is a case-insensitive substring searched across the whole document.
	Query string
	// Filter matches top-level fields exactly (string comparison).
	Filter map[string]string
	Limit  int
	Offset int
	// Sort is a top-level field name; prefix with "-" for descending.
	// Empty means most recently updated first.
	Sort string
}

// Store is implemented by the DuckDB store and the in-memory test store.
type Store interface {
	Get(ctx context.Context, collection, id string) (Doc, error)
	List(ctx context.Context, collection string, opts ListOptions) ([]Doc, int, error)
	Create(ctx context.Context, collection string, id string, data map[string]any, actor string) (Doc, error)
	// Update replaces the document's data. If expectedVersion > 0 and does not
	// match the stored version, ErrConflict is returned.
	Update(ctx context.Context, collection, id string, data map[string]any, expectedVersion int, actor string) (Doc, error)
	Delete(ctx context.Context, collection, id string) error
	Collections(ctx context.Context) (map[string]int, error)
	Close() error
	// Info describes the backing store for the settings page.
	Info() Info
}

// Info describes the store for diagnostics. It never contains key material.
type Info struct {
	Engine           string `json:"engine"`
	EngineVersion    string `json:"engineVersion"`
	EncryptedAtRest  bool   `json:"encryptedAtRest"`
	EncryptionCipher string `json:"encryptionCipher,omitempty"`
	Path             string `json:"path,omitempty"`
	PersistsToDisk   bool   `json:"persistsToDisk"`
}

var (
	ErrNotFound      = errors.New("document not found")
	ErrConflict      = errors.New("document was changed by someone else; reload and try again")
	ErrExists        = errors.New("document already exists")
	ErrBadCollection = errors.New("invalid collection name")
	ErrBadField      = errors.New("invalid field name")
)

var (
	collectionRe = regexp.MustCompile(`^_?[a-z][a-z0-9_]{0,62}$`)
	fieldRe      = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)
)

// ValidCollection reports whether name is an acceptable collection name.
func ValidCollection(name string) bool { return collectionRe.MatchString(name) }

// IsSystemCollection reports whether the collection is reserved for the system.
func IsSystemCollection(name string) bool { return strings.HasPrefix(name, "_") }

// ValidField reports whether name is an acceptable top-level field for filtering or sorting.
func ValidField(name string) bool { return fieldRe.MatchString(name) }

// NewID returns a random RFC 4122 version 4 UUID.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// ListAll pages through a collection and returns every matching document.
func ListAll(ctx context.Context, s Store, collection string, opts ListOptions) ([]Doc, error) {
	const page = 1000
	var out []Doc
	opts.Limit = page
	opts.Offset = 0
	for {
		docs, total, err := s.List(ctx, collection, opts)
		if err != nil {
			return nil, err
		}
		out = append(out, docs...)
		opts.Offset += len(docs)
		if len(docs) == 0 || opts.Offset >= total {
			return out, nil
		}
	}
}

// FindOne returns the first document whose field equals value.
func FindOne(ctx context.Context, s Store, collection, field, value string) (Doc, error) {
	docs, _, err := s.List(ctx, collection, ListOptions{Filter: map[string]string{field: value}, Limit: 1})
	if err != nil {
		return Doc{}, err
	}
	if len(docs) == 0 {
		return Doc{}, ErrNotFound
	}
	return docs[0], nil
}
