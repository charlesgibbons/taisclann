package store

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Field-level encryption for especially sensitive attributes.
//
// The whole database is already encrypted with the database key. Attributes
// marked sensitive in the metamodel are encrypted again, value by value, with
// a field key of their own (AES-256-GCM, the document's collection, ID and
// field bound in as associated data, so a value cannot be moved to another
// record or field). So:
//
//   - a copy of the database opened with the database key alone does not
//     show them, when the field key is kept apart (TAISCLANN_FIELD_KEY_FILE);
//   - people and tokens without the sensitive:read permission see them
//     masked (Masked, below);
//   - searching and filtering cannot see into them, by design.

// FieldPrefix marks an encrypted value in storage.
const FieldPrefix = "enc:v1:"

// Restricted is what people without permission see in place of a value.
const Restricted = "[restricted]"

// SensitiveFunc names the sensitive fields of a collection (nil: none).
type SensitiveFunc func(collection string) map[string]bool

// FieldKeyFrom reads a field key given as base64 or hex text (32 bytes), or
// derives one from any other text of 32 characters or more.
func FieldKeyFrom(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if len(s) < 32 {
		return nil, errors.New("the field key must be at least 32 characters; make one with `taisclann gen-key`")
	}
	for _, dec := range []func(string) ([]byte, error){base64.RawURLEncoding.DecodeString, base64.StdEncoding.DecodeString} {
		if b, err := dec(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return hkdf.Key(sha256.New, []byte(s), nil, "taisclann field key v1", 32)
}

type fieldCrypt struct {
	Store
	aead      cipher.AEAD
	sensitive SensitiveFunc
}

// WithFieldEncryption wraps a store so that sensitive fields are encrypted
// on the way in and decrypted on the way out. Everything inside Taisclann sees
// plain values; only storage holds them encrypted.
func WithFieldEncryption(inner Store, key []byte, sensitive SensitiveFunc) (Store, error) {
	if len(key) != 32 {
		return nil, errors.New("the field key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &fieldCrypt{Store: inner, aead: aead, sensitive: sensitive}, nil
}

func aad(collection, id, field string) []byte {
	return []byte(collection + "\x00" + id + "\x00" + field)
}

func (f *fieldCrypt) seal(collection, id, field string, v any) (string, error) {
	plain, err := encodeValue(v)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, f.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := f.aead.Seal(nonce, nonce, plain, aad(collection, id, field))
	return FieldPrefix + base64.RawStdEncoding.EncodeToString(out), nil
}

func (f *fieldCrypt) open(collection, id, field, s string) (any, error) {
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimPrefix(s, FieldPrefix))
	if err != nil || len(b) < f.aead.NonceSize() {
		return nil, errors.New("damaged encrypted value")
	}
	plain, err := f.aead.Open(nil, b[:f.aead.NonceSize()], b[f.aead.NonceSize():], aad(collection, id, field))
	if err != nil {
		return nil, errors.New("encrypted value does not open with this field key")
	}
	return decodeValue(plain)
}

// encrypt seals the sensitive fields of data (a copy), which belongs to id.
func (f *fieldCrypt) encrypt(collection, id string, data map[string]any) (map[string]any, error) {
	sens := f.sensitive(collection)
	if len(sens) == 0 {
		return data, nil
	}
	out := make(map[string]any, len(data))
	for k, v := range data {
		if s, isStr := v.(string); sens[k] && v != nil && !(isStr && (s == "" || strings.HasPrefix(s, FieldPrefix))) {
			sealed, err := f.seal(collection, id, k, v)
			if err != nil {
				return nil, err
			}
			out[k] = sealed
			continue
		}
		out[k] = v
	}
	return out, nil
}

// decrypt opens every encrypted value in d, whether or not its field is still
// marked sensitive (a field can be unmarked), in place.
func (f *fieldCrypt) decrypt(d *Doc) {
	for k, v := range d.Data {
		if s, ok := v.(string); ok && strings.HasPrefix(s, FieldPrefix) {
			plain, err := f.open(d.Collection, d.ID, k, s)
			if err != nil {
				d.Data[k] = Restricted
				continue
			}
			d.Data[k] = plain
		}
	}
}

func (f *fieldCrypt) Get(ctx context.Context, collection, id string) (Doc, error) {
	d, err := f.Store.Get(ctx, collection, id)
	if err == nil {
		f.decrypt(&d)
	}
	return d, err
}

func (f *fieldCrypt) List(ctx context.Context, collection string, opts ListOptions) ([]Doc, int, error) {
	docs, n, err := f.Store.List(ctx, collection, opts)
	for i := range docs {
		f.decrypt(&docs[i])
	}
	return docs, n, err
}

func (f *fieldCrypt) Create(ctx context.Context, collection, id string, data map[string]any, actor string) (Doc, error) {
	sens := f.sensitive(collection)
	if len(sens) > 0 && id == "" {
		// The ID is bound into each value, so it is chosen here.
		id = NewID()
	}
	enc, err := f.encrypt(collection, id, data)
	if err != nil {
		return Doc{}, err
	}
	d, err := f.Store.Create(ctx, collection, id, enc, actor)
	if err == nil {
		f.decrypt(&d)
	}
	return d, err
}

func (f *fieldCrypt) Update(ctx context.Context, collection, id string, data map[string]any, expectedVersion int, actor string) (Doc, error) {
	enc, err := f.encrypt(collection, id, data)
	if err != nil {
		return Doc{}, err
	}
	d, err := f.Store.Update(ctx, collection, id, enc, expectedVersion, actor)
	if err == nil {
		f.decrypt(&d)
	}
	return d, err
}

// Unwrap gives the store underneath, for maintenance (backups, rotation).
func (f *fieldCrypt) Unwrap() Store { return f.Store }

// masked shows sensitive fields as Restricted, for people without permission.
type masked struct {
	Store
	sensitive SensitiveFunc
}

// Masked gives a read view of a store with sensitive fields hidden. Writes
// pass through unchanged: callers keep a stored value where an incoming one
// is Restricted (KeepRestricted).
func Masked(inner Store, sensitive SensitiveFunc) Store {
	return &masked{Store: inner, sensitive: sensitive}
}

func (m *masked) hide(d *Doc) {
	sens := m.sensitive(d.Collection)
	if len(sens) == 0 {
		return
	}
	// A copy, so the caller's document (perhaps from a cache) is untouched.
	out := make(map[string]any, len(d.Data))
	for k, v := range d.Data {
		if sens[k] && v != nil && v != "" {
			out[k] = Restricted
		} else {
			out[k] = v
		}
	}
	d.Data = out
}

func (m *masked) Get(ctx context.Context, collection, id string) (Doc, error) {
	d, err := m.Store.Get(ctx, collection, id)
	if err == nil {
		m.hide(&d)
	}
	return d, err
}

func (m *masked) List(ctx context.Context, collection string, opts ListOptions) ([]Doc, int, error) {
	docs, n, err := m.Store.List(ctx, collection, opts)
	for i := range docs {
		m.hide(&docs[i])
	}
	return docs, n, err
}

// KeepRestricted puts back the stored value of each field whose incoming
// value is Restricted: someone who could not see a value has not changed it.
func KeepRestricted(incoming, stored map[string]any) {
	for k, v := range incoming {
		if v == Restricted {
			if old, ok := stored[k]; ok {
				incoming[k] = old
			} else {
				delete(incoming, k)
			}
		}
	}
}

func encodeValue(v any) ([]byte, error) {
	switch x := v.(type) {
	case string:
		return append([]byte{'s'}, x...), nil
	default:
		b, err := jsonMarshal(v)
		if err != nil {
			return nil, fmt.Errorf("encrypting a value: %w", err)
		}
		return append([]byte{'j'}, b...), nil
	}
}

func decodeValue(b []byte) (any, error) {
	if len(b) == 0 {
		return "", nil
	}
	switch b[0] {
	case 's':
		return string(b[1:]), nil
	case 'j':
		var v any
		err := jsonUnmarshal(b[1:], &v)
		return v, err
	}
	return nil, errors.New("unknown encrypted value")
}

func jsonMarshal(v any) ([]byte, error)   { return json.Marshal(v) }
func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
