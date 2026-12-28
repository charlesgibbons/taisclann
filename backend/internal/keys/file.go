package keys

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

// File keeps each key-encryption key in its own file in a directory, readable
// only by its owner. A reference is the key's name; the directory comes from
// TAISCLANN_KEY_DIR. Anyone who can read the directory and a wrapped key can
// read the database, so keep the directory off the data volume and out of
// backups.
type File struct{ Dir string }

func NewFile(dir string) *File { return &File{Dir: dir} }

func (f *File) Name() string { return "file" }

var keyNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,99}$`)

func (f *File) path(ref string) (string, error) {
	if f.Dir == "" {
		return "", errors.New("the file key provider needs TAISCLANN_KEY_DIR")
	}
	if !keyNameRe.MatchString(ref) {
		return "", fmt.Errorf("bad key name %q", ref)
	}
	return filepath.Join(f.Dir, ref+".kek"), nil
}

func (f *File) CreateKey(_ context.Context, name string) (string, error) {
	p, err := f.path(name)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(f.Dir, 0o700); err != nil {
		return "", err
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return "", err
	}
	fh, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return "", fmt.Errorf("a key named %s already exists", name)
		}
		return "", err
	}
	defer fh.Close()
	if _, err := fh.Write(k); err != nil {
		return "", err
	}
	return name, fh.Sync()
}

func (f *File) aead(ref string) (cipher.AEAD, error) {
	p, err := f.path(ref)
	if err != nil {
		return nil, err
	}
	k, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		return nil, ErrDestroyed
	}
	if err != nil {
		return nil, err
	}
	if len(k) != 32 {
		return nil, errors.New("the key file is damaged")
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// The key's name is bound in as additional data, so a wrapped key only opens
// with the key it was made for.
func (f *File) Wrap(_ context.Context, ref string, key []byte) (string, error) {
	g, err := f.aead(ref)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return "file:v1:" + base64.RawURLEncoding.EncodeToString(g.Seal(nonce, nonce, key, []byte(ref))), nil
}

func (f *File) Unwrap(_ context.Context, ref, wrapped string) ([]byte, error) {
	g, err := f.aead(ref)
	if err != nil {
		return nil, err
	}
	const pre = "file:v1:"
	if len(wrapped) <= len(pre) || wrapped[:len(pre)] != pre {
		return nil, errors.New("this wrapped key was not made by the file key provider")
	}
	raw, err := base64.RawURLEncoding.DecodeString(wrapped[len(pre):])
	if err != nil || len(raw) < g.NonceSize()+g.Overhead() {
		return nil, errors.New("the wrapped key is damaged")
	}
	out, err := g.Open(nil, raw[:g.NonceSize()], raw[g.NonceSize():], []byte(ref))
	if err != nil {
		return nil, errors.New("the wrapped key does not open with this key-encryption key")
	}
	return out, nil
}

// Destroy overwrites the key file before removing it. On copy-on-write and
// journalling file systems the old blocks may survive; use a key service for
// assured deletion.
func (f *File) Destroy(_ context.Context, ref string) error {
	p, err := f.path(ref)
	if err != nil {
		return err
	}
	if fh, err := os.OpenFile(p, os.O_WRONLY, 0); err == nil {
		zero := make([]byte, 32)
		_, _ = rand.Read(zero)
		_, _ = fh.Write(zero)
		_ = fh.Sync()
		fh.Close()
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
