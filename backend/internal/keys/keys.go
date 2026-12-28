// Package keys protects database keys with a key service (envelope
// encryption), so a customer's data can be made unreadable for good by
// destroying one key (crypto-shredding).
//
// Each instance's database is encrypted with its own data key. The data key
// is stored only wrapped (encrypted) by a key-encryption key that never leaves
// the key service. At start-up the instance asks the service to unwrap it,
// keeps it in memory just long enough to open the database, and forgets it.
// Destroying the key-encryption key, or the service's permission to use it,
// leaves the database and its backups as random bytes.
//
// Providers:
//
//   - file: a key-encryption key in a local file (AES-256-GCM). For one
//     machine, tests and the control plane's Docker driver.
//   - vault: HashiCorp Vault or OpenBao Transit, by token or Kubernetes
//     service-account sign-in.
//   - aws-kms: AWS KMS, with credentials from the environment or a
//     Kubernetes service account (IAM roles for service accounts).
package keys

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Provider wraps and unwraps data keys with key-encryption keys it holds.
type Provider interface {
	// Name is the provider's name, as TAISCLANN_KEY_PROVIDER gives it.
	Name() string
	// CreateKey makes a key-encryption key for one customer and returns the
	// reference that the other calls take.
	CreateKey(ctx context.Context, name string) (ref string, err error)
	// Wrap encrypts a data key, returning text safe to keep in configuration.
	Wrap(ctx context.Context, ref string, key []byte) (string, error)
	// Unwrap decrypts what Wrap returned.
	Unwrap(ctx context.Context, ref, wrapped string) ([]byte, error)
	// Destroy makes the key-encryption key unusable, for good once the
	// service's own waiting period (if any) has passed. Unwrapping with it
	// fails from then on.
	Destroy(ctx context.Context, ref string) error
}

// ErrDestroyed is returned when the key-encryption key has been destroyed.
var ErrDestroyed = errors.New("the key-encryption key has been destroyed: this customer's data can no longer be read")

// Open returns the provider named, configured from the environment.
func Open(name string) (Provider, error) {
	switch name {
	case "file":
		return NewFile(env("KEY_DIR", "")), nil
	case "vault":
		return NewVault(VaultConfig{
			Addr:            strings.TrimRight(env("VAULT_ADDR", os.Getenv("VAULT_ADDR")), "/"),
			Token:           envFile("VAULT_TOKEN", os.Getenv("VAULT_TOKEN")),
			Mount:           env("VAULT_TRANSIT_MOUNT", "transit"),
			KubernetesRole:  env("VAULT_K8S_ROLE", ""),
			KubernetesMount: env("VAULT_K8S_MOUNT", "kubernetes"),
			Namespace:       env("VAULT_NAMESPACE", os.Getenv("VAULT_NAMESPACE")),
		})
	case "aws-kms":
		return NewAWSKMS(AWSConfig{Region: env("AWS_REGION", firstNonEmpty(os.Getenv("AWS_REGION"), os.Getenv("AWS_DEFAULT_REGION"))),
			Endpoint: env("KMS_ENDPOINT", "")})
	case "", "env":
		return nil, errors.New("no key provider: the database key is given directly")
	}
	return nil, fmt.Errorf("unknown key provider %q: use file, vault or aws-kms", name)
}

// NewDataKey returns a fresh random database key, in the form
// `taisclann gen-key` prints.
func NewDataKey() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return []byte(base64.RawURLEncoding.EncodeToString(b))
}

// env reads TAISCLANN_<name>, or TAISCLANN_<name>_FILE's contents.
func env(name, def string) string {
	if p := os.Getenv("TAISCLANN_" + name + "_FILE"); p != "" {
		if b, err := os.ReadFile(p); err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	if v := os.Getenv("TAISCLANN_" + name); v != "" {
		return v
	}
	return def
}

// envFile is env, also reading a plain <NAME>_FILE (as Vault's tools do).
func envFile(name, def string) string {
	if v := env(name, ""); v != "" {
		return v
	}
	if p := os.Getenv(name + "_FILE"); p != "" {
		if b, err := os.ReadFile(p); err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	return def
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
