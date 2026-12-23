// Package auth handles passwords, sessions, permissions and OIDC sign-in.
package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// PBKDF2-HMAC-SHA256 with 600,000 iterations follows the OWASP Password
// Storage Cheat Sheet and uses only the Go standard library (FIPS 140-3
// approved primitives). The hash string records its parameters so the
// iteration count can be raised later without breaking existing hashes.
const (
	pbkdf2Iterations = 600_000
	saltBytes        = 16
	keyBytes         = 32
	MinPasswordLen   = 12
	MaxPasswordLen   = 256
)

var b64 = base64.RawStdEncoding

// ValidatePassword enforces the password policy: length is what matters
// (NIST SP 800-63B); composition rules are deliberately not imposed.
func ValidatePassword(pw string) error {
	n := utf8.RuneCountInString(pw)
	if n < MinPasswordLen {
		return fmt.Errorf("password must be at least %d characters", MinPasswordLen)
	}
	if len(pw) > MaxPasswordLen {
		return fmt.Errorf("password must be at most %d bytes", MaxPasswordLen)
	}
	return nil
}

// HashPassword returns an encoded PBKDF2 hash of pw.
func HashPassword(pw string) (string, error) {
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, pw, salt, pbkdf2Iterations, keyBytes)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pbkdf2Iterations, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

// dummyHash is compared against when a user does not exist, so a failed
// login takes the same time whether or not the account exists.
var dummyHash, _ = HashPassword("taisclann-timing-equaliser-password")

// CheckPassword reports whether pw matches encoded. An empty encoded value
// (for example an SSO-only account) never matches.
func CheckPassword(pw, encoded string) bool {
	if encoded == "" {
		encoded = dummyHash
		_ = check(pw, encoded)
		return false
	}
	return check(pw, encoded)
}

func check(pw, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 100_000 || iter > 10_000_000 {
		return false
	}
	salt, err1 := b64.DecodeString(parts[2])
	want, err2 := b64.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// NeedsRehash reports whether the hash uses weaker parameters than current.
func NeedsRehash(encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 {
		return true
	}
	iter, err := strconv.Atoi(parts[1])
	return err != nil || iter < pbkdf2Iterations
}

// RandomToken returns n random bytes encoded as URL-safe base64.
func RandomToken(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(errors.New("crypto/rand failed: " + err.Error()))
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
