// Package seal encrypts connection secrets to one collector's public key.
//
// When an administrator types a password or client secret into Taisclann's
// set-up wizard, the browser encrypts it to the collector that will use it.
// Taisclann stores only the sealed envelope and cannot open it; only the
// collector, with its private key, can. The scheme is ECIES on P-256:
//
//	ephemeral key pair (P-256)
//	shared  = ECDH(ephemeral private, collector public)       32-byte x-coordinate
//	info    = "taisclann sealed secret v1\n" + context       binds the secret to one field
//	key     = HKDF-SHA256(shared, salt = epk || collector public, info), 32 bytes
//	ct      = AES-256-GCM(key, random 12-byte nonce, secret, additional data = info)
//
// P-256 is used rather than X25519 because every browser's WebCrypto has
// supported it for years. The context (for example "conn:vcenter-london/password")
// stops a sealed value being copied into another connection or field.
package seal

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

// Alg names the scheme in envelopes.
const Alg = "P256-HKDF-SHA256-A256GCM"

const infoPrefix = "taisclann sealed secret v1\n"

// Envelope is a sealed secret, as stored by Taisclann.
type Envelope struct {
	V     int    `json:"v"`
	Alg   string `json:"alg"`
	KID   string `json:"kid"`   // fingerprint of the recipient key
	EPK   string `json:"epk"`   // ephemeral public key, uncompressed point, base64url
	Nonce string `json:"nonce"` // base64url
	CT    string `json:"ct"`    // ciphertext and tag, base64url
}

var b64 = base64.RawURLEncoding

// GenerateKey creates a collector's sealing key pair.
func GenerateKey() (*ecdh.PrivateKey, error) { return ecdh.P256().GenerateKey(rand.Reader) }

// EncodePublic encodes a public key as base64url of the uncompressed point,
// the "raw" format WebCrypto imports.
func EncodePublic(pub *ecdh.PublicKey) string { return b64.EncodeToString(pub.Bytes()) }

// DecodePublic reverses EncodePublic.
func DecodePublic(s string) (*ecdh.PublicKey, error) {
	raw, err := b64.DecodeString(s)
	if err != nil {
		return nil, errors.New("sealing key is not base64url")
	}
	return ecdh.P256().NewPublicKey(raw)
}

// Fingerprint is a short, stable identifier for a public key.
func Fingerprint(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:8])
}

func deriveKey(shared, epk, rpk []byte, context string) ([]byte, []byte, error) {
	info := []byte(infoPrefix + context)
	salt := append(append([]byte{}, epk...), rpk...)
	key, err := hkdf.Key(sha256.New, shared, salt, string(info), 32)
	return key, info, err
}

// Seal encrypts a secret to a recipient. Taisclann's browser code does the
// same with WebCrypto; this Go version is used by tests and the API.
func Seal(recipient *ecdh.PublicKey, context, secret string) (Envelope, error) {
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return Envelope{}, err
	}
	shared, err := eph.ECDH(recipient)
	if err != nil {
		return Envelope{}, err
	}
	epk := eph.PublicKey().Bytes()
	key, info, err := deriveKey(shared, epk, recipient.Bytes(), context)
	if err != nil {
		return Envelope{}, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return Envelope{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Envelope{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Envelope{}, err
	}
	ct := gcm.Seal(nil, nonce, []byte(secret), info)
	return Envelope{V: 1, Alg: Alg, KID: Fingerprint(recipient.Bytes()), EPK: b64.EncodeToString(epk),
		Nonce: b64.EncodeToString(nonce), CT: b64.EncodeToString(ct)}, nil
}

// Open decrypts an envelope with the collector's private key.
func Open(priv *ecdh.PrivateKey, context string, e Envelope) (string, error) {
	if e.V != 1 || e.Alg != Alg {
		return "", fmt.Errorf("unsupported sealed secret (version %d, %s)", e.V, e.Alg)
	}
	if e.KID != "" && e.KID != Fingerprint(priv.PublicKey().Bytes()) {
		return "", errors.New("this secret was sealed to another collector: enter it again for this one")
	}
	epk, err1 := b64.DecodeString(e.EPK)
	nonce, err2 := b64.DecodeString(e.Nonce)
	ct, err3 := b64.DecodeString(e.CT)
	if err := errors.Join(err1, err2, err3); err != nil {
		return "", errors.New("sealed secret is damaged")
	}
	pub, err := ecdh.P256().NewPublicKey(epk)
	if err != nil {
		return "", errors.New("sealed secret has an invalid key")
	}
	shared, err := priv.ECDH(pub)
	if err != nil {
		return "", err
	}
	key, info, err := deriveKey(shared, epk, priv.PublicKey().Bytes(), context)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(nonce) != gcm.NonceSize() {
		return "", errors.New("sealed secret is damaged")
	}
	pt, err := gcm.Open(nil, nonce, ct, info)
	if err != nil {
		return "", errors.New("sealed secret could not be opened (wrong collector, field or connection)")
	}
	return string(pt), nil
}

// Valid checks an envelope's shape without opening it.
func (e Envelope) Valid() bool {
	if e.V != 1 || e.Alg != Alg || len(e.CT) > 16384 {
		return false
	}
	epk, err1 := b64.DecodeString(e.EPK)
	nonce, err2 := b64.DecodeString(e.Nonce)
	_, err3 := b64.DecodeString(e.CT)
	return err1 == nil && err2 == nil && err3 == nil && len(epk) == 65 && len(nonce) == 12
}
