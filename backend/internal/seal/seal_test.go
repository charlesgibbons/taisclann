package seal

import (
	"strings"
	"testing"
)

func TestSealOpen(t *testing.T) {
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := DecodePublic(EncodePublic(k.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	e, err := Seal(pub, "conn:entra/clientSecret", "s3cret value")
	if err != nil {
		t.Fatal(err)
	}
	if !e.Valid() {
		t.Fatal("envelope not valid")
	}
	if strings.Contains(e.CT, "s3cret") {
		t.Fatal("plaintext visible")
	}
	got, err := Open(k, "conn:entra/clientSecret", e)
	if err != nil || got != "s3cret value" {
		t.Fatalf("open: %q %v", got, err)
	}
	// The context binds the value to one connection and field.
	if _, err := Open(k, "conn:other/clientSecret", e); err == nil {
		t.Fatal("opened with another context")
	}
	// Another collector cannot open it.
	other, _ := GenerateKey()
	if _, err := Open(other, "conn:entra/clientSecret", e); err == nil {
		t.Fatal("opened with another key")
	}
	e.KID = ""
	if _, err := Open(other, "conn:entra/clientSecret", e); err == nil {
		t.Fatal("opened with another key when the key ID is missing")
	}
	// Tampering is detected.
	e2, _ := Seal(pub, "c", "x")
	e2.CT = e2.CT[:len(e2.CT)-2] + "AA"
	if _, err := Open(k, "c", e2); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
}
