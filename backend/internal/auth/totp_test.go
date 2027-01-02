package auth

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

func TestTOTP(t *testing.T) {
	// RFC 6238 appendix B, SHA-1 (the last six digits of the eight-digit values).
	secret := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte("12345678901234567890"))
	for _, tc := range []struct {
		at   int64
		want string
	}{{59, "287082"}, {1111111109, "081804"}, {1111111111, "050471"}, {1234567890, "005924"}, {2000000000, "279037"}} {
		got, err := TOTPCode(secret, tc.at/30)
		if err != nil || got != tc.want {
			t.Fatalf("at %d: %s %v, want %s", tc.at, got, err, tc.want)
		}
	}
	now := time.Unix(1234567890, 0)
	code, _ := TOTPCode(secret, TOTPCounter(now))
	step, ok := CheckTOTP(secret, code[:3]+" "+code[3:], now, 0)
	if !ok || step != TOTPCounter(now) {
		t.Fatal("a valid code with a space was refused")
	}
	if _, ok := CheckTOTP(secret, code, now, step); ok {
		t.Fatal("a code was accepted twice")
	}
	prev, _ := TOTPCode(secret, TOTPCounter(now)-1)
	if _, ok := CheckTOTP(secret, prev, now, 0); !ok {
		t.Fatal("the previous step was refused")
	}
	old, _ := TOTPCode(secret, TOTPCounter(now)-3)
	if _, ok := CheckTOTP(secret, old, now, 0); ok {
		t.Fatal("a code from 90 seconds ago was accepted")
	}
	if _, ok := CheckTOTP(secret, "12345", now, 0); ok {
		t.Fatal("a short code was accepted")
	}
	if u := TOTPURI(NewTOTPSecret(), "Taisclann", "ann@example.org"); !strings.HasPrefix(u, "otpauth://totp/Taisclann:ann@example.org?") {
		t.Fatal(u)
	}
	codes, hashes := NewRecoveryCodes(10)
	if len(codes) != 10 || len(codes[0]) != 11 || HashRecoveryCode(strings.ToUpper(strings.ReplaceAll(codes[3], "-", " "))) != hashes[3] {
		t.Fatalf("recovery codes: %v", codes)
	}
}
