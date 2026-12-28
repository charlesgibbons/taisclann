package keys

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// exercise runs the life of one customer's key: create, wrap, unwrap, a wrong
// key refused, destroy, and nothing unwrapped afterwards.
func exercise(t *testing.T, p Provider) {
	t.Helper()
	ctx := context.Background()
	a, err := p.CreateKey(ctx, "acme-health")
	if err != nil {
		t.Fatal(err)
	}
	b, err := p.CreateKey(ctx, "pet-shops")
	if err != nil {
		t.Fatal(err)
	}
	dk := NewDataKey()
	w, err := p.Wrap(ctx, a, dk)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(w, string(dk)) {
		t.Fatal("the wrapped key contains the key")
	}
	got, err := p.Unwrap(ctx, a, w)
	if err != nil || string(got) != string(dk) {
		t.Fatalf("unwrap: %q %v", got, err)
	}
	if _, err := p.Unwrap(ctx, b, w); err == nil {
		t.Fatal("another customer's key unwrapped it")
	}
	if err := p.Destroy(ctx, a); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Unwrap(ctx, a, w); !errors.Is(err, ErrDestroyed) {
		t.Fatalf("after destroy: want ErrDestroyed, got %v", err)
	}
	if err := p.Destroy(ctx, a); err != nil {
		t.Fatalf("destroying twice: %v", err)
	}
	// The other customer is untouched.
	w2, _ := p.Wrap(ctx, b, dk)
	if got, err := p.Unwrap(ctx, b, w2); err != nil || string(got) != string(dk) {
		t.Fatal("the other customer's key stopped working", err)
	}
}

func TestFileProvider(t *testing.T) {
	exercise(t, NewFile(t.TempDir()))
	if _, err := NewFile(t.TempDir()).CreateKey(context.Background(), "../escape"); err == nil {
		t.Fatal("a path in a key name was accepted")
	}
}

// fakeVault is enough of Vault Transit.
func fakeVault(t *testing.T) *httptest.Server {
	var mu sync.Mutex
	keys := map[string]bool{}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("X-Vault-Token") != "root" {
			w.WriteHeader(403)
			w.Write([]byte(`{"errors":["permission denied"]}`))
			return
		}
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/v1/transit/"), "/")
		fail := func(code int, msg string) { w.WriteHeader(code); w.Write([]byte(`{"errors":["` + msg + `"]}`)) }
		switch {
		case parts[0] == "keys" && len(parts) == 2 && r.Method == "POST":
			keys[parts[1]] = true
		case parts[0] == "keys" && len(parts) == 3 && parts[2] == "config":
			if !keys[parts[1]] {
				fail(404, "not found")
			}
		case parts[0] == "keys" && r.Method == "DELETE":
			delete(keys, parts[1])
		case parts[0] == "encrypt":
			if !keys[parts[1]] {
				fail(400, "encryption key not found")
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"ciphertext": "vault:v1:" + parts[1] + ":" + in["plaintext"].(string)}})
		case parts[0] == "decrypt":
			if !keys[parts[1]] {
				fail(400, "encryption key not found")
				return
			}
			ct := in["ciphertext"].(string)
			pre := "vault:v1:" + parts[1] + ":"
			if !strings.HasPrefix(ct, pre) {
				fail(400, "cipher: message authentication failed")
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"plaintext": strings.TrimPrefix(ct, pre)}})
		default:
			fail(404, "no handler")
		}
	}))
}

func TestVaultProvider(t *testing.T) {
	ts := fakeVault(t)
	defer ts.Close()
	v, err := NewVault(VaultConfig{Addr: ts.URL, Token: "root"})
	if err != nil {
		t.Fatal(err)
	}
	exercise(t, v)
	bad, _ := NewVault(VaultConfig{Addr: ts.URL, Token: "wrong"})
	if _, err := bad.CreateKey(context.Background(), "x1"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatal(err)
	}
}

// fakeKMS checks that every request is signed and answers as KMS does.
func fakeKMS(t *testing.T) *httptest.Server {
	var mu sync.Mutex
	state := map[string]string{} // arn -> Enabled, Disabled, PendingDeletion
	n := 0
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIATEST/") || !strings.Contains(r.Header.Get("Authorization"), "/kms/aws4_request") {
			w.WriteHeader(400)
			w.Write([]byte(`{"__type":"IncompleteSignatureException","message":"unsigned"}`))
			return
		}
		body, _ := io.ReadAll(r.Body)
		var in map[string]any
		_ = json.Unmarshal(body, &in)
		fail := func(typ string) {
			w.WriteHeader(400)
			w.Write([]byte(`{"__type":"com.amazonaws.kms#` + typ + `","message":"no"}`))
		}
		ctxOK := func() bool { c, _ := in["EncryptionContext"].(map[string]any); return c["taisclann"] == "database" }
		switch strings.TrimPrefix(r.Header.Get("X-Amz-Target"), "TrentService.") {
		case "CreateKey":
			n++
			arn := "arn:aws:kms:eu-west-2:111122223333:key/k" + string(rune('0'+n))
			state[arn] = "Enabled"
			json.NewEncoder(w).Encode(map[string]any{"KeyMetadata": map[string]any{"Arn": arn}})
		case "CreateAlias":
		case "Encrypt":
			arn := in["KeyId"].(string)
			if state[arn] != "Enabled" || !ctxOK() {
				fail("KMSInvalidStateException")
				return
			}
			json.NewEncoder(w).Encode(map[string]any{"CiphertextBlob": base64.StdEncoding.EncodeToString([]byte(arn + "|" + in["Plaintext"].(string)))})
		case "Decrypt":
			arn := in["KeyId"].(string)
			raw, _ := base64.StdEncoding.DecodeString(in["CiphertextBlob"].(string))
			parts := strings.SplitN(string(raw), "|", 2)
			switch {
			case state[arn] == "":
				fail("NotFoundException")
			case state[arn] != "Enabled":
				fail("KMSInvalidStateException")
			case parts[0] != arn:
				fail("IncorrectKeyException")
			case !ctxOK():
				fail("InvalidCiphertextException")
			default:
				json.NewEncoder(w).Encode(map[string]any{"Plaintext": parts[1]})
			}
		case "DisableKey":
			arn := in["KeyId"].(string)
			if state[arn] == "PendingDeletion" {
				fail("KMSInvalidStateException")
				return
			}
			state[arn] = "Disabled"
		case "ScheduleKeyDeletion":
			arn := in["KeyId"].(string)
			if state[arn] == "PendingDeletion" || in["PendingWindowInDays"].(float64) < 7 {
				fail("KMSInvalidStateException")
				return
			}
			state[arn] = "PendingDeletion"
		default:
			fail("UnknownOperationException")
		}
	}))
}

func TestAWSKMSProvider(t *testing.T) {
	ts := fakeKMS(t)
	defer ts.Close()
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIATEST")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	k, err := NewAWSKMS(AWSConfig{Region: "eu-west-2", Endpoint: ts.URL})
	if err != nil {
		t.Fatal(err)
	}
	exercise(t, k)
}
