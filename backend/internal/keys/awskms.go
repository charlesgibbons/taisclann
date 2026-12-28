package keys

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/awssig"
)

// AWSConfig reaches AWS KMS.
type AWSConfig struct {
	Region string
	// Endpoint replaces https://kms.<region>.amazonaws.com (tests, VPC
	// endpoints, LocalStack).
	Endpoint    string
	STSEndpoint string
	HTTP        *http.Client
	Now         func() time.Time
}

// AWSKMS wraps keys with AWS KMS. A reference is a key ARN. Credentials come
// from AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (and AWS_SESSION_TOKEN),
// from IAM roles for service accounts (AWS_ROLE_ARN with
// AWS_WEB_IDENTITY_TOKEN_FILE) or from EKS Pod Identity.
//
// Every wrapped key is bound to the encryption context
// {"taisclann": "database"}, so KMS will not unwrap it for any other use.
type AWSKMS struct {
	cfg AWSConfig

	mu    sync.Mutex
	creds awssig.Creds
	exp   time.Time
}

var kmsContext = map[string]string{"taisclann": "database"}

func NewAWSKMS(cfg AWSConfig) (*AWSKMS, error) {
	if cfg.Region == "" {
		return nil, errors.New("the aws-kms key provider needs AWS_REGION")
	}
	if cfg.Endpoint == "" {
		cfg.Endpoint = "https://kms." + cfg.Region + ".amazonaws.com"
	}
	if cfg.STSEndpoint == "" {
		cfg.STSEndpoint = "https://sts." + cfg.Region + ".amazonaws.com"
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 30 * time.Second}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &AWSKMS{cfg: cfg}, nil
}

func (k *AWSKMS) Name() string { return "aws-kms" }

func (k *AWSKMS) credentials(ctx context.Context) (awssig.Creds, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.creds.AccessKeyID != "" && (k.exp.IsZero() || time.Until(k.exp) > 5*time.Minute) {
		return k.creds, nil
	}
	if id := os.Getenv("AWS_ACCESS_KEY_ID"); id != "" {
		k.creds = awssig.Creds{AccessKeyID: id, SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"), SessionToken: os.Getenv("AWS_SESSION_TOKEN")}
		return k.creds, nil
	}
	if role, file := os.Getenv("AWS_ROLE_ARN"), os.Getenv("AWS_WEB_IDENTITY_TOKEN_FILE"); role != "" && file != "" {
		return k.webIdentity(ctx, role, file)
	}
	if uri := os.Getenv("AWS_CONTAINER_CREDENTIALS_FULL_URI"); uri != "" {
		return k.podIdentity(ctx, uri)
	}
	return awssig.Creds{}, errors.New("no AWS credentials: set AWS_ACCESS_KEY_ID, or give the pod a role (IRSA or EKS Pod Identity)")
}

func (k *AWSKMS) webIdentity(ctx context.Context, role, file string) (awssig.Creds, error) {
	tok, err := os.ReadFile(file)
	if err != nil {
		return awssig.Creds{}, err
	}
	q := url.Values{"Action": {"AssumeRoleWithWebIdentity"}, "Version": {"2011-06-15"}, "RoleArn": {role},
		"RoleSessionName": {"taisclann"}, "WebIdentityToken": {strings.TrimSpace(string(tok))}, "DurationSeconds": {"3600"}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, k.cfg.STSEndpoint+"/", strings.NewReader(q.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := k.cfg.HTTP.Do(req)
	if err != nil {
		return awssig.Creds{}, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		return awssig.Creds{}, fmt.Errorf("AWS STS refused the service-account token (%d)", resp.StatusCode)
	}
	var out struct {
		C struct {
			AccessKeyID     string `xml:"AccessKeyId"`
			SecretAccessKey string `xml:"SecretAccessKey"`
			SessionToken    string `xml:"SessionToken"`
			Expiration      string `xml:"Expiration"`
		} `xml:"AssumeRoleWithWebIdentityResult>Credentials"`
	}
	if err := xml.Unmarshal(data, &out); err != nil {
		return awssig.Creds{}, err
	}
	k.creds = awssig.Creds{AccessKeyID: out.C.AccessKeyID, SecretAccessKey: out.C.SecretAccessKey, SessionToken: out.C.SessionToken}
	k.exp, _ = time.Parse(time.RFC3339, out.C.Expiration)
	return k.creds, nil
}

func (k *AWSKMS) podIdentity(ctx context.Context, uri string) (awssig.Creds, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if f := os.Getenv("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE"); f != "" {
		if b, err := os.ReadFile(f); err == nil {
			req.Header.Set("Authorization", strings.TrimSpace(string(b)))
		}
	}
	resp, err := k.cfg.HTTP.Do(req)
	if err != nil {
		return awssig.Creds{}, err
	}
	defer resp.Body.Close()
	var out struct{ AccessKeyId, SecretAccessKey, Token, Expiration string }
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.AccessKeyId == "" {
		return awssig.Creds{}, errors.New("EKS Pod Identity gave no credentials")
	}
	k.creds = awssig.Creds{AccessKeyID: out.AccessKeyId, SecretAccessKey: out.SecretAccessKey, SessionToken: out.Token}
	k.exp, _ = time.Parse(time.RFC3339, out.Expiration)
	return k.creds, nil
}

// kmsError is an AWS JSON-protocol error.
type kmsError struct {
	Status  int
	Type    string `json:"__type"`
	Message string `json:"message"`
}

func (e *kmsError) Error() string {
	return fmt.Sprintf("AWS KMS refused (%d %s): %s", e.Status, e.Type, e.Message)
}

func (k *AWSKMS) call(ctx context.Context, action string, in, out any) error {
	creds, err := k.credentials(ctx)
	if err != nil {
		return err
	}
	body, _ := json.Marshal(in)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, k.cfg.Endpoint+"/", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-amz-json-1.1")
	req.Header.Set("X-Amz-Target", "TrentService."+action)
	awssig.Sign(req, body, creds, k.cfg.Region, "kms", k.cfg.Now())
	resp, err := k.cfg.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("reaching AWS KMS: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 200 {
		e := &kmsError{Status: resp.StatusCode}
		_ = json.Unmarshal(data, e)
		if i := strings.LastIndexByte(e.Type, '#'); i >= 0 {
			e.Type = e.Type[i+1:]
		}
		return e
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}

func (k *AWSKMS) CreateKey(ctx context.Context, name string) (string, error) {
	if !keyNameRe.MatchString(name) {
		return "", fmt.Errorf("bad key name %q", name)
	}
	var out struct {
		KeyMetadata struct{ Arn string } `json:"KeyMetadata"`
	}
	err := k.call(ctx, "CreateKey", map[string]any{"Description": "Taisclann database key for " + name, "KeyUsage": "ENCRYPT_DECRYPT",
		"KeySpec": "SYMMETRIC_DEFAULT", "Tags": []map[string]string{{"TagKey": "taisclann-tenant", "TagValue": name}}}, &out)
	if err != nil {
		return "", err
	}
	// An alias makes the key easy to find in the console; failing that is no harm.
	_ = k.call(ctx, "CreateAlias", map[string]string{"AliasName": "alias/taisclann-" + name, "TargetKeyId": out.KeyMetadata.Arn}, nil)
	return out.KeyMetadata.Arn, nil
}

func (k *AWSKMS) Wrap(ctx context.Context, ref string, key []byte) (string, error) {
	var out struct{ CiphertextBlob string }
	if err := k.call(ctx, "Encrypt", map[string]any{"KeyId": ref, "Plaintext": base64.StdEncoding.EncodeToString(key), "EncryptionContext": kmsContext}, &out); err != nil {
		return "", err
	}
	return "aws-kms:v1:" + out.CiphertextBlob, nil
}

func (k *AWSKMS) Unwrap(ctx context.Context, ref, wrapped string) ([]byte, error) {
	blob, ok := strings.CutPrefix(wrapped, "aws-kms:v1:")
	if !ok {
		return nil, errors.New("this wrapped key was not made by the aws-kms key provider")
	}
	var out struct{ Plaintext string }
	if err := k.call(ctx, "Decrypt", map[string]any{"KeyId": ref, "CiphertextBlob": blob, "EncryptionContext": kmsContext}, &out); err != nil {
		var ke *kmsError
		if errors.As(err, &ke) && (ke.Type == "KMSInvalidStateException" || ke.Type == "NotFoundException" || ke.Type == "DisabledException") {
			return nil, ErrDestroyed
		}
		return nil, err
	}
	return base64.StdEncoding.DecodeString(out.Plaintext)
}

// Destroy disables the key at once, so nothing can unwrap with it from this
// moment, and schedules its deletion after KMS's shortest waiting period
// (7 days), during which an administrator could still cancel it.
func (k *AWSKMS) Destroy(ctx context.Context, ref string) error {
	if err := k.call(ctx, "DisableKey", map[string]string{"KeyId": ref}, nil); err != nil {
		var ke *kmsError
		if !(errors.As(err, &ke) && (ke.Type == "NotFoundException" || ke.Type == "KMSInvalidStateException")) {
			return err
		}
	}
	err := k.call(ctx, "ScheduleKeyDeletion", map[string]any{"KeyId": ref, "PendingWindowInDays": 7}, nil)
	var ke *kmsError
	if errors.As(err, &ke) && (ke.Type == "NotFoundException" || ke.Type == "KMSInvalidStateException") {
		return nil
	}
	return err
}
