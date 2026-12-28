// Package awssig is AWS Signature Version 4, written out rather than taken
// from the AWS SDK: Taisclann makes a handful of calls (the AWS adapter's
// reads, and KMS for database keys), and the SDK would add dozens of modules.
package awssig

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Creds are AWS credentials.
type Creds struct {
	AccessKeyID, SecretAccessKey, SessionToken string
}

// HMACSHA256 is HMAC-SHA256.
func HMACSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

// SHA256Hex is the hex SHA-256.
func SHA256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// URIEncode encodes as SigV4 wants: everything but A-Z a-z 0-9 - _ . ~,
// and "/" too unless it separates path segments.
func URIEncode(s string, path bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		case c == '/' && path:
			b.WriteByte(c)
		default:
			b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
		}
	}
	return b.String()
}

// CanonicalQuery sorts and encodes a query as SigV4 wants.
func CanonicalQuery(q url.Values) string {
	var keys []string
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vs := append([]string{}, q[k]...)
		sort.Strings(vs)
		for _, v := range vs {
			parts = append(parts, URIEncode(k, false)+"="+URIEncode(v, false))
		}
	}
	return strings.Join(parts, "&")
}

// SigningKey derives the day's signing key.
func SigningKey(secret, date, region, service string) []byte {
	k := HMACSHA256([]byte("AWS4"+secret), date)
	k = HMACSHA256(k, region)
	k = HMACSHA256(k, service)
	return HMACSHA256(k, "aws4_request")
}

// Sign signs a request in place. body is its payload (nil for none).
func Sign(req *http.Request, body []byte, c Creds, region, service string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	date := amzDate[:8]
	payloadHash := SHA256Hex(body)
	req.Header.Set("X-Amz-Date", amzDate)
	if service == "s3" {
		req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	}
	if c.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", c.SessionToken)
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	// Signed headers: host and every x-amz-* and content-type header.
	headers := map[string]string{"host": host}
	for k, vs := range req.Header {
		lk := strings.ToLower(k)
		if strings.HasPrefix(lk, "x-amz-") || lk == "content-type" {
			headers[lk] = strings.Join(strings.Fields(strings.Join(vs, ",")), " ")
		}
	}
	var names []string
	for k := range headers {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, k := range names {
		canonHeaders.WriteString(k + ":" + strings.TrimSpace(headers[k]) + "\n")
	}
	signed := strings.Join(names, ";")
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	if service != "s3" {
		// Other services want each segment encoded once more.
		segs := strings.Split(path, "/")
		for i, s := range segs {
			if u, err := url.PathUnescape(s); err == nil {
				segs[i] = URIEncode(u, false)
			}
		}
		path = strings.Join(segs, "/")
	}
	canonical := strings.Join([]string{req.Method, path, CanonicalQuery(req.URL.Query()), canonHeaders.String(), signed, payloadHash}, "\n")
	scope := date + "/" + region + "/" + service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + SHA256Hex([]byte(canonical))
	sig := hex.EncodeToString(HMACSHA256(SigningKey(c.SecretAccessKey, date, region, service), toSign))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.AccessKeyID+"/"+scope+", SignedHeaders="+signed+", Signature="+sig)
}
