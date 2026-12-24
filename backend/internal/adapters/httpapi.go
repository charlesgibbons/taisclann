package adapters

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Helpers for the adapters that call JSON APIs directly.

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// apiError is a refusal or failure from an API, with the start of its body.
type apiError struct {
	Status int
	URL    string
	Body   string
}

func (e *apiError) Error() string {
	switch e.Status {
	case http.StatusUnauthorized:
		return "refused: the credentials were not accepted (401)"
	case http.StatusForbidden:
		return "refused: the account lacks a permission this needs (403)"
	case http.StatusNotFound:
		return "not found (404): " + redactURL(e.URL)
	}
	return fmt.Sprintf("%s returned %d: %s", redactURL(e.URL), e.Status, firstLine(e.Body))
}

// redactURL drops the query string, which may hold tokens or filters.
func redactURL(u string) string {
	if i := strings.IndexByte(u, '?'); i >= 0 {
		return u[:i]
	}
	return u
}

func isStatus(err error, status int) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.Status == status
}

// doJSON sends a request and decodes a JSON answer into out (when not nil),
// waiting and retrying when rate-limited. It returns the response headers.
func doJSON(ctx context.Context, hc *http.Client, method, url string, headers map[string]string, body io.Reader, out any) (http.Header, error) {
	var payload []byte
	if body != nil {
		payload, _ = io.ReadAll(body)
	}
	for attempt := 0; ; attempt++ {
		var rd io.Reader
		if payload != nil {
			rd = strings.NewReader(string(payload))
		}
		req, err := http.NewRequestWithContext(ctx, method, url, rd)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := hc.Do(req)
		if err != nil {
			return nil, err
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable) && attempt < 5 {
			wait := time.Duration(5*(attempt+1)) * time.Second
			if ra := resp.Header.Get("Retry-After"); ra != "" {
				if d, err := time.ParseDuration(ra + "s"); err == nil && d < 5*time.Minute {
					wait = d
				}
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(wait):
			}
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return resp.Header, &apiError{Status: resp.StatusCode, URL: url, Body: string(raw)}
		}
		if out != nil && len(raw) > 0 {
			if err := json.Unmarshal(raw, out); err != nil {
				return resp.Header, fmt.Errorf("%s: unexpected answer: %v", redactURL(url), err)
			}
		}
		return resp.Header, nil
	}
}

// clientWithCA is an HTTP client that also trusts the given PEM
// certificates, for servers with a private CA (vCenter, Kubernetes).
func clientWithCA(timeout time.Duration, caPEM string) (*http.Client, error) {
	if strings.TrimSpace(caPEM) == "" || HTTPClient != nil {
		return client(timeout), nil
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		return nil, errors.New("the CA certificate is not a PEM certificate")
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return &http.Client{Timeout: timeout, Transport: t}, nil
}

// nextLinkHeader returns the rel="next" URL of a Link header, if any, but
// only on the same scheme and host as base: the token goes with it.
func nextLinkHeader(h http.Header, base string) string {
	next := nextLink(h.Get("Link"))
	if next == "" {
		return ""
	}
	n, err1 := url.Parse(next)
	b, err2 := url.Parse(base)
	if err1 != nil || err2 != nil || n.Scheme != b.Scheme || !strings.EqualFold(n.Host, b.Host) {
		return ""
	}
	return next
}

// dept is a department or organisation unit as an organisation item, keyed
// for one source.
func deptItem(source, name string) Item {
	return Item{Type: "organisation", Key: source + ":department:" + strings.ToLower(name),
		Data: map[string]any{"name": name, "kind": "Business unit"}, Match: []Match{{Field: "name", Value: name}}}
}
