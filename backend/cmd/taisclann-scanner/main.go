// Command taisclann-scanner runs Trivy and Nuclei on a schedule and sends
// what they find to Taisclann, where it becomes findings on the records
// scanned. It is meant to run in its own locked-down container
// (docker-compose.scanners.yml): no Docker socket, a read-only root, no
// Linux capabilities, and only an outbound network.
//
// Environment:
//
//	TAISCLANN_URL            Taisclann's address
//	TAISCLANN_TOKEN_FILE     an API token with inventory:read and ingest:write
//	TAISCLANN_CA_FILE        Taisclann's CA certificate, if not publicly trusted
//	SCAN_IMAGES              one per line: "registry/image:tag = server name"
//	                         (Trivy, against the registry; no daemon needed)
//	SCAN_NUCLEI              true to scan each public DNS name with Nuclei
//	SCAN_EVERY_HOURS         default 24; 0 runs once and stops
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

type scanner struct {
	base  string
	token string
	hc    *http.Client
	run   func(ctx context.Context, name string, args ...string) ([]byte, error)
}

func main() {
	s, err := fromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, "taisclann-scanner:", err)
		os.Exit(2)
	}
	every, _ := strconv.Atoi(envOr("SCAN_EVERY_HOURS", "24"))
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
		n, err := s.once(ctx, os.Getenv("SCAN_IMAGES"), os.Getenv("SCAN_NUCLEI") == "true")
		cancel()
		if err != nil {
			slog.Error("scan", "err", err)
		} else {
			slog.Info("scan finished", "sent", n)
		}
		if every <= 0 {
			return
		}
		time.Sleep(time.Duration(every) * time.Hour)
	}
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func fromEnv() (*scanner, error) {
	base := strings.TrimRight(os.Getenv("TAISCLANN_URL"), "/")
	if base == "" {
		return nil, errors.New("set TAISCLANN_URL")
	}
	tok := os.Getenv("TAISCLANN_TOKEN")
	if f := os.Getenv("TAISCLANN_TOKEN_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		tok = strings.TrimSpace(string(b))
	}
	if tok == "" {
		return nil, errors.New("set TAISCLANN_TOKEN_FILE")
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12}
	if f := os.Getenv("TAISCLANN_CA_FILE"); f != "" {
		pem, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("TAISCLANN_CA_FILE is not PEM")
		}
		tc.RootCAs = pool
	}
	return &scanner{base: base, token: tok, hc: &http.Client{Timeout: time.Minute, Transport: &http.Transport{TLSClientConfig: tc}},
		run: func(ctx context.Context, name string, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, name, args...)
			var out, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &stderr
			err := cmd.Run()
			if err != nil && out.Len() == 0 {
				return nil, fmt.Errorf("%s: %v: %s", name, err, strings.TrimSpace(stderr.String()))
			}
			return out.Bytes(), nil
		}}, nil
}

func (s *scanner) call(ctx context.Context, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s %s: %d %s", method, path, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

// once runs one round and returns how many results it sent.
func (s *scanner) once(ctx context.Context, images string, nuclei bool) (int, error) {
	sent := 0
	var errs []string
	sc := bufio.NewScanner(strings.NewReader(images))
	for sc.Scan() {
		ref, target, ok := strings.Cut(sc.Text(), "=")
		ref, target = strings.TrimSpace(ref), strings.TrimSpace(target)
		if !ok || ref == "" || target == "" || strings.HasPrefix(ref, "#") {
			continue
		}
		typ := "server"
		if t, n, has := strings.Cut(target, ":"); has && !strings.Contains(t, " ") {
			typ, target = t, n
		}
		out, err := s.run(ctx, "trivy", "image", "--quiet", "--format", "json", "--scanners", "vuln", ref)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if err := s.call(ctx, http.MethodPost, "/api/checks/results", map[string]any{"tool": "trivy", "type": typ, "target": target, "results": json.RawMessage(out)}, nil); err != nil {
			errs = append(errs, err.Error())
			continue
		}
		sent++
	}
	if nuclei {
		var page struct {
			Items []struct {
				Data map[string]any `json:"data"`
			} `json:"items"`
		}
		q := url.Values{"f.visibility": {"Public"}, "limit": {"1000"}}
		if err := s.call(ctx, http.MethodGet, "/api/fs/dns_record?"+q.Encode(), nil, &page); err != nil {
			return sent, err
		}
		seen := map[string]bool{}
		for _, it := range page.Items {
			name, _ := it.Data["name"].(string)
			name = strings.ToLower(strings.TrimSuffix(name, "."))
			if name == "" || seen[name] || strings.ContainsAny(name, " /:") {
				continue
			}
			seen[name] = true
			out, err := s.run(ctx, "nuclei", "-u", "https://"+name, "-jsonl", "-silent", "-disable-update-check",
				"-severity", envOr("NUCLEI_SEVERITY", "medium,high,critical"), "-rate-limit", envOr("NUCLEI_RATE", "20"))
			if err != nil {
				errs = append(errs, err.Error())
				continue
			}
			var lines []string
			for _, l := range strings.Split(string(out), "\n") {
				if strings.HasPrefix(strings.TrimSpace(l), "{") {
					lines = append(lines, l)
				}
			}
			if err := s.call(ctx, http.MethodPost, "/api/checks/results", map[string]any{"tool": "nuclei", "type": "dns_record", "target": name, "results": lines}, nil); err != nil {
				errs = append(errs, err.Error())
				continue
			}
			sent++
		}
	}
	if len(errs) > 0 {
		return sent, errors.New(strings.Join(errs, "; "))
	}
	return sent, nil
}
