package deploy

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/charlesgibbons/taisclann/backend/internal/deploy/deploytest"
)

func TestDeployOverSSH(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the test server runs commands with sh")
	}
	addr, key := deploytest.SSHServer(t, "deploy-test-password")
	host, port, _ := net.SplitHostPort(addr)
	out := t.TempDir()
	// A stand-in probe build that records how it was run.
	fake := "#!/bin/sh\necho \"$@\" > " + out + "/args\ncat \"$5\" > " + out + "/code\nls -ld \"$(dirname \"$5\")\" > " + out + "/dir\necho installed\n"
	var mu sync.Mutex
	var results []Result
	job := Job{Port: atoi(port), User: "root", Password: "deploy-test-password", URL: "https://taisclann.example.org", Code: "tcpe_k.secret",
		KnownHostKeys: map[string]string{},
		Build:         func(context.Context, string, string) ([]byte, error) { return []byte(fake), nil }}
	job.Run(context.Background(), []string{host}, func(r Result) { mu.Lock(); results = append(results, r); mu.Unlock() })
	if len(results) != 2 || results[0].Status != "running" || results[1].Status != "succeeded" {
		t.Fatalf("results %+v", results)
	}
	r := results[1]
	if r.HostKey != HostKeyFingerprint(key) || r.OS != "linux" || r.Detail != "installed" {
		t.Fatalf("result %+v", r)
	}
	args, _ := os.ReadFile(filepath.Join(out, "args"))
	code, _ := os.ReadFile(filepath.Join(out, "code"))
	dir, _ := os.ReadFile(filepath.Join(out, "dir"))
	if !strings.HasPrefix(string(args), "install --url https://taisclann.example.org --code-file /tmp/taisclann-probe.") || string(code) != "tcpe_k.secret" || !strings.HasPrefix(string(dir), "drwx------") {
		t.Fatalf("args %q code %q dir %q", args, code, dir)
	}
	// The temporary folder is gone afterwards.
	if m, _ := filepath.Glob("/tmp/taisclann-probe.*"); len(m) > 0 {
		for _, x := range m {
			if strings.Contains(string(args), x) {
				t.Fatalf("left %s behind", x)
			}
		}
	}

	// A changed host key is refused; so is a wrong password; so is a
	// non-root account without sudo.
	results = nil
	job.KnownHostKeys = map[string]string{addr: "SHA256:something-else"}
	job.Run(context.Background(), []string{host}, func(r Result) { results = append(results, r) })
	if results[1].Status != "failed" || !strings.Contains(results[1].Detail, "host key") {
		t.Fatalf("host key: %+v", results[1])
	}
	results = nil
	job.KnownHostKeys = nil
	job.Password = "wrong"
	job.Run(context.Background(), []string{host}, func(r Result) { results = append(results, r) })
	if results[1].Status != "failed" || !strings.Contains(results[1].Detail, "sign-in failed") {
		t.Fatalf("password: %+v", results[1])
	}
	results = nil
	job.Password = "deploy-test-password"
	job.User = "deploy"
	job.Run(context.Background(), []string{host}, func(r Result) { results = append(results, r) })
	if results[1].Status != "failed" || !strings.Contains(results[1].Detail, "sudo is off") {
		t.Fatalf("sudo: %+v", results[1])
	}
	// Secrets never appear in what is reported.
	if s := scrub("code tcpe_k.secret and deploy-test-password", job.Code, job.Password); strings.Contains(s, "secret") || strings.Contains(s, "password") {
		t.Fatal(s)
	}
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}
