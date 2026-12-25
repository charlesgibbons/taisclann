// Package deploy installs the Taisclann probe on servers over SSH, from a
// collector inside their network. It runs only what install needs: it copies
// the probe and the enrolment code to a private temporary folder, runs
// `taisclann-probe install` (with sudo where the account is not root), and
// removes the folder. On Windows servers with OpenSSH it runs the Windows
// installer, which fetches the probe from Taisclann.
package deploy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/ssh"

	"github.com/charlesgibbons/taisclann/backend/internal/probe"
)

// Job is one deployment as a collector runs it.
type Job struct {
	ID         string
	Port       int
	User       string
	Password   string // for password sign-in, and for sudo
	PrivateKey string // PEM, for key sign-in
	Passphrase string
	Sudo       bool
	URL        string // Taisclann as the servers reach it
	CertSHA256 string // for the Windows installer, when self-signed
	Code       string // the enrolment code
	// KnownHostKeys are the host keys recorded by earlier deployments, by
	// "host:port"; a different key is refused.
	KnownHostKeys map[string]string
	// Build returns the probe for a platform, checked by the caller.
	Build func(ctx context.Context, goos, arch string) ([]byte, error)
	// Concurrency is how many servers at once (default 8).
	Concurrency int
	// Timeout per server (default 10 minutes).
	Timeout time.Duration
}

// Result is the outcome for one server.
type Result struct {
	Host    string `json:"host"`
	Status  string `json:"status"` // running, succeeded, failed
	Detail  string `json:"detail"`
	OS      string `json:"os,omitempty"`
	HostKey string `json:"hostKey,omitempty"` // SHA256:... fingerprint
}

// Run deploys to each host, calling report as each starts and finishes.
func (j Job) Run(ctx context.Context, hosts []string, report func(Result)) {
	n := j.Concurrency
	if n <= 0 {
		n = 8
	}
	sem := make(chan struct{}, n)
	var wg sync.WaitGroup
	for _, h := range hosts {
		if ctx.Err() != nil {
			report(Result{Host: h, Status: "failed", Detail: "cancelled"})
			continue
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			defer func() { <-sem }()
			report(Result{Host: h, Status: "running"})
			report(j.one(ctx, h))
		}(h)
	}
	wg.Wait()
}

func (j Job) addr(host string) string {
	port := j.Port
	if port == 0 {
		port = 22
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

// HostKeyFingerprint is the form host keys are recorded in.
func HostKeyFingerprint(k ssh.PublicKey) string { return ssh.FingerprintSHA256(k) }

func (j Job) config(host string, seen *string) (*ssh.ClientConfig, error) {
	var auth []ssh.AuthMethod
	if j.PrivateKey != "" {
		var signer ssh.Signer
		var err error
		if j.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(j.PrivateKey), []byte(j.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(j.PrivateKey))
		}
		if err != nil {
			return nil, fmt.Errorf("reading the private key: %w", err)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	if j.Password != "" {
		auth = append(auth, ssh.Password(j.Password), ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
			out := make([]string, len(qs))
			for i := range qs {
				out[i] = j.Password
			}
			return out, nil
		}))
	}
	if len(auth) == 0 {
		return nil, errors.New("no password or private key")
	}
	want := j.KnownHostKeys[j.addr(host)]
	return &ssh.ClientConfig{
		User: j.User, Auth: auth, Timeout: 20 * time.Second,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fp := HostKeyFingerprint(key)
			*seen = fp
			if want != "" && want != fp {
				return fmt.Errorf("the server's host key is %s, not %s as recorded before: it may have been rebuilt, or this is not the same server. Forget its recorded key in Taisclann if it was rebuilt", fp, want)
			}
			return nil
		},
	}, nil
}

func (j Job) one(ctx context.Context, host string) (res Result) {
	res = Result{Host: host, Status: "failed"}
	timeout := j.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cfg, err := j.config(host, &res.HostKey)
	if err != nil {
		res.Detail = err.Error()
		return
	}
	d := net.Dialer{Timeout: 20 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", j.addr(host))
	if err != nil {
		res.Detail = "cannot connect: " + err.Error()
		return
	}
	go func() { <-ctx.Done(); conn.Close() }()
	c, chans, reqs, err := ssh.NewClientConn(conn, j.addr(host), cfg)
	if err != nil {
		res.Detail = "sign-in failed: " + err.Error()
		return
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()

	out, err := runCmd(client, "uname -sm", nil)
	if err == nil {
		f := strings.Fields(out)
		if len(f) == 2 && (f[0] == "Linux" || f[0] == "Darwin") {
			res.OS = strings.ToLower(f[0])
			return j.unix(ctx, client, res, res.OS, archOf(f[1]))
		}
	}
	// Windows with OpenSSH answers PowerShell.
	if out, err := runCmd(client, "powershell -NoProfile -NonInteractive -Command \"$env:OS\"", nil); err == nil && strings.Contains(out, "Windows") {
		res.OS = "windows"
		return j.windows(client, res)
	}
	res.Detail = "could not tell which operating system this is (uname and PowerShell both failed)"
	return
}

func archOf(m string) string {
	switch strings.ToLower(m) {
	case "aarch64", "arm64":
		return "arm64"
	}
	return "amd64"
}

func (j Job) unix(ctx context.Context, client *ssh.Client, res Result, goos, arch string) Result {
	build, err := j.Build(ctx, goos, arch)
	if err != nil {
		res.Detail = "getting the probe for " + goos + "/" + arch + ": " + err.Error()
		return res
	}
	dir, err := runCmd(client, `umask 077; d=$(mktemp -d /tmp/taisclann-probe.XXXXXX) && cat > "$d/taisclann-probe" && chmod 700 "$d/taisclann-probe" && echo "$d"`, build)
	dir = strings.TrimSpace(dir)
	if err != nil || !strings.HasPrefix(dir, "/tmp/taisclann-probe.") || strings.ContainsAny(dir, " '\"$`\\;\n") {
		res.Detail = "copying the probe: " + firstNonEmpty(errText(err), dir)
		return res
	}
	if _, err := runCmd(client, `umask 077; cat > '`+dir+`/code'`, []byte(j.Code)); err != nil {
		res.Detail = "copying the enrolment code: " + errText(err)
		cleanup(client, dir)
		return res
	}
	install := fmt.Sprintf(`'%s/taisclann-probe' install --url '%s' --code-file '%s/code'`, dir, shellSafe(j.URL), dir)
	var stdin []byte
	if j.User != "root" {
		if !j.Sudo {
			cleanup(client, dir)
			res.Detail = "the account is not root and sudo is off: the probe must be installed as root"
			return res
		}
		if j.Password != "" {
			install = `sudo -S -p '' sh -c "` + strings.ReplaceAll(install, `"`, `\"`) + `"`
			stdin = []byte(j.Password + "\n")
		} else {
			install = `sudo -n sh -c "` + strings.ReplaceAll(install, `"`, `\"`) + `"`
		}
	}
	out, err := runCmd(client, install+`; rc=$?; rm -rf '`+dir+`'; exit $rc`, stdin)
	res.Detail = tail(scrub(out, j.Code, j.Password), 1500)
	if err != nil {
		if strings.Contains(out, "a password is required") || strings.Contains(out, "incorrect password") {
			res.Detail = "sudo refused: " + res.Detail
		}
		if res.Detail == "" {
			res.Detail = errText(err)
		}
		return res
	}
	res.Status = "succeeded"
	return res
}

func (j Job) windows(client *ssh.Client, res Result) Result {
	script := probe.WindowsInstaller(j.URL, j.CertSHA256, j.Code)
	enc := encodePS(script)
	if len(enc) > 30000 {
		res.Detail = "the Windows installer is too long for one command"
		return res
	}
	out, err := runCmd(client, "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand "+enc, nil)
	res.Detail = tail(scrub(out, j.Code, j.Password), 1500)
	if err != nil {
		if res.Detail == "" {
			res.Detail = errText(err)
		}
		return res
	}
	res.Status = "succeeded"
	return res
}

func encodePS(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func cleanup(client *ssh.Client, dir string) { _, _ = runCmd(client, `rm -rf '`+dir+`'`, nil) }

// runCmd runs one command in a new session and returns its combined output.
func runCmd(client *ssh.Client, cmd string, stdin []byte) (string, error) {
	s, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer s.Close()
	var out bytes.Buffer
	s.Stdout = &limited{w: &out, n: 64 << 10}
	s.Stderr = &limited{w: &out, n: 64 << 10}
	if stdin != nil {
		s.Stdin = bytes.NewReader(stdin)
	}
	err = s.Run(cmd)
	return out.String(), err
}

type limited struct {
	w *bytes.Buffer
	n int
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.n - l.w.Len(); room > 0 {
		if len(p) > room {
			l.w.Write(p[:room])
		} else {
			l.w.Write(p)
		}
	}
	return len(p), nil
}

func shellSafe(s string) string { return strings.ReplaceAll(s, "'", "") }

// scrub removes secrets from output before it is reported.
func scrub(s string, secrets ...string) string {
	for _, x := range secrets {
		if len(x) >= 4 {
			s = strings.ReplaceAll(s, x, "[hidden]")
		}
	}
	return strings.TrimSpace(s)
}

func tail(s string, n int) string {
	if len(s) > n {
		return "…" + s[len(s)-n:]
	}
	return s
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	var ee *ssh.ExitError
	if errors.As(err, &ee) {
		return fmt.Sprintf("exit status %d", ee.ExitStatus())
	}
	return err.Error()
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// CheckBuild verifies a downloaded build against the SHA-256 Taisclann gave.
func CheckBuild(b []byte, want string) error {
	sum := sha256.Sum256(b)
	if fmt.Sprintf("%x", sum) != want {
		return errors.New("the probe download does not match its SHA-256")
	}
	return nil
}
