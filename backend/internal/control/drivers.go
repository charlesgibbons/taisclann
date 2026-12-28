package control

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Runner runs a command; tests replace it.
type Runner func(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)

// ExecRunner runs commands for real.
func ExecRunner(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if len(msg) > 600 {
			msg = msg[len(msg)-600:]
		}
		return out.Bytes(), fmt.Errorf("%s %s: %v: %s", name, firstArg(args), err, msg)
	}
	return out.Bytes(), nil
}

func firstArg(a []string) string {
	if len(a) == 0 {
		return ""
	}
	return a[0]
}

// HTTPHealth asks an instance's /api/health, trusting its self-signed
// certificate only for this question (the answer carries no secrets).
func HTTPHealth(ctx context.Context, _ Tenant, st Status) (version, tenant string, err error) {
	c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // health only
	}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(st.URL, "/")+"/api/health", nil)
	resp, err := c.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	var h struct{ Status, Version, Tenant string }
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil || resp.StatusCode != 200 || h.Status != "ok" {
		return "", "", fmt.Errorf("health answered %d", resp.StatusCode)
	}
	return h.Version, h.Tenant, nil
}

// ---- Process: each tenant a local process (development and tests) ----------

// Process runs each tenant as a child process of the control plane, with its
// own data folder and port. Only for development and tests: instances stop
// when the control plane does.
type Process struct {
	Binary   string // the taisclann binary
	Dir      string // a folder per tenant below this
	BasePort int
	// Env is added to every process (TAISCLANN_KEY_DIR for the file key
	// provider, TAISCLANN_STORE=memory in tests).
	Env map[string]string

	mu    sync.Mutex
	procs map[string]*proc
	ports map[string]int
	specs map[string]Spec
}

func (d *Process) Name() string { return "process" }

func (d *Process) init() {
	if d.procs == nil {
		d.procs, d.ports, d.specs = map[string]*proc{}, map[string]int{}, map[string]Spec{}
	}
}

func (d *Process) port(id string) int {
	if p, ok := d.ports[id]; ok {
		return p
	}
	used := map[int]bool{}
	for _, p := range d.ports {
		used[p] = true
	}
	p := d.BasePort
	for used[p] || !free(p) {
		p++
	}
	d.ports[id] = p
	return p
}

func free(port int) bool {
	l, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		return false
	}
	l.Close()
	return true
}

func (d *Process) start(s Spec) error {
	port := d.port(s.ID)
	dir := filepath.Join(d.Dir, s.ID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	cmd := exec.Command(d.Binary, "serve")
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "TAISCLANN_DATA_DIR=" + dir,
		"TAISCLANN_ADDR=127.0.0.1:" + strconv.Itoa(port), "TAISCLANN_TLS_MODE=self-signed"}
	add := func(m map[string]string) {
		ks := make([]string, 0, len(m))
		for k := range m {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		for _, k := range ks {
			env = append(env, k+"="+m[k])
		}
	}
	add(d.Env)
	add(s.Env)
	add(s.Secrets)
	cmd.Env = env
	logf, err := os.OpenFile(filepath.Join(dir, "taisclann.log"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		logf.Close()
		return err
	}
	pr := &proc{cmd: cmd, done: make(chan struct{})}
	d.procs[s.ID] = pr
	go func() { _ = cmd.Wait(); logf.Close(); close(pr.done) }()
	// Wait until it answers, or report why not.
	end := time.Now().Add(30 * time.Second)
	for time.Now().Before(end) {
		if pr.exited() {
			break
		}
		if c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 200*time.Millisecond); err == nil {
			c.Close()
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "taisclann.log"))
	if len(b) > 800 {
		b = b[len(b)-800:]
	}
	_ = d.stop(s.ID)
	return fmt.Errorf("the instance did not start: %s", strings.TrimSpace(string(b)))
}

func (d *Process) stop(id string) error {
	pr := d.procs[id]
	delete(d.procs, id)
	if pr == nil {
		return nil
	}
	_ = pr.cmd.Process.Signal(os.Interrupt)
	select {
	case <-pr.done:
	case <-time.After(10 * time.Second):
		_ = pr.cmd.Process.Kill()
		<-pr.done
	}
	return nil
}

func (d *Process) Apply(_ context.Context, s Spec) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.init()
	_ = d.stop(s.ID)
	d.specs[s.ID] = s
	return d.start(s)
}

func (d *Process) Suspend(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.init()
	return d.stop(id)
}

func (d *Process) Resume(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.init()
	s, ok := d.specs[id]
	if !ok {
		return errors.New("this control plane did not start the instance (process instances end when it restarts): retry the tenant")
	}
	return d.start(s)
}

func (d *Process) Remove(_ context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.init()
	_ = d.stop(id)
	delete(d.specs, id)
	delete(d.ports, id)
	if !validID(id) {
		return errors.New("bad tenant ID")
	}
	return os.RemoveAll(filepath.Join(d.Dir, id))
}

func (d *Process) Status(_ context.Context, id string) (Status, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.init()
	pr := d.procs[id]
	running := pr != nil && !pr.exited()
	return Status{Running: running, URL: "https://127.0.0.1:" + strconv.Itoa(d.ports[id])}, nil
}

type proc struct {
	cmd  *exec.Cmd
	done chan struct{}
}

func (p *proc) exited() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

func validID(id string) bool {
	if len(id) < 3 || len(id) > 40 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}
