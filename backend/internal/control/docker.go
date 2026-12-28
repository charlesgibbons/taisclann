package control

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Docker runs each tenant as a container on one Docker host: for trying the
// service on a laptop, or a small single-host deployment. Each tenant gets
// its own container, volume and network, so tenants cannot reach each
// other, and the container runs read-only, as a non-root user, with no
// capabilities. Each is published on its own port of 127.0.0.1; put a
// reverse proxy in front to give them their hostnames.
type Docker struct {
	Run Runner
	// StateDir keeps each tenant's port and secrets files (mounted
	// read-only into its container). Keep it private to the control plane.
	StateDir string
	BasePort int
	// KeyDir, with the file key provider: the folder of key-encryption keys.
	// Each container sees only its own key.
	KeyDir string
	// HealthHost is how the control plane reaches published ports
	// (127.0.0.1, or host.docker.internal when it runs in a container).
	HealthHost string

	mu sync.Mutex
}

func (d *Docker) Name() string { return "docker" }

func (d *Docker) runner() Runner {
	if d.Run == nil {
		return ExecRunner
	}
	return d.Run
}

func (d *Docker) docker(ctx context.Context, args ...string) ([]byte, error) {
	return d.runner()(ctx, nil, "docker", args...)
}

func container(id string) string { return "taisclann-" + id }

func (d *Docker) dir(id string) (string, error) {
	if !validID(id) {
		return "", errors.New("bad tenant ID")
	}
	return filepath.Join(d.StateDir, id), nil
}

// port gives each tenant a port of its own, kept in its state folder.
func (d *Docker) port(id string) (int, error) {
	dir, err := d.dir(id)
	if err != nil {
		return 0, err
	}
	if b, err := os.ReadFile(filepath.Join(dir, "port")); err == nil {
		return strconv.Atoi(strings.TrimSpace(string(b)))
	}
	used := map[int]bool{}
	entries, _ := os.ReadDir(d.StateDir)
	for _, e := range entries {
		if b, err := os.ReadFile(filepath.Join(d.StateDir, e.Name(), "port")); err == nil {
			if p, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
				used[p] = true
			}
		}
	}
	p := d.BasePort
	for used[p] {
		p++
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return 0, err
	}
	return p, os.WriteFile(filepath.Join(dir, "port"), []byte(strconv.Itoa(p)), 0o600)
}

// secretFiles turns TAISCLANN_X secrets into files the container reads
// through TAISCLANN_X_FILE, so they are not in `docker inspect`.
func secretFiles(dir string, secrets map[string]string) (map[string]string, error) {
	sdir := filepath.Join(dir, "secrets")
	if err := os.MkdirAll(sdir, 0o755); err != nil {
		return nil, err
	}
	env := map[string]string{}
	for k, v := range secrets {
		name := strings.ToLower(strings.ReplaceAll(strings.TrimPrefix(k, "TAISCLANN_"), "_", "-"))
		// Readable by the container's own user; the state folder above is
		// private to the control plane.
		if err := os.WriteFile(filepath.Join(sdir, name), []byte(v), 0o644); err != nil {
			return nil, err
		}
		if err := os.Chmod(filepath.Join(sdir, name), 0o644); err != nil {
			return nil, err
		}
		env[k+"_FILE"] = "/run/secrets/taisclann-tenant/" + name
	}
	return env, nil
}

func (d *Docker) Apply(ctx context.Context, s Spec) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := os.MkdirAll(d.StateDir, 0o700); err != nil {
		return err
	}
	dir, err := d.dir(s.ID)
	if err != nil {
		return err
	}
	port, err := d.port(s.ID)
	if err != nil {
		return err
	}
	fileEnv, err := secretFiles(dir, s.Secrets)
	if err != nil {
		return err
	}
	name := container(s.ID)
	_, _ = d.docker(ctx, "rm", "-f", name)
	if _, err := d.docker(ctx, "volume", "create", "--label", "taisclann.tenant="+s.ID, name+"-data"); err != nil {
		return err
	}
	if _, err := d.docker(ctx, "network", "inspect", name); err != nil {
		if _, err := d.docker(ctx, "network", "create", "--label", "taisclann.tenant="+s.ID, name); err != nil {
			return err
		}
	}
	args := []string{"run", "-d", "--name", name, "--restart", "unless-stopped", "--network", name,
		"--label", "taisclann.tenant=" + s.ID, "-p", "127.0.0.1:" + strconv.Itoa(port) + ":8443",
		"--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"-v", name + "-data:/data", "-v", filepath.Join(dir, "secrets") + ":/run/secrets/taisclann-tenant:ro"}
	if s.Env["TAISCLANN_KEY_PROVIDER"] == "file" {
		kek := filepath.Join(d.KeyDir, s.Env["TAISCLANN_KEY_REF"]+".kek")
		if _, err := os.Stat(kek); err != nil {
			return fmt.Errorf("the tenant's key-encryption key: %w", err)
		}
		_ = os.Chmod(kek, 0o644) // the container's user reads it; the folder stays private
		args = append(args, "-v", kek+":/run/keys/"+filepath.Base(kek)+":ro")
	}
	env := map[string]string{}
	for k, v := range s.Env {
		env[k] = v
	}
	for k, v := range fileEnv {
		env[k] = v
	}
	if env["TAISCLANN_KEY_PROVIDER"] == "file" {
		env["TAISCLANN_KEY_DIR"] = "/run/keys"
	}
	keys := make([]string, 0, len(env))
	for k := range env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		args = append(args, "-e", k+"="+env[k])
	}
	args = append(args, s.Image+":"+s.Version)
	_, err = d.docker(ctx, args...)
	return err
}

func (d *Docker) Suspend(ctx context.Context, id string) error {
	_, err := d.docker(ctx, "stop", container(id))
	return err
}

func (d *Docker) Resume(ctx context.Context, id string) error {
	_, err := d.docker(ctx, "start", container(id))
	return err
}

// Remove deletes the container, its volume, its network and its state.
func (d *Docker) Remove(ctx context.Context, id string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	dir, err := d.dir(id)
	if err != nil {
		return err
	}
	name := container(id)
	_, _ = d.docker(ctx, "rm", "-f", name)
	if out, err := d.docker(ctx, "volume", "rm", "-f", name+"-data"); err != nil && !strings.Contains(string(out)+err.Error(), "no such volume") {
		return err
	}
	_, _ = d.docker(ctx, "network", "rm", name)
	return os.RemoveAll(dir)
}

func (d *Docker) Status(ctx context.Context, id string) (Status, error) {
	port, err := d.port(id)
	if err != nil {
		return Status{}, err
	}
	host := d.HealthHost
	if host == "" {
		host = "127.0.0.1"
	}
	out, err := d.docker(ctx, "inspect", "-f", "{{.State.Running}}", container(id))
	if err != nil {
		return Status{URL: "https://" + host + ":" + strconv.Itoa(port)}, nil
	}
	return Status{Running: strings.TrimSpace(string(out)) == "true", URL: "https://" + host + ":" + strconv.Itoa(port)}, nil
}
