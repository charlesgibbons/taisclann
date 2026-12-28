// Command taisclann-control is Taisclann's control plane, for running
// Taisclann as a service with one isolated instance per customer
// (docs/SAAS.md).
//
//	taisclann-control serve                 run the control plane (default)
//	taisclann-control new-token             print a new operators' token and the hash to configure
//	taisclann-control tenants               list tenants
//	taisclann-control show <id>             a tenant and its history
//	taisclann-control create <id> <name> [hostname] [admin email]
//	taisclann-control suspend|resume|retry <id>
//	taisclann-control upgrade <id> <version>
//	taisclann-control delete <id> --confirm <id>
//
// The client commands use TAISCLANN_CONTROL_URL and TAISCLANN_CONTROL_TOKEN.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/api"
	"github.com/charlesgibbons/taisclann/backend/internal/control"
	"github.com/charlesgibbons/taisclann/backend/internal/keys"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
	"github.com/charlesgibbons/taisclann/backend/internal/tlsutil"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	var err error
	switch cmd {
	case "serve":
		err = serve()
	case "new-token":
		t := keys.NewDataKey()
		fmt.Printf("Operators' token (give to operators, keep secret):\n  tco_%s\nSet on the control plane:\n  TAISCLANN_CONTROL_TOKEN_HASH=%s\n", t, control.HashToken("tco_"+string(t)))
	case "version":
		fmt.Println(api.Version)
	case "tenants", "show", "create", "suspend", "resume", "retry", "upgrade", "delete":
		err = client(cmd, os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q (serve, new-token, tenants, show, create, suspend, resume, retry, upgrade, delete, version)", cmd)
	}
	if err != nil {
		if cmd == "serve" {
			slog.Error("fatal", "err", err)
		} else {
			fmt.Fprintln(os.Stderr, "taisclann-control:", err)
		}
		os.Exit(1)
	}
}

func env(name, def string) string {
	if p := os.Getenv("TAISCLANN_" + name + "_FILE"); p != "" {
		if b, err := os.ReadFile(p); err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	if v := os.Getenv("TAISCLANN_" + name); v != "" {
		return v
	}
	return def
}

func serve() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	dataDir := env("CONTROL_DATA_DIR", "./control-data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	hash := env("CONTROL_TOKEN_HASH", "")
	if t := env("CONTROL_TOKEN", ""); t != "" {
		hash = control.HashToken(t)
	}
	if hash == "" {
		return errors.New("set TAISCLANN_CONTROL_TOKEN_HASH (from `taisclann-control new-token`) or TAISCLANN_CONTROL_TOKEN")
	}

	// The control plane's own register, encrypted like an instance's.
	var st store.Store
	switch env("CONTROL_STORE", "duckdb") {
	case "memory":
		slog.Warn("IN-MEMORY REGISTER: tenants are forgotten on restart. Tests only.")
		st = store.NewMemory()
	case "duckdb":
		k := env("CONTROL_DB_KEY", "")
		if k == "" {
			return errors.New("set TAISCLANN_CONTROL_DB_KEY: the register is encrypted at rest")
		}
		ext := env("DUCKDB_EXTENSION_DIR", store.ExtensionDir)
		var err error
		if st, err = store.OpenDuckDB(ctx, filepath.Join(dataDir, "control.duckdb"), k, ext); err != nil {
			return err
		}
	default:
		return errors.New("TAISCLANN_CONTROL_STORE must be duckdb or memory")
	}
	defer st.Close()

	kpName := env("KEY_PROVIDER", "")
	kp, err := keys.Open(kpName)
	if err != nil {
		return fmt.Errorf("tenants' keys: set TAISCLANN_KEY_PROVIDER to file, vault or aws-kms: %w", err)
	}

	instEnv := map[string]string{}
	if raw := env("CONTROL_INSTANCE_ENV", ""); raw != "" {
		if err := json.Unmarshal([]byte(raw), &instEnv); err != nil {
			return fmt.Errorf("TAISCLANN_CONTROL_INSTANCE_ENV must be a JSON object of names and values: %w", err)
		}
	}
	if m := env("CONTROL_FEED_MIRROR_URL", ""); m != "" {
		instEnv["TAISCLANN_FEED_MIRROR"] = m
	}

	basePort, _ := strconv.Atoi(env("CONTROL_BASE_PORT", "8601"))
	var drv control.Driver
	switch env("CONTROL_DRIVER", "docker") {
	case "process":
		bin := env("CONTROL_TAISCLANN_BINARY", "taisclann")
		procEnv := map[string]string{}
		if kpName == "file" {
			procEnv["TAISCLANN_KEY_DIR"] = env("KEY_DIR", "")
		}
		if s := env("CONTROL_PROCESS_STORE", ""); s != "" {
			procEnv["TAISCLANN_STORE"] = s
		}
		drv = &control.Process{Binary: bin, Dir: filepath.Join(dataDir, "tenants"), BasePort: basePort, Env: procEnv}
	case "docker":
		drv = &control.Docker{StateDir: filepath.Join(dataDir, "tenants"), BasePort: basePort, KeyDir: env("KEY_DIR", ""),
			HealthHost: env("CONTROL_DOCKER_HEALTH_HOST", "127.0.0.1")}
	case "helm":
		h := &control.Helm{Chart: env("CONTROL_HELM_CHART", "/opt/taisclann/helm/taisclann"), Values: env("CONTROL_HELM_VALUES", ""),
			IngressNamespace: env("CONTROL_INGRESS_NAMESPACE", "traefik"), ControlNamespace: env("CONTROL_NAMESPACE", "taisclann-control")}
		if c := env("CONTROL_CLUSTER_CIDRS", ""); c != "" {
			h.ClusterCIDRs = strings.Split(c, ",")
		}
		if a := env("CONTROL_SERVICE_ACCOUNT_ANNOTATIONS", ""); a != "" {
			if err := json.Unmarshal([]byte(a), &h.ServiceAccountAnnotations); err != nil {
				return fmt.Errorf("TAISCLANN_CONTROL_SERVICE_ACCOUNT_ANNOTATIONS must be a JSON object: %w", err)
			}
		}
		drv = h
	default:
		return errors.New("TAISCLANN_CONTROL_DRIVER must be process, docker or helm")
	}

	p := &control.Plane{Store: st, Keys: kp, Driver: drv, Health: control.HTTPHealth, Cfg: control.Config{
		BaseDomain: env("CONTROL_BASE_DOMAIN", ""), Image: env("CONTROL_IMAGE", "ghcr.io/charlesgibbons/taisclann"),
		Version: env("CONTROL_VERSION", api.Version), KeyProviderName: kpName, InstanceEnv: instEnv, AdminTokenHash: hash}}

	every, err := time.ParseDuration(env("CONTROL_HEALTH_EVERY", "1m"))
	if err != nil {
		return err
	}
	go p.RunHealth(ctx, every)

	errCh := make(chan error, 2)
	addr := env("CONTROL_ADDR", ":9443")
	hosts := []string{"localhost", "taisclann-control"}
	cert, key, err := tlsutil.SelfSigned(filepath.Join(dataDir, "tls"), hosts)
	if err != nil {
		return err
	}
	if c, k := env("CONTROL_TLS_CERT", ""), env("CONTROL_TLS_KEY", ""); c != "" && k != "" {
		cert, key = c, k
	}
	hs := &http.Server{Addr: addr, Handler: p.Handler(), TLSConfig: tlsutil.Config(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: time.Minute, WriteTimeout: 15 * time.Minute}
	go func() { errCh <- hs.ListenAndServeTLS(cert, key) }()
	slog.Info("control plane listening", "addr", addr, "driver", drv.Name(), "keys", kp.Name(), "version", api.Version)

	var fs *http.Server
	if faddr := env("CONTROL_FEED_ADDR", ""); faddr != "" {
		m := &control.Mirror{NVDAPIKey: env("CONTROL_NVD_API_KEY", "")}
		fs = &http.Server{Addr: faddr, Handler: m, ReadHeaderTimeout: 10 * time.Second, WriteTimeout: 10 * time.Minute}
		go func() { errCh <- fs.ListenAndServe() }()
		slog.Info("feed mirror listening", "addr", faddr)
	}

	select {
	case <-ctx.Done():
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if fs != nil {
		_ = fs.Shutdown(sctx)
	}
	return hs.Shutdown(sctx)
}

// ---- client ----------------------------------------------------------------

func client(cmd string, args []string) error {
	base := strings.TrimRight(env("CONTROL_URL", "https://localhost:9443"), "/")
	tok := env("CONTROL_TOKEN", "")
	if tok == "" {
		return errors.New("set TAISCLANN_CONTROL_TOKEN to the operators' token")
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" {
		return errors.New("TAISCLANN_CONTROL_URL must be https://")
	}
	tcfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if ca := env("CONTROL_CA_FILE", ""); ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		tcfg.RootCAs = pool
	} else if h := u.Hostname(); h == "localhost" || h == "127.0.0.1" {
		tcfg.InsecureSkipVerify = true //nolint:gosec // the control plane's own self-signed certificate, on this machine
	}
	hc := &http.Client{Timeout: 15 * time.Minute, Transport: &http.Transport{TLSClientConfig: tcfg}}
	call := func(method, path string, body any) (map[string]any, []any, error) {
		var rd *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		} else {
			rd = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, base+path, rd)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		if who := os.Getenv("USER"); who != "" {
			req.Header.Set("X-Operator", who)
		}
		resp, err := hc.Do(req)
		if err != nil {
			return nil, nil, err
		}
		defer resp.Body.Close()
		var v any
		_ = json.NewDecoder(resp.Body).Decode(&v)
		if resp.StatusCode >= 300 {
			if m, ok := v.(map[string]any); ok {
				return nil, nil, fmt.Errorf("%v", m["error"])
			}
			return nil, nil, errors.New(resp.Status)
		}
		m, _ := v.(map[string]any)
		l, _ := v.([]any)
		return m, l, nil
	}
	need := func(n int, usage string) error {
		if len(args) < n {
			return errors.New("usage: taisclann-control " + usage)
		}
		return nil
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	defer tw.Flush()
	switch cmd {
	case "tenants":
		_, l, err := call("GET", "/api/tenants", nil)
		if err != nil {
			return err
		}
		fmt.Fprintln(tw, "ID\tNAME\tSTATE\tHEALTHY\tVERSION\tHOSTNAME")
		for _, x := range l {
			t := x.(map[string]any)
			fmt.Fprintf(tw, "%v\t%v\t%v\t%v\t%v\t%v\n", t["id"], t["name"], t["state"], t["healthy"], t["version"], t["hostname"])
		}
	case "show":
		if err := need(1, "show <id>"); err != nil {
			return err
		}
		m, _, err := call("GET", "/api/tenants/"+url.PathEscape(args[0]), nil)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(m, "", "  ")
		fmt.Println(string(b))
	case "create":
		if err := need(2, "create <id> <name> [hostname] [admin email]"); err != nil {
			return err
		}
		n := map[string]string{"id": args[0], "name": args[1]}
		if len(args) > 2 {
			n["hostname"] = args[2]
		}
		if len(args) > 3 {
			n["adminEmail"] = args[3]
		}
		m, _, err := call("POST", "/api/tenants", n)
		if err != nil {
			return err
		}
		t := m["tenant"].(map[string]any)
		fmt.Printf("Created %v at %v (%v).\nSet-up token, shown once: give it to the customer's first administrator:\n  %v\n", t["id"], t["publicUrl"], t["state"], m["setupToken"])
	case "suspend", "resume", "retry":
		if err := need(1, cmd+" <id>"); err != nil {
			return err
		}
		m, _, err := call("POST", "/api/tenants/"+url.PathEscape(args[0])+"/"+cmd, nil)
		if err != nil {
			return err
		}
		fmt.Printf("%v is %v\n", m["id"], m["state"])
	case "upgrade":
		if err := need(2, "upgrade <id> <version>"); err != nil {
			return err
		}
		m, _, err := call("POST", "/api/tenants/"+url.PathEscape(args[0])+"/upgrade", map[string]string{"version": args[1]})
		if err != nil {
			return err
		}
		fmt.Printf("%v runs %v\n", m["id"], m["version"])
	case "delete":
		if len(args) != 3 || args[1] != "--confirm" {
			return errors.New("usage: taisclann-control delete <id> --confirm <id> (destroys the tenant's key: its data can never be read again)")
		}
		m, _, err := call("DELETE", "/api/tenants/"+url.PathEscape(args[0]), map[string]string{"confirm": args[2]})
		if err != nil {
			return err
		}
		fmt.Printf("%v is %v; its key was destroyed at %v\n", m["id"], m["state"], m["shreddedAt"])
	}
	return nil
}
