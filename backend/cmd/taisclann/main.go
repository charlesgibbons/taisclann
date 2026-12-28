// Command taisclann runs the Taisclann IT estate repository.
//
//	taisclann                     serve (default)
//	taisclann gen-key             print a new random database encryption key
//	taisclann key create <name>   make a key-encryption key at the key provider
//	taisclann key wrap <ref>      wrap the database key read from standard input
//	taisclann install-extensions  download DuckDB extensions (container build only)
//	taisclann healthcheck         exit 0 if the local server answers
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/api"
	"github.com/charlesgibbons/taisclann/backend/internal/config"
	"github.com/charlesgibbons/taisclann/backend/internal/intel"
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
	case "gen-key":
		b := make([]byte, 32)
		if _, err = rand.Read(b); err == nil {
			fmt.Println(base64.RawURLEncoding.EncodeToString(b))
		}
	case "install-extensions":
		dir := os.Getenv("TAISCLANN_DUCKDB_EXTENSION_DIR")
		if dir == "" {
			dir = store.ExtensionDir
		}
		err = store.InstallExtensions(context.Background(), dir)
	case "users":
		err = listUsers()
	case "reset-password":
		err = resetPassword(os.Args[2:])
	case "allow-passwords":
		err = allowPasswords()
	case "healthcheck":
		err = healthcheck()
	case "key":
		err = keyCommand(os.Args[2:])
	case "version":
		fmt.Println(api.Version)
	default:
		err = fmt.Errorf("unknown command %q (serve, users, reset-password, allow-passwords, gen-key, install-extensions, healthcheck, version)", cmd)
	}
	if err != nil {
		if cmd == "serve" {
			slog.Error("fatal", "err", err)
		} else {
			fmt.Fprintln(os.Stderr, "taisclann:", err)
		}
		os.Exit(1)
	}
}

func serve() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	intel.SetMirror(cfg.FeedMirror)
	if err := api.CheckModulesOff(cfg.ModulesOff); err != nil {
		return err
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := openStore(ctx, &cfg)
	if err != nil {
		return err
	}
	defer st.Close()

	srv := api.New(cfg, st)
	srv.SetBackground(ctx)
	// Work out the certificate first, so join codes can carry its pin.
	certFile, keyFile := cfg.TLSCert, cfg.TLSKey
	if cfg.TLSMode == config.TLSSelfSigned {
		host := ""
		if u, err := url.Parse(cfg.PublicURL); err == nil {
			host = u.Hostname()
		}
		// "taisclann" lets collector containers on the same Docker network verify the certificate.
		var err error
		if certFile, keyFile, err = tlsutil.SelfSigned(filepath.Join(cfg.DataDir, "tls"), []string{host, "taisclann"}); err != nil {
			return err
		}
	}
	if cfg.TLSMode != config.TLSProxy {
		if pin, err := tlsutil.Pin(certFile); err == nil {
			srv.TLSPin = pin
			srv.TLSCertSHA256, _ = tlsutil.CertSHA256(certFile)
		} else {
			slog.Warn("cannot read the certificate for collector join codes", "err", err)
		}
	} else if pin := os.Getenv("TAISCLANN_COLLECTOR_PIN"); pin != "" {
		srv.TLSPin = pin // the proxy's certificate, for join codes
	}
	if err := srv.Migrate(ctx); err != nil {
		return err
	}
	srv.RefreshLifecycles(ctx)
	go srv.RunIntel(ctx)
	go srv.RunWebhooks(ctx)
	go func() {
		t := time.NewTicker(15 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				srv.Sessions.Purge(ctx)
				if time.Now().Minute() < 15 && time.Now().Hour()%6 == 0 {
					srv.RefreshLifecycles(ctx)
				}
			}
		}
	}()

	hs := &http.Server{
		Addr:              cfg.Addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	errCh := make(chan error, 1)
	go func() {
		info := st.Info()
		slog.Info("Taisclann starting", "version", api.Version, "addr", cfg.Addr, "publicUrl", cfg.PublicURL,
			"tls", cfg.TLSMode, "store", info.Engine, "encryptedAtRest", info.EncryptedAtRest, "oidc", cfg.OIDC.Enabled())
		switch cfg.TLSMode {
		case config.TLSProxy:
			slog.Warn("TLS_MODE=proxy: serving plain HTTP. Only use this behind a TLS-terminating proxy on a private network.")
			errCh <- hs.ListenAndServe()
		case config.TLSSelfSigned:
			slog.Warn("using a self-signed certificate; browsers will warn. Use TLS_MODE=files with a real certificate in production.")
			hs.TLSConfig = tlsutil.Config()
			errCh <- hs.ListenAndServeTLS(certFile, keyFile)
		default:
			hs.TLSConfig = tlsutil.Config()
			errCh <- hs.ListenAndServeTLS(certFile, keyFile)
		}
	}()

	select {
	case err := <-errCh:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		slog.Info("shutting down")
		sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}
	return nil
}

// healthcheck is used by the container HEALTHCHECK (the image has no curl).
func healthcheck() error {
	addr := os.Getenv("TAISCLANN_ADDR")
	if addr == "" {
		addr = ":8443"
	}
	scheme := "https"
	if os.Getenv("TAISCLANN_TLS_MODE") == "proxy" {
		scheme = "http"
	}
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		// Local loopback check of our own listener, which may use a self-signed certificate.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
	}}
	resp, err := c.Get(scheme + "://127.0.0.1" + addr + "/api/health")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health status %d", resp.StatusCode)
	}
	return nil
}

// openStore opens the configured store and clears the key from cfg.
func openStore(ctx context.Context, cfg *config.Config) (store.Store, error) {
	defer func() { cfg.DBKey = "" }() // no longer needed in memory
	// A key service is asked even for the in-memory store, so an instance
	// whose key was destroyed never starts.
	if cfg.KeyProvider != "env" {
		p, err := keys.Open(cfg.KeyProvider)
		if err != nil {
			return nil, err
		}
		key, err := p.Unwrap(ctx, cfg.KeyRef, cfg.DBKeyWrapped)
		if err != nil {
			return nil, fmt.Errorf("unwrapping the database key with %s: %w", p.Name(), err)
		}
		cfg.DBKey = string(key)
		clear(key)
		slog.Info("database key unwrapped", "provider", p.Name())
	}
	if cfg.StoreEngine == "memory" {
		slog.Warn("IN-MEMORY STORE: data is not saved and is lost on restart. Use only for tests and demos.")
		return store.NewMemory(), nil
	}
	extDir := cfg.ExtensionDir
	if extDir == "" {
		extDir = store.ExtensionDir
	}
	return store.OpenDuckDB(ctx, filepath.Join(cfg.DataDir, "taisclann.duckdb"), cfg.DBKey, extDir)
}

// offlineServer opens the database for a maintenance command. DuckDB allows
// one process at a time, so Taisclann itself must be stopped first.
func offlineServer(ctx context.Context) (*api.Server, func(), error) {
	cfg, err := config.Load()
	if err != nil {
		return nil, nil, err
	}
	if cfg.StoreEngine == "memory" {
		return nil, nil, errors.New("this instance keeps its data in memory, so there are no saved accounts: restart it and set it up again")
	}
	st, err := openStore(ctx, &cfg)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "lock") {
			return nil, nil, errors.New("the database is in use: stop Taisclann first (docker compose stop taisclann), then run this again")
		}
		return nil, nil, err
	}
	return api.New(cfg, st), func() { st.Close() }, nil
}

func listUsers() error {
	ctx := context.Background()
	srv, done, err := offlineServer(ctx)
	if err != nil {
		return err
	}
	defer done()
	users, err := srv.ListUsers(ctx)
	if err != nil {
		return err
	}
	if len(users) == 0 {
		fmt.Println("No users yet: open Taisclann and complete the set-up wizard.")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
	fmt.Fprintln(w, "EMAIL\tNAME\tADMINISTRATOR\tSTATUS\tSIGNS IN WITH")
	for _, u := range users {
		admin, src := "", "password"
		if u.Admin {
			admin = "yes"
		}
		if u.Source == "oidc" {
			src = "single sign-on"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", u.Email, u.Name, admin, u.Status, src)
	}
	return w.Flush()
}

// allowPasswords turns single-sign-on-only mode off, for when no one can
// sign in through an identity provider.
func allowPasswords() error {
	ctx := context.Background()
	srv, done, err := offlineServer(ctx)
	if err != nil {
		return err
	}
	defer done()
	if err := srv.AllowPasswords(ctx); err != nil {
		return err
	}
	fmt.Println("Password sign-in is allowed again. Start Taisclann, sign in with a password")
	fmt.Println("(taisclann reset-password <email> gives one if needed), and fix single sign-on.")
	fmt.Println("The change is in the audit log.")
	return nil
}

func resetPassword(args []string) error {
	if len(args) != 1 || strings.HasPrefix(args[0], "-") {
		return errors.New("usage: taisclann reset-password <email>   (taisclann users lists the email addresses)")
	}
	ctx := context.Background()
	srv, done, err := offlineServer(ctx)
	if err != nil {
		return err
	}
	defer done()
	pw, err := srv.RecoverPassword(ctx, args[0])
	if err != nil {
		return err
	}
	fmt.Printf("New password for %s:\n\n    %s\n\n", strings.ToLower(strings.TrimSpace(args[0])), pw)
	fmt.Println("Start Taisclann again, sign in with it, then choose your own password under your account menu.")
	fmt.Println("The account is active, signed out everywhere, and the reset is in the audit log.")
	return nil
}

// keyCommand manages key-encryption keys, for moving an install to a key
// service: create a key, then wrap the existing database key with it and
// set TAISCLANN_KEY_PROVIDER, TAISCLANN_KEY_REF and TAISCLANN_DB_KEY_WRAPPED
// in place of TAISCLANN_DB_KEY.
func keyCommand(args []string) error {
	name := os.Getenv("TAISCLANN_KEY_PROVIDER")
	if len(args) < 2 || (args[0] != "create" && args[0] != "wrap") {
		return errors.New("usage: taisclann key create <name> | taisclann key wrap <ref> < database-key (with TAISCLANN_KEY_PROVIDER set)")
	}
	p, err := keys.Open(name)
	if err != nil {
		return err
	}
	ctx := context.Background()
	switch args[0] {
	case "create":
		ref, err := p.CreateKey(ctx, args[1])
		if err != nil {
			return err
		}
		fmt.Println(ref)
	case "wrap":
		b, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
		if err != nil {
			return err
		}
		k := strings.TrimSpace(string(b))
		if k == "" {
			return errors.New("give the database key on standard input")
		}
		w, err := p.Wrap(ctx, args[1], []byte(k))
		if err != nil {
			return err
		}
		fmt.Println(w)
	}
	return nil
}
