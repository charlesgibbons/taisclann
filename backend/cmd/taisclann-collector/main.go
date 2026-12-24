// Command taisclann-collector runs Taisclann's discovery adapters.
//
// As an agent (recommended), it joins Taisclann once and then takes its
// connections, schedules and sealed secrets from Taisclann's set-up wizard:
//
//	taisclann-collector join https://taisclann.example.org:8443   (asks for the join code)
//	taisclann-collector run
//
// Standalone, from a configuration file and an API token (for locked-down
// networks, or to keep configuration in Git):
//
//	taisclann-collector standalone -config /etc/taisclann/collector.yaml [-once] [-dry-run] [-check]
//
// The older one-adapter-per-container mode, from environment variables:
//
//	taisclann-collector entra|cartography [-dry-run] [-interval 24h]
//
// Other commands:
//
//	taisclann-collector adapters     list the adapters in this build
//	taisclann-collector version
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
	"github.com/charlesgibbons/taisclann/backend/internal/collector"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, nil)))
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch cmd := os.Args[1]; cmd {
	case "join":
		err = join(ctx, os.Args[2:])
	case "run":
		err = runAgent(ctx, os.Args[2:])
	case "standalone":
		err = standalone(ctx, os.Args[2:])
	case "adapters":
		for _, m := range adapter.Manifests() {
			fmt.Printf("%-12s %-28s %s\n", m.Name, m.Title, m.Description)
		}
	case "version":
		fmt.Println(collector.Version)
	case "-h", "--help", "help":
		usage()
	default:
		err = legacy(ctx, cmd, os.Args[2:])
	}
	if err != nil {
		slog.Error(err.Error())
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  taisclann-collector join <taisclann-url> [-ca-file f] [-if-needed]   enrol with a join code (asked for, or TAISCLANN_JOIN_CODE_FILE)
  taisclann-collector run                                 run as an agent
  taisclann-collector standalone -config f [-once] [-dry-run] [-check]
  taisclann-collector entra|cartography [-dry-run] [-interval 24h]   older environment-variable mode
  taisclann-collector adapters | version`)
	os.Exit(2)
}

func dataDir() string { return collector.Env("TAISCLANN_DATA_DIR", "/data") }

func join(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("join", flag.ExitOnError)
	caFile := fs.String("ca-file", collector.Env("TAISCLANN_CA_FILE", ""), "CA certificate to trust, if the join code has no pin")
	ifNeeded := fs.Bool("if-needed", false, "do nothing if this collector has joined already (for containers that join as they start)")
	var url string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		url, args = args[0], args[1:]
	}
	_ = fs.Parse(args)
	if url == "" {
		url = collector.Env("TAISCLANN_URL", "")
	}
	if url == "" {
		return errors.New("give Taisclann's address: taisclann-collector join https://taisclann.example.org:8443")
	}
	if id, err := collector.LoadIdentity(dataDir()); err == nil {
		if *ifNeeded {
			fmt.Fprintf(os.Stderr, "Joined already, as %q.\n", id.Name)
			return nil
		}
		slog.Warn("this collector has joined before; joining again replaces its keys", "collector", id.Name)
	}
	code, err := collector.Secret("TAISCLANN_JOIN_CODE")
	if err != nil {
		return err
	}
	if code == "" {
		// Ask for the code rather than take it as an argument, so it does
		// not end up in shell history or `docker inspect`.
		fmt.Fprint(os.Stderr, "Join code: ")
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return errors.New("no join code given (run the container with -it, or set TAISCLANN_JOIN_CODE_FILE)")
		}
		code = strings.TrimSpace(line)
	}
	jctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	id, err := collector.Join(jctx, url, code, *caFile, dataDir())
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Joined as %q. Start it with: taisclann-collector run\n", id.Name)
	return nil
}

func runAgent(ctx context.Context, _ []string) error {
	id, err := collector.LoadIdentity(dataDir())
	if err != nil {
		return err
	}
	a, err := collector.NewAgent(id)
	if err != nil {
		return err
	}
	return a.Run(ctx)
}

func standalone(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("standalone", flag.ExitOnError)
	path := fs.String("config", collector.Env("TAISCLANN_COLLECTOR_CONFIG", "/etc/taisclann/collector.yaml"), "configuration file")
	once := fs.Bool("once", false, "run every connection once and exit")
	dry := fs.Bool("dry-run", false, "print what would be sent, and send nothing")
	check := fs.Bool("check", false, "test each connection's access and exit")
	only := fs.String("connection", "", "only this connection")
	_ = fs.Parse(args)
	client, conns, err := collector.LoadFile(*path)
	if err != nil {
		return err
	}
	if *only != "" {
		var keep []collector.Connection
		for _, c := range conns {
			if c.Name == *only {
				keep = append(keep, c)
			}
		}
		if len(keep) == 0 {
			return fmt.Errorf("no connection called %s in %s", *only, *path)
		}
		conns = keep
	}
	switch {
	case *check:
		return checkAll(ctx, conns)
	case *dry:
		return dryRun(ctx, conns)
	}
	if client == nil {
		return errors.New("the configuration file has no taisclann.url and tokenFile")
	}
	if *once {
		failed := 0
		for _, c := range conns {
			if _, rep := collector.RunConnection(ctx, client, c, "manual"); rep.Status != "ok" {
				failed++
			}
		}
		if failed > 0 {
			return fmt.Errorf("%d connection(s) failed", failed)
		}
		return nil
	}
	return loop(ctx, client, conns)
}

// loop runs each connection on its own schedule (default 24h).
func loop(ctx context.Context, client *collector.Client, conns []collector.Connection) error {
	next := map[string]time.Time{}
	for {
		now := time.Now()
		for _, c := range conns {
			if now.Before(next[c.Name]) {
				continue
			}
			collector.RunConnection(ctx, client, c, "schedule")
			every := c.Schedule
			if every == 0 {
				every = 24 * time.Hour
			}
			next[c.Name] = time.Now().Add(every)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Minute):
		}
	}
}

func checkAll(ctx context.Context, conns []collector.Connection) error {
	bad := 0
	for _, c := range conns {
		a, ok := adapter.Get(c.Adapter)
		if !ok {
			return fmt.Errorf("unknown adapter %s", c.Adapter)
		}
		cfg := c.Config
		if err := adapter.Validate(a.Manifest(), &cfg); err != nil {
			fmt.Printf("%s: %v\n", c.Name, err)
			bad++
			continue
		}
		for _, ch := range a.Check(ctx, cfg) {
			mark := "ok  "
			if !ch.OK {
				mark = "FAIL"
				bad++
			}
			fmt.Printf("%s %-20s %-30s %s\n", mark, c.Name, ch.Name, ch.Detail)
		}
	}
	if bad > 0 {
		return fmt.Errorf("%d check(s) failed", bad)
	}
	return nil
}

func dryRun(ctx context.Context, conns []collector.Connection) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	for _, c := range conns {
		items, res, err := collector.Collect(ctx, c)
		if err != nil {
			return fmt.Errorf("%s: %w", c.Name, err)
		}
		if err := enc.Encode(map[string]any{"connection": c.Name, "completeTypes": res.Types, "items": items}); err != nil {
			return err
		}
	}
	return nil
}

// legacy runs one adapter from environment variables, as the original
// docker-compose.entra.yml and docker-compose.cartography.yml do.
func legacy(ctx context.Context, name string, args []string) error {
	if _, ok := adapter.Get(name); !ok {
		usage()
	}
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	dry := fs.Bool("dry-run", false, "print items as JSON instead of sending them")
	interval := fs.Duration("interval", 0, "repeat every interval (0 = run once)")
	_ = fs.Parse(args)
	if v := os.Getenv("TAISCLANN_COLLECTOR_INTERVAL"); v != "" && *interval == 0 {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("invalid TAISCLANN_COLLECTOR_INTERVAL: %v", err)
		}
		*interval = d
	}
	if *interval > 0 && *interval < 15*time.Minute {
		return errors.New("interval must be at least 15m")
	}
	conn, err := collector.FromEnv(name)
	if err != nil {
		return err
	}
	if *dry {
		return dryRun(ctx, []collector.Connection{conn})
	}
	client, err := collector.NewClientFromEnv()
	if err != nil {
		return err
	}
	for {
		_, rep := collector.RunConnection(ctx, client, conn, "schedule")
		if *interval == 0 {
			if rep.Status != "ok" {
				return errors.New(rep.Error)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(*interval):
		}
	}
}
