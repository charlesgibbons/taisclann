// Command taisclann-probe reports the server it runs on to Taisclann: the
// host, its services, listening ports and outbound connections, installed
// software and patch state. It only reads, and opens no port.
//
//	taisclann-probe install --url https://taisclann.example.org --code tcpe_…
//	taisclann-probe run
//	taisclann-probe print
//	taisclann-probe status
//	taisclann-probe uninstall [--forget]
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/probe"
)

const usage = `taisclann-probe %s: report this server to Taisclann.

Usage:
  taisclann-probe install --url URL --code CODE [--every 6h] [--ca-file FILE]
      Enrol this host, install the probe, schedule it and run it once.
  taisclann-probe enrol --url URL --code CODE [--ca-file FILE]
      Enrol this host only.
  taisclann-probe run [--dir FOLDER]
      Read this host and send the report to Taisclann.
  taisclann-probe print [--items]
      Read this host and print the report (or the items it would send). Sends nothing.
  taisclann-probe status
      Show the enrolment and the last run.
  taisclann-probe uninstall [--forget]
      Remove the schedule and the installed copy; --forget also deletes the identity.
  taisclann-probe version

Run it as root (or as an administrator on Windows) so it can name the process
behind every port and read the update state. TAISCLANN_PROBE_DIR moves the
identity from %s.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, probe.Version, probe.StateDir())
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "install", "enrol", "enroll":
		err = enrol(ctx, cmd, args)
	case "run":
		fs := flag.NewFlagSet("run", flag.ExitOnError)
		dir := fs.String("dir", "", "the probe's state folder, if not the usual one")
		_ = fs.Parse(args)
		if *dir != "" {
			_ = os.Setenv("TAISCLANN_PROBE_DIR", *dir)
		}
		err = runOnce(ctx)
	case "print":
		fs := flag.NewFlagSet("print", flag.ExitOnError)
		items := fs.Bool("items", false, "print the ingest request instead of the report")
		_ = fs.Parse(args)
		r := probe.Gather(ctx)
		var v any = r
		if *items {
			v = probe.IngestRequest(r)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(v)
	case "status":
		err = status()
	case "uninstall":
		fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
		forget := fs.Bool("forget", false, "also delete the identity")
		_ = fs.Parse(args)
		if err = probe.Uninstall(*forget); err == nil {
			fmt.Println("Removed the probe's schedule and installed copy." + map[bool]string{true: " Its identity is deleted too.", false: ""}[*forget])
		}
	case "version", "--version", "-v":
		fmt.Println("taisclann-probe", probe.Version)
	case "help", "-h", "--help":
		fmt.Printf(usage, probe.Version, probe.StateDir())
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		fmt.Fprintf(os.Stderr, usage, probe.Version, probe.StateDir())
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "taisclann-probe:", err)
		os.Exit(1)
	}
}

func enrol(ctx context.Context, cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	url := fs.String("url", os.Getenv("TAISCLANN_URL"), "Taisclann's address, https://…")
	code := fs.String("code", os.Getenv("TAISCLANN_PROBE_CODE"), "the enrolment code from Taisclann (tcpe_…)")
	codeFile := fs.String("code-file", "", "read the enrolment code from this file")
	caFile := fs.String("ca-file", "", "trust Taisclann's certificate from this CA file instead of the pin")
	every := fs.Duration("every", 6*time.Hour, "how often to run (install only; at least 1h)")
	_ = fs.Parse(args)
	if *codeFile != "" {
		b, err := os.ReadFile(*codeFile)
		if err != nil {
			return err
		}
		*code = strings.TrimSpace(string(b))
	}
	if *url == "" || *code == "" {
		return errors.New("--url and --code are required")
	}
	if *caFile != "" {
		if abs, err := filepath.Abs(*caFile); err == nil {
			*caFile = abs
		}
	}
	dir := probe.StateDir()
	r := probe.Gather(ctx)
	id, err := probe.Enrol(ctx, *url, *code, *caFile, dir, r)
	if err != nil {
		return err
	}
	fmt.Printf("Enrolled %s as probe %s; its identity is in %s.\n", r.Hostname, id.ProbeID, dir)
	if cmd != "install" {
		return nil
	}
	msg, err := probe.Install(*every, dir)
	if err != nil {
		return err
	}
	fmt.Println(msg)
	return send(ctx, id, r)
}

func runOnce(ctx context.Context) error {
	id, err := probe.LoadIdentity(probe.StateDir())
	if err != nil {
		return err
	}
	return send(ctx, id, probe.Gather(ctx))
}

func send(ctx context.Context, id probe.Identity, r probe.Report) error {
	res, err := probe.Send(ctx, id, r)
	last := map[string]any{"at": time.Now().UTC().Format(time.RFC3339), "version": probe.Version, "warnings": r.Warnings,
		"services": len(r.Services), "listeners": len(r.Listeners), "connections": len(r.Connections), "software": len(r.Software)}
	if err != nil {
		last["error"] = err.Error()
	} else {
		last["result"] = res
	}
	if b, e := json.MarshalIndent(last, "", "  "); e == nil {
		_ = os.WriteFile(filepath.Join(probe.StateDir(), "last-run.json"), b, 0o600)
	}
	if err != nil {
		return err
	}
	fmt.Printf("Sent %s: %d services, %d listening ports, %d outbound connections, %d programs.\n",
		r.Hostname, len(r.Services), len(r.Listeners), len(r.Connections), len(r.Software))
	for _, w := range r.Warnings {
		fmt.Println("  note:", w)
	}
	if errs, _ := res["errors"].([]any); len(errs) > 0 {
		for _, e := range errs {
			fmt.Println("  Taisclann:", e)
		}
	}
	return nil
}

func status() error {
	dir := probe.StateDir()
	id, err := probe.LoadIdentity(dir)
	if err != nil {
		return err
	}
	fmt.Printf("Enrolled with %s as probe %s (host %s, source %s) on %s.\n", id.URL, id.ProbeID, id.HostID, id.Source, id.EnrolledAt)
	b, err := os.ReadFile(filepath.Join(dir, "last-run.json"))
	if err != nil {
		fmt.Println("It has not run yet.")
		return nil
	}
	fmt.Printf("Last run:\n%s\n", b)
	return nil
}
