package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/probe"
	"github.com/charlesgibbons/taisclann/backend/internal/tlsutil"
)

func TestAgentGroupsCommandsAndUpdates(t *testing.T) {
	ts, srv := newServer(t)
	admin := setupAdmin(t, ts)
	srv.TLSPin = tlsutil.PinOf(ts.Certificate())
	ctx := context.Background()
	old, oldProbe := Version, probe.Version
	Version, probe.Version = "9.9.9", "0.3.3"
	t.Cleanup(func() { Version, probe.Version = old, oldProbe })
	builds := t.TempDir()
	build := []byte("new probe build for " + runtime.GOOS)
	for _, tg := range probeTargets {
		if tg.os == runtime.GOOS && tg.arch == runtime.GOARCH {
			_ = os.WriteFile(filepath.Join(builds, tg.file), build, 0o755)
		}
	}
	srv.Cfg.ProbeDir = builds

	// A group that reports hourly, without software, and holds updates.
	admin.json("POST", "/api/agent-groups", map[string]any{"name": "Production", "everyHours": 1, "updates": "hold",
		"collect": map[string]any{"services": true, "network": true, "software": false, "patch": true}}, 200)
	groups := admin.json("GET", "/api/agent-groups", nil, 200)["groups"].([]any)
	if len(groups) != 2 || groups[0].(map[string]any)["id"] != "default" {
		t.Fatalf("groups %s", jsonText(groups))
	}
	k := admin.json("POST", "/api/probe-keys", map[string]any{"name": "prod", "group": "production"}, 201)
	admin.json("POST", "/api/probe-keys", map[string]any{"name": "x", "group": "nope"}, 400)
	dir := t.TempDir()
	rep := probeReport("eeeeeeeeeeeeeeeeeeee", "prod01", "10.250.1.5", nil, false)
	id, err := probe.Enrol(ctx, ts.URL, k["code"].(string), "", dir, rep)
	if err != nil || id.UpdateKey == "" {
		t.Fatalf("enrol: %v %+v", err, id)
	}
	sess, err := probe.SignIn(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sess.Config(ctx)
	if err != nil || cfg.Group != "production" || cfg.Every != 3600 || cfg.Collect.Software || !cfg.Collect.Patch || cfg.Update != nil {
		t.Fatalf("config %+v %v", cfg, err)
	}

	// Run now and remove: queued, delivered on the next check, acknowledged.
	admin.json("POST", "/api/probes/actions", map[string]any{"ids": []string{id.ProbeID}, "action": "run"}, 200)
	admin.json("POST", "/api/probes/actions", map[string]any{"ids": []string{id.ProbeID}, "action": "run"}, 200) // not queued twice
	cfg, _ = sess.Config(ctx)
	if len(cfg.Commands) != 1 || cfg.Commands[0].Kind != "run" {
		t.Fatalf("commands %+v", cfg.Commands)
	}
	if err := sess.Ack(ctx, cfg.Commands[0].ID, "done", "reported"); err != nil {
		t.Fatal(err)
	}
	if err := sess.Ack(ctx, cfg.Commands[0].ID, "done", ""); err == nil {
		t.Fatal("a command acknowledged twice")
	}
	list := admin.json("GET", "/api/probes", nil, 200)
	p := list["probes"].([]any)[0].(map[string]any)
	if p["status"] != "online" || p["group"] != "production" || len(p["commands"].([]any)) != 0 || len(p["history"].([]any)) != 1 {
		t.Fatalf("probe %s", jsonText(p))
	}

	// Updates: the group holds them; moved to one that updates, a signed
	// build is offered, and a tampered one is refused.
	admin.json("POST", "/api/probes/actions", map[string]any{"ids": []string{id.ProbeID}, "action": "group", "group": "default"}, 200)
	cfg, _ = sess.Config(ctx)
	if cfg.Update == nil {
		t.Fatal("no update offered")
	}
	sum := sha256.Sum256(build)
	if cfg.Update.Version != "9.9.9" || cfg.Update.SHA256 != hex.EncodeToString(sum[:]) || cfg.Update.Signature == "" {
		t.Fatalf("update %+v", cfg.Update)
	}
	got, err := sess.Download(ctx, *cfg.Update)
	if err != nil || string(got) != string(build) {
		t.Fatalf("download: %v", err)
	}
	bad := *cfg.Update
	bad.SHA256 = strings.Repeat("0", 64)
	if _, err := sess.Download(ctx, bad); err == nil || !strings.Contains(err.Error(), "signature") {
		t.Fatalf("tampered update: %v", err)
	}
	forged := *cfg.Update
	forged.Signature = strings.Repeat("A", 86)
	if _, err := sess.Download(ctx, forged); err == nil {
		t.Fatal("forged signature accepted")
	}

	// Remove remotely: once acknowledged, the probe is removed and its tokens stop.
	admin.json("POST", "/api/probes/actions", map[string]any{"ids": []string{id.ProbeID}, "action": "uninstall"}, 200)
	cfg, _ = sess.Config(ctx)
	if len(cfg.Commands) != 1 || cfg.Commands[0].Kind != "uninstall" {
		t.Fatalf("commands %+v", cfg.Commands)
	}
	if err := sess.Ack(ctx, cfg.Commands[0].ID, "done", "uninstalling"); err != nil {
		t.Fatal(err)
	}
	d, _ := srv.Store.Get(ctx, model.CollProbes, id.ProbeID)
	if d.Data["status"] != "removed" {
		t.Fatalf("status %v", d.Data["status"])
	}
	if _, err := sess.Config(ctx); err == nil {
		t.Fatal("a removed probe's token still works")
	}
	// People cannot call the probe endpoints, nor viewers the actions.
	admin.json("GET", "/api/probe/config", nil, 403)
	admin.json("DELETE", "/api/agent-groups/default", nil, 400)
	admin.json("DELETE", "/api/agent-groups/production", nil, 204)
}

// Check, as the scheduled probe runs it: reports when due or asked, not otherwise.
func TestProbeCheck(t *testing.T) {
	ts, srv := newServer(t)
	admin := setupAdmin(t, ts)
	srv.TLSPin = tlsutil.PinOf(ts.Certificate())
	ctx := context.Background()
	k := admin.json("POST", "/api/probe-keys", map[string]any{"name": "k"}, 201)
	dir := t.TempDir()
	host := probe.Gather(ctx, probe.Options{})
	id, err := probe.Enrol(ctx, ts.URL, k["code"].(string), "", dir, host)
	if err != nil {
		t.Fatal(err)
	}
	out, err := probe.Check(ctx, id, dir, false, false)
	if err != nil || !out.Reported {
		t.Fatalf("first check reports: %v %+v", err, out)
	}
	out, err = probe.Check(ctx, id, dir, false, false)
	if err != nil || out.Reported {
		t.Fatalf("second check is not due: %v %+v", err, out)
	}
	admin.json("POST", "/api/probes/actions", map[string]any{"ids": []string{id.ProbeID}, "action": "run"}, 200)
	out, err = probe.Check(ctx, id, dir, false, false)
	if err != nil || !out.Reported {
		t.Fatalf("asked to run: %v %+v", err, out)
	}
	p := admin.json("GET", "/api/probes", nil, 200)["probes"].([]any)[0].(map[string]any)
	if h := p["history"].([]any); len(h) != 1 || h[0].(map[string]any)["status"] != "done" {
		t.Fatalf("history %s", jsonText(p))
	}
}
