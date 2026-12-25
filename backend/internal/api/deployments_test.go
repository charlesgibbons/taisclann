package api

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/collector"
	"github.com/charlesgibbons/taisclann/backend/internal/deploy/deploytest"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/seal"
	"github.com/charlesgibbons/taisclann/backend/internal/tlsutil"
)

func TestExpandTargets(t *testing.T) {
	got, err := expandTargets([]string{"web01, web02.corp.example.org\n10.0.0.5", "WEB01"}, []string{"10.1.0.0/30"})
	if err != nil || strings.Join(got, " ") != "web01 web02.corp.example.org 10.0.0.5 10.1.0.1 10.1.0.2" {
		t.Fatalf("%v %v", got, err)
	}
	for _, bad := range [][]string{{"x$(id)"}, {"a|b"}} {
		if _, err := expandTargets(bad, nil); err == nil {
			t.Fatalf("%v accepted", bad)
		}
	}
	if _, err := expandTargets(nil, []string{"10.0.0.0/16"}); err == nil {
		t.Fatal("a /16 accepted")
	}
}

// A deployment end to end: sealed in the "browser", run by a real collector
// agent over SSH to a test server, reported per server.
func TestDeploymentThroughACollector(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("the stand-in probe build is for linux/amd64")
	}
	ts, srv := newServer(t)
	admin := setupAdmin(t, ts)
	srv.TLSPin = tlsutil.PinOf(ts.Certificate())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// A stand-in probe build that records how it was installed.
	out := t.TempDir()
	builds := t.TempDir()
	fake := "#!/bin/sh\necho \"$@\" > " + out + "/args\ncat \"$5\" > " + out + "/code\necho Enrolled\n"
	_ = os.WriteFile(filepath.Join(builds, "taisclann-probe-linux-amd64"), []byte(fake), 0o755)
	srv.Cfg.ProbeDir = builds

	// A collector joins and runs.
	c := admin.json("POST", "/api/collectors", map[string]any{"name": "dc1"}, 201)
	id, err := collector.Join(ctx, ts.URL, c["joinCode"].(string), "", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	agent, err := collector.NewAgent(id)
	if err != nil {
		t.Fatal(err)
	}
	go agent.Run(ctx)

	addr, _ := deploytest.SSHServer(t, "s3cret-deploy-password")
	host, port := strings.Split(addr, ":")[0], strings.Split(addr, ":")[1]
	dr := admin.json("POST", "/api/deployments", map[string]any{"collectorId": id.CollectorID, "port": atoiT(port), "user": "root",
		"auth": "password", "url": ts.URL, "hosts": []string{host}}, 201)
	dep := dr["deployment"].(map[string]any)
	pub, err := seal.DecodePublic(dr["sealingKey"].(string))
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := seal.Seal(pub, "deploy:"+dep["id"].(string)+"/password", "s3cret-deploy-password")
	admin.json("POST", "/api/deployments/"+dep["id"].(string)+"/start", map[string]any{"secrets": map[string]any{"wrong": pw}}, 400)
	admin.json("POST", "/api/deployments/"+dep["id"].(string)+"/start", map[string]any{"secrets": map[string]any{"password": pw}}, 200)
	admin.json("POST", "/api/deployments/"+dep["id"].(string)+"/start", map[string]any{"secrets": map[string]any{"password": pw}}, 409)

	var final map[string]any
	for i := 0; i < 150; i++ {
		final = admin.json("GET", "/api/deployments/"+dep["id"].(string), nil, 200)
		if final["status"] == "finished" {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if final["status"] != "finished" {
		t.Fatalf("deployment %s", jsonText(final))
	}
	tgt := final["targets"].([]any)[0].(map[string]any)
	if tgt["status"] != "succeeded" || tgt["os"] != "linux" || !strings.HasPrefix(str(tgt["hostKey"]), "SHA256:") || tgt["detail"] != "Enrolled" {
		t.Fatalf("target %s", jsonText(tgt))
	}
	args, _ := os.ReadFile(filepath.Join(out, "args"))
	code, _ := os.ReadFile(filepath.Join(out, "code"))
	if !strings.Contains(string(args), "install --url "+ts.URL) || !strings.HasPrefix(string(code), "tcpe_") {
		t.Fatalf("args %q code %q", args, code)
	}
	// Nothing secret is kept: credentials and code went with the job, and
	// the deployment's key is revoked now it has finished.
	d, _ := srv.Store.Get(ctx, model.CollDeployments, dep["id"].(string))
	if _, ok := d.Data["secrets"]; ok || strings.Contains(jsonText(d.Data), "s3cret") || strings.Contains(jsonText(d.Data), string(code)) {
		t.Fatalf("secrets kept: %s", jsonText(d.Data))
	}
	k, _ := srv.Store.Get(ctx, model.CollProbeKeys, str(d.Data["keyId"]))
	if k.Data["revoked"] != true || k.Data["maxHosts"] != float64(1) {
		t.Fatalf("key %s", jsonText(k.Data))
	}
	hk, _ := srv.Store.Get(ctx, model.CollHostKeys, hostKeyID(addr))
	if hk.Data["fingerprint"] != tgt["hostKey"] {
		t.Fatal("host key not recorded")
	}
	admin.json("POST", "/api/host-keys/forget", map[string]any{"host": host, "port": atoiT(port)}, 204)
	if _, err := srv.Store.Get(ctx, model.CollHostKeys, hostKeyID(addr)); err == nil {
		t.Fatal("host key not forgotten")
	}
	// Bad requests.
	admin.json("POST", "/api/deployments", map[string]any{"collectorId": "nope", "user": "root", "url": ts.URL, "hosts": []string{"a"}}, 400)
	admin.json("POST", "/api/deployments", map[string]any{"collectorId": id.CollectorID, "user": "root; rm", "url": ts.URL, "hosts": []string{"a"}}, 400)
}

func atoiT(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}
