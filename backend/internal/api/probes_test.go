package api

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/probe"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
	"github.com/charlesgibbons/taisclann/backend/internal/tlsutil"
)

func probeReport(hostID, name, ip string, conns []probe.Connection, withDB bool) probe.Report {
	r := probe.Report{HostID: hostID, Hostname: name, IPs: []string{ip}, OS: "Ubuntu", OSVersion: "22.04.5 LTS",
		CollectedAt: "2026-12-25T10:00:00Z", ProbeVersion: "test", Connections: conns,
		Listeners: []probe.Listener{{Port: 22, Address: "0.0.0.0", Process: "sshd"}},
		Software:  []probe.Software{{Name: "openssl", Version: "3.0.2-0ubuntu1.18", Source: "dpkg"}},
		Patch:     probe.Patch{Manager: "apt", Pending: 3, PendingSecurity: 1}}
	if withDB {
		r.Listeners = append(r.Listeners, probe.Listener{Port: 6379, Address: "0.0.0.0", Process: "redis-server"})
		r.Software = append(r.Software, probe.Software{Name: "redis-server", Version: "5:6.0.16-1ubuntu1", Source: "dpkg"})
	}
	return r
}

// probeToken signs in as an enrolled probe, as the probe itself does.
func probeTokenFor(t *testing.T, c *client, id probe.Identity) string {
	t.Helper()
	ch := c.json("POST", "/api/probe/challenge", map[string]any{"probeId": id.ProbeID}, 200)
	seed, _ := base64.RawURLEncoding.DecodeString(id.PrivateKey)
	sig := ed25519.Sign(ed25519.NewKeyFromSeed(seed), probe.SignedMessage(id.ProbeID, ch["nonce"].(string)))
	tok := c.json("POST", "/api/probe/token", map[string]any{"probeId": id.ProbeID, "nonce": ch["nonce"], "signature": base64.RawURLEncoding.EncodeToString(sig)}, 200)
	return tok["token"].(string)
}

func TestProbeEnrolAndReport(t *testing.T) {
	ts, srv := newServer(t)
	admin := setupAdmin(t, ts)
	srv.TLSPin = tlsutil.PinOf(ts.Certificate())
	ctx := context.Background()

	k := admin.json("POST", "/api/probe-keys", map[string]any{"name": "Linux estate", "days": 7, "maxHosts": 2}, 201)
	code := k["code"].(string)
	if !strings.HasPrefix(code, "tcpe_") || !strings.HasSuffix(code, "."+srv.TLSPin) || !strings.HasPrefix(k["curlPin"].(string), "sha256//") {
		t.Fatalf("code %s %v", code, k["curlPin"])
	}
	d, _ := srv.Store.Get(ctx, model.CollProbeKeys, k["key"].(map[string]any)["id"].(string))
	if strings.Contains(jsonText(d.Data), strings.Split(code, ".")[1]) {
		t.Fatal("enrolment secret stored in plain text")
	}

	dirA, dirB := t.TempDir(), t.TempDir()
	app := probeReport("aaaaaaaaaaaaaaaaaaaa", "app01", "10.250.0.5", []probe.Connection{{RemoteIP: "10.250.0.6", RemotePort: 6379, Process: "java"}}, false)
	db := probeReport("bbbbbbbbbbbbbbbbbbbb", "cache01", "10.250.0.6", nil, true)
	idA, err := probe.Enrol(ctx, ts.URL, code, "", dirA, app)
	if err != nil {
		t.Fatal(err)
	}
	idB, err := probe.Enrol(ctx, ts.URL, code, "", dirB, db)
	if err != nil {
		t.Fatal(err)
	}
	if idA.Source != "probes" || idA.Pin != srv.TLSPin {
		t.Fatalf("identity %+v", idA)
	}
	if st, _ := os.Stat(filepath.Join(dirA, "identity.json")); st.Mode().Perm() != 0o600 {
		t.Fatalf("identity mode %v", st.Mode())
	}
	// The key allows two hosts: a third is refused, a re-enrolment is not.
	if _, err := probe.Enrol(ctx, ts.URL, code, "", t.TempDir(), probeReport("cccccccccccccccccccc", "x", "10.250.0.9", nil, false)); err == nil {
		t.Fatal("host limit not enforced")
	}
	if idA2, err := probe.Enrol(ctx, ts.URL, code, "", dirA, app); err != nil || idA2.ProbeID != idA.ProbeID {
		t.Fatalf("re-enrolment: %v %+v", err, idA2)
	} else {
		idA = idA2
	}

	// A wrong pin is refused before anything is sent.
	bad := idA
	bad.Pin = "sha256-AAAA"
	if _, err := probe.Send(ctx, bad, app); !errors.Is(err, probe.ErrPin) {
		t.Fatalf("pin not checked: %v", err)
	}
	for _, x := range []struct {
		id probe.Identity
		r  probe.Report
	}{{idA, app}, {idB, db}} {
		if res, err := probe.Send(ctx, x.id, x.r); err != nil || res["new"].(float64) < 1 {
			t.Fatalf("send: %v %v", err, res)
		}
	}

	// A probe's token only speaks for its own host.
	anon := newClient(t, ts)
	tok := probeTokenFor(t, anon, idA)
	other := newClient(t, ts)
	send := func(source string, body map[string]any) (int, string) {
		other.csrf = ""
		req := map[string]any{}
		for k, v := range body {
			req[k] = v
		}
		code, out := doBearer(t, other, "POST", "/api/ingest/"+source, tok, req)
		return code, string(out)
	}
	if code, out := send("probes", map[string]any{"keyPrefix": "host:bbbbbbbbbbbbbbbbbbbb", "items": []any{map[string]any{"type": "server", "key": "host:bbbbbbbbbbbbbbbbbbbb", "data": map[string]any{"name": "evil"}}}}); code != 403 {
		t.Fatalf("other host's items accepted: %d %s", code, out)
	}
	if code, out := send("probes", map[string]any{"keyPrefix": "host:aaaaaaaaaaaaaaaaaaaa", "items": []any{map[string]any{"type": "server", "key": "host:bbbbbbbbbbbbbbbbbbbb", "data": map[string]any{"name": "evil"}}}}); code != 403 {
		t.Fatalf("item outside the prefix accepted: %d %s", code, out)
	}
	if code, _ := send("other", map[string]any{"keyPrefix": "host:aaaaaaaaaaaaaaaaaaaa", "items": []any{}}); code != 403 {
		t.Fatal("another source accepted")
	}
	if code, _ := doBearer(t, other, "GET", "/api/fs/server", tok, nil); code != 403 {
		t.Fatal("probe token can read the register")
	}

	// Approve everything: two servers, a database, the database runs on its
	// server, and app01 depends on cache01 through the address it connects to.
	var pending []map[string]any
	_, raw := admin.do("GET", "/api/discovery/items?view=pending", nil)
	_ = json.Unmarshal(raw, &pending)
	var ids []string
	for _, p := range pending {
		if p["source"] == "probes" {
			ids = append(ids, p["id"].(string))
		}
	}
	if len(ids) != 3 {
		t.Fatalf("want 3 pending probe records, got %d", len(ids))
	}
	admin.json("POST", "/api/discovery/bulk", map[string]any{"ids": ids, "action": "approve"}, 200)
	if _, err := probe.Send(ctx, idA, app); err != nil { // relations resolve on the next run
		t.Fatal(err)
	}
	rels, _ := store.ListAll(ctx, srv.Store, model.CollRelations, store.ListOptions{Filter: map[string]string{"source": "probes"}})
	var dep, runs bool
	for _, r := range rels {
		switch str(r.Data["type"]) {
		case "depends_on":
			dep = r.Data["via"] == "6379/tcp" && r.Data["inferred"] == true
		case "runs_on":
			runs = true
		}
	}
	if !dep || !runs {
		t.Fatalf("relations: %s", jsonText(rels))
	}
	servers, _ := store.ListAll(ctx, srv.Store, "server", store.ListOptions{Query: "cache01"})
	if len(servers) != 1 || servers[0].Data["missingUpdates"] != float64(1) || !strings.Contains(str(servers[0].Data["listeningPorts"]), "6379/tcp 0.0.0.0 redis-server") {
		t.Fatalf("server: %s", jsonText(servers))
	}
	dbs, _ := store.ListAll(ctx, srv.Store, "database", store.ListOptions{Query: "cache01"})
	if len(dbs) != 1 || dbs[0].Data["engineVersion"] != "6.0.16" {
		t.Fatalf("database: %s", jsonText(dbs))
	}

	// A complete run is complete for its own host only: cache01 stops
	// running Redis, so its database is flagged, and app01's items are not.
	noDB := probeReport("bbbbbbbbbbbbbbbbbbbb", "cache01", "10.250.0.6", nil, false)
	noDB.CollectedAt = "2026-12-25T16:00:00Z"
	res, err := probe.Send(ctx, idB, noDB)
	if err != nil || res["missing"].(float64) != 1 {
		t.Fatalf("scoped missing: %v %v", err, res)
	}
	recs, _ := store.ListAll(ctx, srv.Store, model.CollDiscovered, store.ListOptions{Filter: map[string]string{"source": "probes"}})
	for _, r := range recs {
		gone := str(r.Data["missingSince"]) != ""
		if gone != (r.Data["type"] == "database") {
			t.Fatalf("missing flag on %s: %v", r.Data["key"], gone)
		}
	}

	// The list shows both hosts reporting; disabling one stops its tokens.
	list := admin.json("GET", "/api/probes", nil, 200)
	ps := list["probes"].([]any)
	if len(ps) != 2 || ps[0].(map[string]any)["status"] != "reporting" || ps[0].(map[string]any)["hostname"] != "app01" {
		t.Fatalf("probes %s", jsonText(list))
	}
	admin.json("PUT", "/api/probes/"+idA.ProbeID, map[string]any{"disabled": true}, 200)
	if code, _ := doBearer(t, other, "POST", "/api/ingest/probes", tok, map[string]any{"keyPrefix": "host:aaaaaaaaaaaaaaaaaaaa", "items": []any{}}); code != 401 {
		t.Fatalf("disabled probe's token still works: %d", code)
	}
	if _, err := probe.Send(ctx, idA, app); err == nil {
		t.Fatal("disabled probe could sign in")
	}
	// A revoked key enrols nobody.
	admin.json("POST", "/api/probe-keys/"+k["key"].(map[string]any)["id"].(string)+"/revoke", nil, 200)
	if _, err := probe.Enrol(ctx, ts.URL, code, "", dirB, db); err == nil {
		t.Fatal("revoked key still enrols")
	}
	// A probe whose machine ID changed (a cloned VM) refuses to send.
	clone := db
	clone.HostID = "dddddddddddddddddddd"
	if _, err := probe.Send(ctx, idB, clone); err == nil || !strings.Contains(err.Error(), "copy of another machine") {
		t.Fatalf("clone: %v", err)
	}
	// Viewers cannot make keys.
	admin.json("POST", "/api/users", map[string]any{"email": "v@example.org", "displayName": "V", "password": "correct horse battery", "roles": []string{"viewer"}}, 201)
	viewer := newClient(t, ts)
	viewer.json("POST", "/api/auth/login", map[string]any{"email": "v@example.org", "password": "correct horse battery"}, 200)
	viewer.refreshCSRF()
	viewer.json("POST", "/api/probe-keys", map[string]any{"name": "x"}, 403)
}

func TestProbeDownloadsAndInstaller(t *testing.T) {
	ts, srv := newServer(t)
	admin := setupAdmin(t, ts)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "taisclann-probe-linux-amd64"), []byte("ELF-probe"), 0o644)
	srv.Cfg.ProbeDir = dir
	srv.TLSPin = "sha256-" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	list := admin.json("GET", "/api/probes", nil, 200)
	if dl := list["downloads"].([]any); len(dl) != 1 || dl[0].(map[string]any)["path"] != "/api/probe/download/linux/amd64" {
		t.Fatalf("downloads %v", dl)
	}
	anon := newClient(t, ts)
	if code, out := anon.do("GET", "/api/probe/download/linux/amd64", nil); code != 200 || string(out) != "ELF-probe" {
		t.Fatalf("download %d %s", code, out)
	}
	if code, _ := anon.do("GET", "/api/probe/download/linux/riscv", nil); code != 404 {
		t.Fatal("unknown build served")
	}
	code, out := anon.do("GET", "/api/probe/install.sh", nil)
	if code != 200 || !strings.Contains(string(out), "--pinnedpubkey \"$PIN\"") || !strings.Contains(string(out), "PIN='sha256//AAAA") || !strings.Contains(string(out), "--code-file") {
		t.Fatalf("installer %d %s", code, out)
	}
}

func doBearer(t *testing.T, c *client, method, path, token string, body any) (int, []byte) {
	t.Helper()
	saved := c.hc.Jar
	c.hc.Jar = nil
	defer func() { c.hc.Jar = saved }()
	var rd *strings.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = strings.NewReader(string(b))
	} else {
		rd = strings.NewReader("")
	}
	req, _ := http.NewRequest(method, c.base+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}
