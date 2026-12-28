package control

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/keys"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// fakeDriver records what it was asked to do.
type fakeDriver struct {
	mu      sync.Mutex
	specs   map[string]Spec
	running map[string]bool
	calls   []string
	failOn  string
}

func newFake() *fakeDriver { return &fakeDriver{specs: map[string]Spec{}, running: map[string]bool{}} }

func (f *fakeDriver) Name() string { return "fake" }
func (f *fakeDriver) rec(c, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, c+" "+id)
	if f.failOn == c {
		return errors.New("the driver failed")
	}
	return nil
}
func (f *fakeDriver) Apply(_ context.Context, s Spec) error {
	if err := f.rec("apply", s.ID); err != nil {
		return err
	}
	f.mu.Lock()
	f.specs[s.ID], f.running[s.ID] = s, true
	f.mu.Unlock()
	return nil
}
func (f *fakeDriver) Suspend(_ context.Context, id string) error {
	f.running[id] = false
	return f.rec("suspend", id)
}
func (f *fakeDriver) Resume(_ context.Context, id string) error {
	f.running[id] = true
	return f.rec("resume", id)
}
func (f *fakeDriver) Remove(_ context.Context, id string) error {
	if err := f.rec("remove", id); err != nil {
		return err
	}
	delete(f.running, id)
	return nil
}
func (f *fakeDriver) Status(_ context.Context, id string) (Status, error) {
	return Status{Running: f.running[id], URL: "https://" + id + ".internal:8443"}, nil
}

func newPlane(t *testing.T) (*Plane, *fakeDriver, *keys.File) {
	kp := keys.NewFile(t.TempDir())
	drv := newFake()
	p := &Plane{Store: store.NewMemory(), Keys: kp, Driver: drv, Cfg: Config{BaseDomain: "taisclann.example.org", Image: "ghcr.io/x/taisclann",
		Version: "0.5.0", KeyProviderName: "file", AdminTokenHash: HashToken("tco_secret"),
		InstanceEnv: map[string]string{"TAISCLANN_FEED_MIRROR": "http://mirror:9080", "TAISCLANN_TENANT_ID": "ignored"}}}
	p.Health = func(_ context.Context, t Tenant, _ Status) (string, string, error) { return "0.5.0", t.ID, nil }
	return p, drv, kp
}

func TestTenantLifecycle(t *testing.T) {
	ctx := context.Background()
	p, drv, kp := newPlane(t)

	c, err := p.Create(ctx, NewTenant{ID: "acme-health", Name: "Acme Health NHS Trust", AdminEmail: "it@acme.example"}, "ops")
	if err != nil {
		t.Fatal(err)
	}
	if c.Tenant.State != StateActive || c.Tenant.Hostname != "acme-health.taisclann.example.org" || c.SetupToken == "" {
		t.Fatalf("%+v", c)
	}
	s := drv.specs["acme-health"]
	if s.Env["TAISCLANN_TENANT_ID"] != "acme-health" || s.Env["TAISCLANN_KEY_PROVIDER"] != "file" || s.Env["TAISCLANN_FEED_MIRROR"] != "http://mirror:9080" {
		t.Fatalf("env %v", s.Env)
	}
	if s.Version != "0.5.0" || s.Secrets["TAISCLANN_SETUP_TOKEN"] != c.SetupToken {
		t.Fatalf("spec %+v", s)
	}
	// The instance gets only a wrapped key, which opens only with its own key.
	w := s.Secrets["TAISCLANN_DB_KEY_WRAPPED"]
	dk, err := kp.Unwrap(ctx, s.Env["TAISCLANN_KEY_REF"], w)
	if err != nil || len(dk) < 40 {
		t.Fatalf("unwrap: %v", err)
	}
	// The register's answers carry neither.
	b, _ := json.Marshal(c.Tenant)
	if strings.Contains(string(b), w) || strings.Contains(string(b), string(dk)) || strings.Contains(string(b), c.SetupToken) {
		t.Fatalf("secrets in the tenant's view: %s", b)
	}

	// A second customer gets its own key.
	c2, err := p.Create(ctx, NewTenant{ID: "pet-shops", Name: "Example Pet Shops", Hostname: "pets.example.com"}, "ops")
	if err != nil {
		t.Fatal(err)
	}
	if c2.Tenant.KeyRef == c.Tenant.KeyRef {
		t.Fatal("two tenants share a key")
	}
	if _, err := kp.Unwrap(ctx, c2.Tenant.KeyRef, w); err == nil {
		t.Fatal("one tenant's key opened another's database key")
	}

	// Clashes are refused.
	for _, n := range []NewTenant{{ID: "acme-health", Name: "Again"}, {ID: "other", Name: "X", Hostname: "pets.example.com"},
		{ID: "Bad_ID", Name: "X"}, {ID: "ok-id", Name: ""}, {ID: "ok-id", Name: "X", Hostname: "https://x.example/"}} {
		if _, err := p.Create(ctx, n, "ops"); err == nil {
			t.Fatalf("accepted %+v", n)
		}
	}

	// Health: healthy, then an instance answering as someone else is flagged.
	p.CheckHealth(ctx)
	if got, _ := p.Get(ctx, "acme-health"); !got.Healthy || got.SeenVersion != "0.5.0" {
		t.Fatalf("health %+v", got)
	}
	p.Health = func(context.Context, Tenant, Status) (string, string, error) { return "0.5.0", "pet-shops", nil }
	p.CheckHealth(ctx)
	if got, _ := p.Get(ctx, "acme-health"); got.Healthy || !strings.Contains(got.HealthDetail, "pet-shops") {
		t.Fatalf("misrouted instance not flagged: %+v", got)
	}

	// Suspend, resume, upgrade.
	if got, err := p.Suspend(ctx, "acme-health", "ops"); err != nil || got.State != StateSuspended {
		t.Fatal(got, err)
	}
	if _, err := p.Suspend(ctx, "acme-health", "ops"); err == nil {
		t.Fatal("suspended twice")
	}
	if got, err := p.Resume(ctx, "acme-health", "ops"); err != nil || got.State != StateActive {
		t.Fatal(got, err)
	}
	if _, err := p.Upgrade(ctx, "acme-health", "latest", "ops"); err == nil {
		t.Fatal("latest accepted")
	}
	if got, err := p.Upgrade(ctx, "acme-health", "0.5.1", "ops"); err != nil || got.Version != "0.5.1" || drv.specs["acme-health"].Version != "0.5.1" {
		t.Fatal(got, err)
	}
	// The same wrapped key goes to the upgraded instance.
	if drv.specs["acme-health"].Secrets["TAISCLANN_DB_KEY_WRAPPED"] != w {
		t.Fatal("upgrade changed the wrapped key")
	}

	// Delete: needs confirmation; destroys the key before removing the instance.
	if _, err := p.Delete(ctx, "acme-health", "acme", "ops"); err == nil {
		t.Fatal("deleted without confirmation")
	}
	drv.failOn = "remove"
	if _, err := p.Delete(ctx, "acme-health", "acme-health", "ops"); err == nil || !strings.Contains(err.Error(), "key is destroyed") {
		t.Fatalf("want the remove failure reported, got %v", err)
	}
	if _, err := kp.Unwrap(ctx, c.Tenant.KeyRef, w); !errors.Is(err, keys.ErrDestroyed) {
		t.Fatalf("key not destroyed before removal: %v", err)
	}
	drv.failOn = ""
	got, err := p.Delete(ctx, "acme-health", "acme-health", "ops")
	if err != nil || got.State != StateDeleted || got.ShreddedAt.IsZero() {
		t.Fatal(got, err)
	}
	// The ID is never reused, but the hostname can be.
	if _, err := p.Create(ctx, NewTenant{ID: "acme-health", Name: "Again"}, "ops"); err == nil {
		t.Fatal("reused a deleted tenant's ID")
	}
	if _, err := p.Create(ctx, NewTenant{ID: "acme-2", Name: "Acme again", Hostname: "acme-health.taisclann.example.org"}, "ops"); err != nil {
		t.Fatal(err)
	}
	// The other tenant was untouched.
	if got, _ := p.Get(ctx, "pet-shops"); got.State != StateActive {
		t.Fatal(got)
	}
	ev, _ := p.Events(ctx, "acme-health")
	var acts []string
	for _, e := range ev {
		acts = append(acts, e["action"].(string))
	}
	j := strings.Join(acts, ",")
	if !strings.Contains(j, "deleted,key-destroyed") || !strings.Contains(j, "created") {
		t.Fatalf("history %s", j)
	}
}

func TestFailedThenRetry(t *testing.T) {
	ctx := context.Background()
	p, drv, _ := newPlane(t)
	drv.failOn = "apply"
	c, err := p.Create(ctx, NewTenant{ID: "flaky", Name: "Flaky Ltd"}, "ops")
	if err == nil || c.Tenant.State != StateFailed {
		t.Fatal(c, err)
	}
	drv.failOn = ""
	got, err := p.Retry(ctx, "flaky", "ops")
	if err != nil || got.State != StateActive {
		t.Fatal(got, err)
	}
	// It keeps the key it was given first.
	if drv.specs["flaky"].Env["TAISCLANN_KEY_REF"] != got.KeyRef || got.KeyRef == "" {
		t.Fatal(got.KeyRef)
	}
}

func TestControlAPI(t *testing.T) {
	p, _, _ := newPlane(t)
	ts := httptest.NewServer(p.Handler())
	defer ts.Close()
	do := func(method, path, tok, body string) (int, map[string]any) {
		req, _ := http.NewRequest(method, ts.URL+path, strings.NewReader(body))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		b, _ := io.ReadAll(resp.Body)
		_ = json.Unmarshal(b, &m)
		return resp.StatusCode, m
	}
	if c, _ := do("GET", "/api/tenants", "", ""); c != 401 {
		t.Fatal(c)
	}
	if c, _ := do("GET", "/api/tenants", "tco_wrong", ""); c != 401 {
		t.Fatal(c)
	}
	c, m := do("POST", "/api/tenants", "tco_secret", `{"id":"acme","name":"Acme"}`)
	if c != 201 || m["setupToken"] == "" {
		t.Fatal(c, m)
	}
	c, m = do("GET", "/api/tenants/acme", "tco_secret", "")
	if c != 200 || len(m["events"].([]any)) < 2 {
		t.Fatal(c, m)
	}
	if c, _ := do("DELETE", "/api/tenants/acme", "tco_secret", `{"confirm":"nope"}`); c != 400 {
		t.Fatal(c)
	}
	if c, m := do("DELETE", "/api/tenants/acme", "tco_secret", `{"confirm":"acme"}`); c != 200 || m["state"] != "deleted" {
		t.Fatal(c, m)
	}
	if c, _ := do("POST", "/api/tenants/nobody/suspend", "tco_secret", ""); c != 404 {
		t.Fatal(c)
	}
}

// recorder is a Runner that records commands.
type recorder struct {
	mu   sync.Mutex
	cmds []string
	out  map[string]string // reply by command prefix
	fail map[string]bool
}

func (r *recorder) run(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	line := name + " " + strings.Join(args, " ")
	r.cmds = append(r.cmds, line)
	for p := range r.fail {
		if strings.HasPrefix(line, p) {
			return nil, errors.New("failed: " + p)
		}
	}
	for p, o := range r.out {
		if strings.HasPrefix(line, p) {
			return []byte(o), nil
		}
	}
	return nil, nil
}

func TestDockerDriver(t *testing.T) {
	keyDir := t.TempDir()
	kp := keys.NewFile(keyDir)
	ref, _ := kp.CreateKey(context.Background(), "taisclann-acme")
	r := &recorder{out: map[string]string{"docker inspect": "true\n"}, fail: map[string]bool{"docker network inspect": true}}
	d := &Docker{Run: r.run, StateDir: filepath.Join(t.TempDir(), "state"), BasePort: 8601, KeyDir: keyDir}
	s := Spec{ID: "acme", Image: "ghcr.io/x/taisclann", Version: "0.5.0",
		Env:     map[string]string{"TAISCLANN_TENANT_ID": "acme", "TAISCLANN_KEY_PROVIDER": "file", "TAISCLANN_KEY_REF": ref},
		Secrets: map[string]string{"TAISCLANN_DB_KEY_WRAPPED": "file:v1:Zq9wrapped", "TAISCLANN_SETUP_TOKEN": "SETUPTOKEN"}}
	if err := d.Apply(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	var run string
	for _, c := range r.cmds {
		if strings.HasPrefix(c, "docker run") {
			run = c
		}
	}
	for _, want := range []string{"--network taisclann-acme", "--read-only", "--cap-drop ALL", "no-new-privileges", "-p 127.0.0.1:8601:8443",
		"taisclann-acme-data:/data", ":/run/keys/taisclann-acme.kek:ro", "TAISCLANN_KEY_DIR=/run/keys", "TAISCLANN_SETUP_TOKEN_FILE=",
		"TAISCLANN_DB_KEY_WRAPPED_FILE=", "ghcr.io/x/taisclann:0.5.0"} {
		if !strings.Contains(run, want) {
			t.Errorf("docker run lacks %q:\n%s", want, run)
		}
	}
	if strings.Contains(run, "SETUPTOKEN") || strings.Contains(run, "Zq9wrapped") {
		t.Fatal("secrets on the command line")
	}
	if b, _ := os.ReadFile(filepath.Join(d.StateDir, "acme", "secrets", "setup-token")); string(b) != "SETUPTOKEN" {
		t.Fatal("secret file", string(b))
	}
	// A second tenant gets the next port and its own network.
	s2 := s
	s2.ID, s2.Env = "pets", map[string]string{"TAISCLANN_KEY_PROVIDER": "vault", "TAISCLANN_KEY_REF": "taisclann-pets"}
	if err := d.Apply(context.Background(), s2); err != nil {
		t.Fatal(err)
	}
	if last := r.cmds[len(r.cmds)-1]; !strings.Contains(last, "127.0.0.1:8602:8443") || !strings.Contains(last, "--network taisclann-pets") || strings.Contains(last, "/run/keys") {
		t.Fatal(last)
	}
	st, _ := d.Status(context.Background(), "acme")
	if !st.Running || st.URL != "https://127.0.0.1:8601" {
		t.Fatal(st)
	}
	if err := d.Remove(context.Background(), "acme"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(d.StateDir, "acme")); !os.IsNotExist(err) {
		t.Fatal("state left behind")
	}
	if !strings.Contains(strings.Join(r.cmds, "\n"), "docker volume rm -f taisclann-acme-data") {
		t.Fatal("volume not removed")
	}
}

func TestHelmDriver(t *testing.T) {
	r := &recorder{out: map[string]string{"kubectl --namespace taisclann-acme get": `{"status":{"readyReplicas":1}}`}}
	var values map[string]any
	r2 := func(ctx context.Context, in []byte, name string, args ...string) ([]byte, error) {
		for i, a := range args {
			if a == "-f" && strings.Contains(args[i+1], "taisclann-values-") {
				b, _ := os.ReadFile(args[i+1])
				_ = json.Unmarshal(b, &values)
				fi, _ := os.Stat(args[i+1])
				if fi.Mode().Perm() != 0o600 {
					t.Errorf("values file mode %v", fi.Mode())
				}
			}
		}
		return r.run(ctx, in, name, args...)
	}
	h := &Helm{Run: r2, Chart: "/opt/taisclann/helm/taisclann", Values: "/etc/taisclann/values.yaml", IngressNamespace: "traefik",
		ControlNamespace: "taisclann-control", ClusterCIDRs: []string{"10.42.0.0/16", "10.43.0.0/16"},
		ServiceAccountAnnotations: map[string]string{"eks.amazonaws.com/role-arn": "arn:aws:iam::1:role/taisclann-{{id}}"}}
	s := Spec{ID: "acme", PublicURL: "https://acme.taisclann.example.org", Image: "ghcr.io/x/taisclann", Version: "0.5.0",
		Env: map[string]string{"TAISCLANN_TENANT_ID": "acme", "TAISCLANN_KEY_PROVIDER": "aws-kms", "TAISCLANN_KEY_REF": "arn:k",
			"TAISCLANN_FEED_MIRROR": "http://m:9080", "AWS_REGION": "eu-west-2"},
		Secrets: map[string]string{"TAISCLANN_DB_KEY_WRAPPED": "aws-kms:v1:X", "TAISCLANN_SETUP_TOKEN": "TOK"}}
	if err := h.Apply(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	cmd := r.cmds[0]
	if !strings.HasPrefix(cmd, "helm upgrade --install taisclann /opt/taisclann/helm/taisclann --namespace taisclann-acme --create-namespace") ||
		strings.Index(cmd, "/etc/taisclann/values.yaml") > strings.Index(cmd, "taisclann-values-") {
		t.Fatal(cmd)
	}
	if strings.Contains(cmd, "TOK") || strings.Contains(cmd, "aws-kms:v1:X") {
		t.Fatal("secrets on the command line")
	}
	kp := values["keyProvider"].(map[string]any)
	if kp["wrappedKey"] != "aws-kms:v1:X" || kp["name"] != "aws-kms" || values["tenant"].(map[string]any)["id"] != "acme" {
		t.Fatal(values)
	}
	sa := values["serviceAccount"].(map[string]any)["annotations"].(map[string]any)
	if sa["eks.amazonaws.com/role-arn"] != "arn:aws:iam::1:role/taisclann-acme" {
		t.Fatal(sa)
	}
	np := values["networkPolicy"].(map[string]any)
	if np["controlNamespace"] != "taisclann-control" || len(np["egress"].(map[string]any)["clusterCIDRs"].([]any)) != 2 {
		t.Fatal(np)
	}
	extra, _ := json.Marshal(values["extraEnv"])
	if strings.Contains(string(extra), "TAISCLANN_TENANT_ID") || !strings.Contains(string(extra), "AWS_REGION") {
		t.Fatal(string(extra))
	}
	if r.cmds[1] != "kubectl label namespace taisclann-acme taisclann.io/tenant=acme --overwrite" {
		t.Fatal(r.cmds[1])
	}
	st, err := h.Status(context.Background(), "acme")
	if err != nil || !st.Running || st.URL != "https://taisclann.taisclann-acme.svc:8443" {
		t.Fatal(st, err)
	}
	_ = h.Suspend(context.Background(), "acme")
	if err := h.Remove(context.Background(), "acme"); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(r.cmds, "\n")
	for _, want := range []string{"scale statefulset taisclann --replicas=0", "helm uninstall taisclann --namespace taisclann-acme", "kubectl delete namespace taisclann-acme"} {
		if !strings.Contains(all, want) {
			t.Fatalf("missing %q in\n%s", want, all)
		}
	}
}

func TestMirror(t *testing.T) {
	var mu sync.Mutex
	hits := map[string]int{}
	var gotKey string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		if strings.Contains(r.URL.Path, "cves") {
			gotKey = r.Header.Get("apiKey")
		}
		n := hits[r.URL.Path]
		mu.Unlock()
		switch {
		case r.URL.Path == "/kev.json" && n > 1:
			w.WriteHeader(503)
		case r.URL.Path == "/kev.json":
			w.Write([]byte(`{"vulnerabilities":[]}`))
		case r.URL.Path == "/eol/nothing.json":
			w.WriteHeader(404)
		case strings.HasPrefix(r.URL.Path, "/eol/"):
			w.Write([]byte(`[{"cycle":"1"}]`))
		case r.URL.Path == "/nvd/cves/2.0":
			w.Write([]byte(`{"q":"` + r.URL.RawQuery + `"}`))
		}
	}))
	defer up.Close()
	now := time.Now()
	slept := time.Duration(0)
	m := &Mirror{KEVURL: up.URL + "/kev.json", EOLURL: up.URL + "/eol", NVDURL: up.URL + "/nvd", NVDAPIKey: "OPERATOR-KEY",
		now: func() time.Time { return now }, sleep: func(d time.Duration) { slept += d }}
	ts := httptest.NewServer(m)
	defer ts.Close()
	get := func(path string, hdr map[string]string) (int, string) {
		req, _ := http.NewRequest("GET", ts.URL+path, nil)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	for i := 0; i < 3; i++ {
		if c, b := get("/kev.json", nil); c != 200 || !strings.Contains(b, "vulnerabilities") {
			t.Fatal(c, b)
		}
	}
	if hits["/kev.json"] != 1 {
		t.Fatalf("KEV fetched %d times", hits["/kev.json"])
	}
	// Past its age the source is down: the last good copy is served.
	now = now.Add(7 * time.Hour)
	if c, _ := get("/kev.json", nil); c != 200 || hits["/kev.json"] != 2 {
		t.Fatal(c, hits["/kev.json"])
	}
	if c, _ := get("/eol/ubuntu.json", nil); c != 200 {
		t.Fatal(c)
	}
	if c, _ := get("/eol/nothing.json", nil); c != 502 {
		t.Fatal(c)
	}
	if c, _ := get("/eol/..%2Fsecret.json", nil); c != 404 {
		t.Fatal(c)
	}
	// NVD: the operator's key is used, a tenant's is not passed on, and
	// only known parameters go to NVD, in a fixed order, so answers are shared.
	c, b := get("/nvd/cves/2.0?startIndex=0&cpeName=cpe:2.3:a:x&evil=1", map[string]string{"apiKey": "TENANT-KEY"})
	if c != 200 || gotKey != "OPERATOR-KEY" || strings.Contains(b, "evil") {
		t.Fatal(c, b, gotKey)
	}
	get("/nvd/cves/2.0?cpeName=cpe:2.3:a:x&startIndex=0", nil)
	if hits["/nvd/cves/2.0"] != 1 {
		t.Fatalf("NVD asked %d times for the same query", hits["/nvd/cves/2.0"])
	}
	get("/nvd/cves/2.0?cpeName=cpe:2.3:a:y", nil)
	if slept == 0 {
		t.Fatal("no spacing between NVD requests")
	}
	if c, _ := get("/secret", nil); c != 404 {
		t.Fatal(c)
	}
}

// Two real instances run by the process driver: each answers as its own
// tenant over HTTPS, each refuses the other's tokens, and deleting one makes
// its data unreadable while the other carries on.
func TestProcessDriverInstances(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs taisclann")
	}
	bin := filepath.Join(t.TempDir(), "taisclann")
	build := exec.Command("go", "build", "-o", bin, "../../cmd/taisclann")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	keyDir := t.TempDir()
	kp := keys.NewFile(keyDir)
	drv := &Process{Binary: bin, Dir: t.TempDir(), BasePort: 18600,
		Env: map[string]string{"TAISCLANN_STORE": "memory", "TAISCLANN_KEY_DIR": keyDir}}
	p := &Plane{Store: store.NewMemory(), Keys: kp, Driver: drv, Health: HTTPHealth,
		Cfg: Config{BaseDomain: "localhost", Image: "unused", Version: "0.5.0", KeyProviderName: "file", AdminTokenHash: HashToken("x")}}
	ctx := context.Background()
	t.Cleanup(func() {
		for _, id := range []string{"acme", "pets"} {
			_ = drv.Remove(ctx, id)
		}
	})
	for _, id := range []string{"acme", "pets"} {
		if _, err := p.Create(ctx, NewTenant{ID: id, Name: id}, "test"); err != nil {
			t.Fatal(err)
		}
	}
	p.CheckHealth(ctx)
	for _, id := range []string{"acme", "pets"} {
		if got, _ := p.Get(ctx, id); !got.Healthy {
			t.Fatalf("%s not healthy: %s", id, got.HealthDetail)
		}
	}
	// Ask acme's port for pets' tenant: refused.
	st, _ := drv.Status(ctx, "acme")
	req, _ := http.NewRequest("GET", st.URL+"/api/health", nil)
	req.Header.Set("Taisclann-Tenant", "pets")
	hc := insecureClient()
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("want 421, got %d", resp.StatusCode)
	}

	acme, _ := p.Get(ctx, "acme")
	drv.mu.Lock()
	oldSpec := drv.specs["acme"]
	drv.mu.Unlock()
	if _, err := p.Delete(ctx, "acme", "acme", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(keyDir, acme.KeyRef+".kek")); !os.IsNotExist(err) {
		t.Fatal("key file left")
	}
	if s, _ := drv.Status(ctx, "acme"); s.Running {
		t.Fatal("still running")
	}
	// Starting the old instance again with its wrapped key now fails.
	err = drv.Apply(ctx, oldSpec)
	if err == nil || !strings.Contains(err.Error(), "destroyed") {
		t.Fatalf("an instance started after its key was destroyed: %v", err)
	}
	if got, _ := p.Get(ctx, "pets"); got.State != StateActive {
		t.Fatal(got)
	}
	p.CheckHealth(ctx)
	if got, _ := p.Get(ctx, "pets"); !got.Healthy {
		t.Fatal("pets went down with acme")
	}
}

func insecureClient() *http.Client {
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec
}
