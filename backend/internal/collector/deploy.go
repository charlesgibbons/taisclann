package collector

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/deploy"
	"github.com/charlesgibbons/taisclann/backend/internal/seal"
)

// deployment is a probe deployment Taisclann asks this collector to run.
type deployment struct {
	ID            string                   `json:"id"`
	Port          int                      `json:"port"`
	User          string                   `json:"user"`
	Sudo          bool                     `json:"sudo"`
	URL           string                   `json:"url"`
	CertSHA256    string                   `json:"certSha256"`
	Secrets       map[string]seal.Envelope `json:"secrets"`
	Code          seal.Envelope            `json:"code"`
	Hosts         []string                 `json:"hosts"`
	KnownHostKeys map[string]string        `json:"knownHostKeys"`
	Builds        map[string]string        `json:"builds"` // os/arch -> SHA-256
}

var deploymentsSeen sync.Map

func (a *Agent) handleDeployments(ctx context.Context, cfg agentConfig) {
	for _, d := range cfg.Deployments {
		if _, seen := deploymentsSeen.LoadOrStore(d.ID, true); seen {
			continue
		}
		a.wg.Add(1)
		go func(d deployment) {
			defer a.wg.Done()
			a.runDeployment(ctx, d)
		}(d)
	}
}

func (a *Agent) runDeployment(ctx context.Context, d deployment) {
	slog.Info("deploying the probe", "deployment", d.ID, "servers", len(d.Hosts))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	report := func(body map[string]any) {
		var res struct {
			Cancel bool `json:"cancel"`
		}
		if err := a.client.Do(ctx, http.MethodPost, "/api/collector/deployments/"+d.ID, body, &res); err != nil {
			slog.Warn("could not report deployment progress", "err", err)
		} else if res.Cancel {
			cancel()
		}
	}
	open := func(name string, e seal.Envelope) string {
		v, err := seal.Open(a.sealKey, "deploy:"+d.ID+"/"+name, e)
		if err != nil {
			return ""
		}
		return v
	}
	code := open("code", d.Code)
	job := deploy.Job{ID: d.ID, Port: d.Port, User: d.User, Sudo: d.Sudo, URL: d.URL, CertSHA256: d.CertSHA256, Code: code,
		KnownHostKeys: d.KnownHostKeys}
	if e, ok := d.Secrets["password"]; ok {
		job.Password = open("password", e)
	}
	if e, ok := d.Secrets["privateKey"]; ok {
		job.PrivateKey = open("privateKey", e)
	}
	if e, ok := d.Secrets["passphrase"]; ok {
		job.Passphrase = open("passphrase", e)
	}
	if code == "" || (job.Password == "" && job.PrivateKey == "") {
		for _, h := range d.Hosts {
			report(map[string]any{"host": h, "status": "failed", "detail": "the collector could not open the sealed credentials: they were sealed to another key. Start the deployment again"})
		}
		report(map[string]any{"finished": true})
		return
	}
	var mu sync.Mutex
	builds := map[string][]byte{}
	job.Build = func(ctx context.Context, goos, arch string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		key := goos + "/" + arch
		if b, ok := builds[key]; ok {
			return b, nil
		}
		want := d.Builds[key]
		if want == "" {
			return nil, fmt.Errorf("Taisclann has no probe build for %s", key)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.client.BaseURL+"/api/probe/download/"+key, nil)
		if err != nil {
			return nil, err
		}
		resp, err := a.client.HTTP.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("downloading the probe: %s", resp.Status)
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 200<<20))
		if err != nil {
			return nil, err
		}
		if err := deploy.CheckBuild(b, want); err != nil {
			return nil, err
		}
		builds[key] = b
		return b, nil
	}
	start := time.Now()
	job.Run(ctx, d.Hosts, func(r deploy.Result) {
		report(map[string]any{"host": r.Host, "status": r.Status, "detail": r.Detail, "os": r.OS, "hostKey": r.HostKey})
	})
	report(map[string]any{"finished": true})
	slog.Info("deployment finished", "deployment", d.ID, "took", time.Since(start).Round(time.Second).String())
}
