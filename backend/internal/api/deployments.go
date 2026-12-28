package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"net"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/seal"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Deployments.
//
// An administrator picks servers (names, addresses, IP ranges or servers in
// the register), a collector that can reach them over SSH, and an account.
// The browser seals the account's password or key to that collector, so
// Taisclann never sees it. Taisclann makes a one-day enrolment key for just
// those servers, seals its code to the collector too, and queues the job;
// the collector copies the probe to each server, installs it and reports
// per server. Host keys seen are recorded, and a server whose key changes
// later is refused.

const maxDeployTargets = 2000

var hostRe2 = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.\-]{0,252})$`)

// expandTargets turns names, addresses and IPv4 ranges into hosts.
func expandTargets(hosts, ranges []string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	add := func(h string) error {
		h = strings.TrimSpace(strings.ToLower(h))
		if h == "" || seen[h] {
			return nil
		}
		if net.ParseIP(h) == nil && !hostRe2.MatchString(h) {
			return fmt.Errorf("%q is not a host name or IP address", h)
		}
		seen[h] = true
		out = append(out, h)
		if len(out) > maxDeployTargets {
			return fmt.Errorf("deploy to at most %d servers at once", maxDeployTargets)
		}
		return nil
	}
	for _, h := range hosts {
		for _, f := range strings.FieldsFunc(h, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == ';' }) {
			if err := add(f); err != nil {
				return nil, err
			}
		}
	}
	for _, r := range ranges {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		_, n, err := net.ParseCIDR(r)
		if err != nil || n.IP.To4() == nil {
			return nil, fmt.Errorf("%q is not an IPv4 range such as 10.0.1.0/24", r)
		}
		ones, _ := n.Mask.Size()
		if ones < 22 {
			return nil, fmt.Errorf("%s is larger than a /22 (1,024 addresses): split it", r)
		}
		start := ipToInt(n.IP.To4())
		size := uint32(1) << (32 - ones)
		for i := uint32(0); i < size; i++ {
			if size > 2 && (i == 0 || i == size-1) {
				continue // network and broadcast addresses
			}
			if err := add(intToIP(start + i).String()); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

func ipToInt(ip net.IP) uint32 {
	return uint32(ip[0])<<24 | uint32(ip[1])<<16 | uint32(ip[2])<<8 | uint32(ip[3])
}

func intToIP(n uint32) net.IP { return net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n)) }

func hostKeyID(addr string) string {
	h := sha256.Sum256([]byte(strings.ToLower(addr)))
	return hex.EncodeToString(h[:12])
}

func deploymentView(d store.Doc) map[string]any {
	v := map[string]any{"id": d.ID}
	for _, k := range []string{"collectorId", "collectorName", "port", "user", "auth", "sudo", "group", "url", "status", "createdAt", "createdBy",
		"startedAt", "finishedAt", "targets", "counts", "keyId"} {
		if x, ok := d.Data[k]; ok {
			v[k] = x
		}
	}
	return v
}

func countTargets(targets []any) map[string]any {
	c := map[string]float64{"pending": 0, "running": 0, "succeeded": 0, "failed": 0}
	for _, t := range targets {
		if m, ok := t.(map[string]any); ok {
			c[str(m["status"])]++
		}
	}
	out := map[string]any{}
	for k, v := range c {
		out[k] = v
	}
	return out
}

func (s *Server) listDeployments(w http.ResponseWriter, r *http.Request) {
	docs, err := store.ListAll(r.Context(), s.Store, model.CollDeployments, store.ListOptions{})
	if err != nil {
		storeErr(w, err)
		return
	}
	sort.Slice(docs, func(a, b int) bool { return str(docs[a].Data["createdAt"]) > str(docs[b].Data["createdAt"]) })
	out := make([]map[string]any, 0, len(docs))
	for i, d := range docs {
		if i >= 100 {
			break
		}
		v := deploymentView(d)
		if r.URL.Query().Get("full") != "1" {
			delete(v, "targets")
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) getDeployment(w http.ResponseWriter, r *http.Request) {
	d, err := s.Store.Get(r.Context(), model.CollDeployments, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, deploymentView(d))
}

// createDeployment checks a deployment and keeps it as a draft until the
// browser has sealed the credentials to the collector.
func (s *Server) createDeployment(w http.ResponseWriter, r *http.Request) {
	var b struct {
		CollectorID string   `json:"collectorId"`
		Port        int      `json:"port"`
		User        string   `json:"user"`
		Auth        string   `json:"auth"` // password | key
		Sudo        bool     `json:"sudo"`
		Group       string   `json:"group"`
		URL         string   `json:"url"`
		Hosts       []string `json:"hosts"`
		Ranges      []string `json:"ranges"`
		FactSheets  []string `json:"factSheets"`
	}
	if !readJSON(w, r, &b, 1<<20) {
		return
	}
	ctx := r.Context()
	c, err := s.Store.Get(ctx, model.CollCollectors, b.CollectorID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "choose a collector that can reach the servers")
		return
	}
	if str(c.Data["sealingKey"]) == "" || str(c.Data["status"]) == "disabled" {
		writeErr(w, http.StatusBadRequest, "that collector has not joined, or is disabled")
		return
	}
	if b.Port == 0 {
		b.Port = 22
	}
	if b.Port < 1 || b.Port > 65535 {
		writeErr(w, http.StatusBadRequest, "the SSH port is 1 to 65535")
		return
	}
	b.User = strings.TrimSpace(b.User)
	if b.User == "" || len(b.User) > 64 || strings.ContainsAny(b.User, " '\"`$;\\") {
		writeErr(w, http.StatusBadRequest, "give the account to sign in with")
		return
	}
	if b.Auth != "key" {
		b.Auth = "password"
	}
	b.URL = strings.TrimRight(strings.TrimSpace(b.URL), "/")
	if !strings.HasPrefix(b.URL, "https://") || strings.ContainsAny(b.URL, " '\"`$;\\") {
		writeErr(w, http.StatusBadRequest, "give Taisclann's https:// address as the servers reach it")
		return
	}
	if b.Group == "" {
		b.Group = defaultGroup
	} else if _, err := s.Store.Get(ctx, model.CollAgentGroups, b.Group); err != nil && b.Group != defaultGroup {
		writeErr(w, http.StatusBadRequest, "no such group")
		return
	}
	hosts := append([]string{}, b.Hosts...)
	for _, id := range b.FactSheets {
		fs, err := s.Store.Get(ctx, "server", id)
		if err != nil {
			continue
		}
		hosts = append(hosts, firstNonEmpty(str(fs.Data["ipAddress"]), str(fs.Data["fqdn"]), str(fs.Data["name"])))
	}
	targets, err := expandTargets(hosts, b.Ranges)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(targets) == 0 {
		writeErr(w, http.StatusBadRequest, "name at least one server")
		return
	}
	ts := make([]any, 0, len(targets))
	for _, t := range targets {
		ts = append(ts, map[string]any{"host": t, "status": "pending"})
	}
	d, err := s.Store.Create(ctx, model.CollDeployments, "", map[string]any{
		"collectorId": c.ID, "collectorName": c.Data["name"], "port": float64(b.Port), "user": b.User, "auth": b.Auth, "sudo": b.Sudo,
		"group": b.Group, "url": b.URL, "status": "draft", "targets": ts, "counts": countTargets(ts),
		"createdAt": time.Now().UTC().Format(time.RFC3339), "createdBy": principal(r).Name}, principal(r).UserID)
	if err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"deployment": deploymentView(d), "sealingKey": c.Data["sealingKey"]})
}

// startDeployment takes the sealed credentials and queues the job.
func (s *Server) startDeployment(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Secrets map[string]*seal.Envelope `json:"secrets"`
	}
	if !readJSON(w, r, &b, 1<<20) {
		return
	}
	ctx := r.Context()
	d, err := s.Store.Get(ctx, model.CollDeployments, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	if str(d.Data["status"]) != "draft" {
		writeErr(w, http.StatusConflict, "this deployment has already started")
		return
	}
	c, err := s.Store.Get(ctx, model.CollCollectors, str(d.Data["collectorId"]))
	if err != nil {
		storeErr(w, err)
		return
	}
	pub, err := seal.DecodePublic(str(c.Data["sealingKey"]))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "the collector has not joined")
		return
	}
	kid := seal.Fingerprint(pub.Bytes())
	secrets := map[string]any{}
	for k, e := range b.Secrets {
		if !slices.Contains([]string{"password", "privateKey", "passphrase"}, k) || e == nil {
			continue
		}
		if !e.Valid() || e.KID != kid {
			writeErr(w, http.StatusBadRequest, "the "+k+" was not sealed to this deployment's collector: enter it again")
			return
		}
		secrets[k] = e
	}
	need := "password"
	if str(d.Data["auth"]) == "key" {
		need = "privateKey"
	}
	if secrets[need] == nil {
		writeErr(w, http.StatusBadRequest, "enter the "+map[string]string{"password": "password", "privateKey": "private key"}[need])
		return
	}
	targets := toAnySlice(d.Data["targets"])
	key, code, status, err := s.newProbeKey(r, probeKeyRequest{Name: "Deployment " + d.ID[:8], Source: "probes", Days: 1,
		MaxHosts: len(targets), Group: str(d.Data["group"])}, d.ID)
	if err != nil {
		writeErr(w, status, err.Error())
		return
	}
	sealed, err := seal.Seal(pub, "deploy:"+d.ID+"/code", code)
	if err != nil {
		storeErr(w, err)
		return
	}
	builds := map[string]any{}
	for _, t := range probeTargets {
		if t.os == "windows" {
			continue // Windows servers fetch the probe from Taisclann themselves
		}
		if u, ok := s.build(t.os, t.arch); ok {
			builds[t.os+"/"+t.arch] = u.SHA256
		}
	}
	d.Data["secrets"] = secrets
	d.Data["sealedCode"] = sealed
	d.Data["builds"] = builds
	d.Data["keyId"] = key.ID
	d.Data["status"] = "queued"
	d.Data["queuedAt"] = time.Now().UTC().Format(time.RFC3339)
	if _, err := s.Store.Update(ctx, model.CollDeployments, d.ID, d.Data, 0, principal(r).UserID); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "deployment.start", model.CollDeployments, d.ID, "", nil, map[string]any{"collector": c.Data["name"], "servers": len(targets),
		"user": d.Data["user"], "group": d.Data["group"]})
	s.agents.signal(c.ID)
	writeJSON(w, http.StatusOK, deploymentView(d))
}

func (s *Server) cancelDeployment(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, err := s.Store.Get(ctx, model.CollDeployments, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	switch str(d.Data["status"]) {
	case "draft", "queued", "running":
	default:
		writeErr(w, http.StatusConflict, "this deployment has finished")
		return
	}
	d.Data["status"] = "cancelled"
	delete(d.Data, "secrets")
	delete(d.Data, "sealedCode")
	s.revokeDeploymentKey(ctx, d)
	if _, err := s.Store.Update(ctx, model.CollDeployments, d.ID, d.Data, 0, principal(r).UserID); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "deployment.cancel", model.CollDeployments, d.ID, "", nil, nil)
	writeJSON(w, http.StatusOK, deploymentView(d))
}

func (s *Server) revokeDeploymentKey(ctx context.Context, d store.Doc) {
	if k, err := s.Store.Get(ctx, model.CollProbeKeys, str(d.Data["keyId"])); err == nil {
		k.Data["revoked"] = true
		delete(k.Data, "secretHash")
		_, _ = s.Store.Update(ctx, model.CollProbeKeys, k.ID, k.Data, 0, "system")
	}
}

// forgetHostKey lets a rebuilt server be deployed to again.
func (s *Server) forgetHostKey(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	if !readJSON(w, r, &b, 0) {
		return
	}
	if b.Port == 0 {
		b.Port = 22
	}
	addr := net.JoinHostPort(strings.ToLower(strings.TrimSpace(b.Host)), strconv.Itoa(b.Port))
	if err := s.Store.Delete(r.Context(), model.CollHostKeys, hostKeyID(addr)); err != nil && !errors.Is(err, store.ErrNotFound) {
		storeErr(w, err)
		return
	}
	s.audit(r, "host-key.forget", model.CollHostKeys, hostKeyID(addr), addr, nil, nil)
	w.WriteHeader(http.StatusNoContent)
}

// agentDeployments are the queued jobs for a collector's configuration.
func (s *Server) agentDeployments(ctx context.Context, collectorID string) []map[string]any {
	docs, _ := store.ListAll(ctx, s.Store, model.CollDeployments, store.ListOptions{Filter: map[string]string{"collectorId": collectorID, "status": "queued"}})
	out := []map[string]any{}
	for _, d := range docs {
		port := int(numOf(d.Data["port"]))
		var hosts []string
		known := map[string]string{}
		for _, t := range toAnySlice(d.Data["targets"]) {
			m, _ := t.(map[string]any)
			h := str(m["host"])
			hosts = append(hosts, h)
			addr := net.JoinHostPort(h, strconv.Itoa(port))
			if k, err := s.Store.Get(ctx, model.CollHostKeys, hostKeyID(addr)); err == nil {
				known[addr] = str(k.Data["fingerprint"])
			}
		}
		out = append(out, map[string]any{"id": d.ID, "port": port, "user": d.Data["user"], "sudo": d.Data["sudo"], "url": d.Data["url"],
			"certSha256": s.TLSCertSHA256, "secrets": d.Data["secrets"], "code": d.Data["sealedCode"], "hosts": hosts,
			"knownHostKeys": known, "builds": d.Data["builds"]})
	}
	return out
}

// markDeploymentsHanded moves handed-out jobs to running.
func (s *Server) markDeploymentsHanded(ctx context.Context, collectorID string, jobs []map[string]any) {
	for _, j := range jobs {
		if d, err := s.Store.Get(ctx, model.CollDeployments, str(j["id"])); err == nil && str(d.Data["status"]) == "queued" {
			d.Data["status"] = "running"
			d.Data["startedAt"] = time.Now().UTC().Format(time.RFC3339)
			delete(d.Data, "secrets") // the collector has them now
			delete(d.Data, "sealedCode")
			_, _ = s.Store.Update(ctx, model.CollDeployments, d.ID, d.Data, 0, "collector:"+collectorID)
		}
	}
}

// agentDeploymentReport takes a collector's progress, per server.
func (s *Server) agentDeploymentReport(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Host     string `json:"host"`
		Status   string `json:"status"`
		Detail   string `json:"detail"`
		OS       string `json:"os"`
		HostKey  string `json:"hostKey"`
		Finished bool   `json:"finished"`
	}
	if !readJSON(w, r, &b, 64<<10) {
		return
	}
	ctx := r.Context()
	p := principal(r)
	s.deployMu.Lock()
	defer s.deployMu.Unlock()
	d, err := s.Store.Get(ctx, model.CollDeployments, r.PathValue("id"))
	if err != nil || str(d.Data["collectorId"]) != p.CollectorID {
		writeErr(w, http.StatusNotFound, "no such deployment for this collector")
		return
	}
	cancelled := str(d.Data["status"]) == "cancelled"
	now := time.Now().UTC().Format(time.RFC3339)
	if b.Finished {
		if !cancelled {
			d.Data["status"] = "finished"
		}
		d.Data["finishedAt"] = now
		s.revokeDeploymentKey(ctx, d)
	} else {
		targets := toAnySlice(d.Data["targets"])
		for _, t := range targets {
			m, _ := t.(map[string]any)
			if str(m["host"]) != b.Host {
				continue
			}
			switch b.Status {
			case "running", "succeeded", "failed":
				m["status"] = b.Status
			}
			m["detail"] = truncate(b.Detail, 1600)
			if b.OS != "" {
				m["os"] = truncate(b.OS, 20)
			}
			if b.Status == "running" {
				m["startedAt"] = now
			} else {
				m["finishedAt"] = now
			}
			if b.HostKey != "" && len(b.HostKey) < 120 {
				m["hostKey"] = b.HostKey
				addr := net.JoinHostPort(b.Host, strconv.Itoa(int(numOf(d.Data["port"]))))
				id := hostKeyID(addr)
				if _, err := s.Store.Get(ctx, model.CollHostKeys, id); errors.Is(err, store.ErrNotFound) {
					_, _ = s.Store.Create(ctx, model.CollHostKeys, id, map[string]any{"address": addr, "fingerprint": b.HostKey,
						"firstSeen": now, "deploymentId": d.ID}, "collector:"+p.CollectorID)
				}
			}
		}
		d.Data["targets"] = targets
		d.Data["counts"] = countTargets(targets)
	}
	if _, err := s.Store.Update(ctx, model.CollDeployments, d.ID, d.Data, 0, "collector:"+p.CollectorID); err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cancel": cancelled})
}

// deploymentRoutes are the routes of this component (see modules.go).
func (s *Server) deploymentRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/deployments", need(auth.PermReview, s.listDeployments))
	mux.HandleFunc("GET /api/deployments/{id}", need(auth.PermReview, s.getDeployment))
	mux.HandleFunc("POST /api/deployments", need(auth.PermCollectors, s.createDeployment))
	mux.HandleFunc("POST /api/deployments/{id}/start", need(auth.PermCollectors, s.startDeployment))
	mux.HandleFunc("POST /api/deployments/{id}/cancel", need(auth.PermCollectors, s.cancelDeployment))
	mux.HandleFunc("POST /api/host-keys/forget", need(auth.PermCollectors, s.forgetHostKey))
	mux.HandleFunc("POST /api/collector/deployments/{id}", agentOnly(s.agentDeploymentReport))
}
