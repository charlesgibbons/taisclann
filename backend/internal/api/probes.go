package api

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/probe"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Probes.
//
// A probe runs on a server and reports that server. An administrator makes
// an enrolment key, which gives a code: tcpe_<key id>.<secret>[.<pin>].
// Unlike a collector's join code it can be used on many hosts (it goes into
// configuration management), until it expires, is revoked or reaches its
// host limit. Taisclann keeps only the secret's SHA-256.
//
// On enrolment each host sends its own Ed25519 public key and a host ID
// derived from its machine identifier. From then on it signs a fresh
// challenge for a 15-minute token that can only send items whose keys start
// with host:<its host ID>, to its key's source. A leaked token or identity
// can therefore only ever speak for that one host.

const (
	probeTokenPrefix = "tcpt_"
	probeTokenTTL    = 15 * time.Minute
)

var (
	hostIDRe     = regexp.MustCompile(`^[0-9a-f]{20}$`)
	probeOnline  = 26 * time.Hour // probes run every few hours, not continuously
	errBadEnrol  = errors.New("enrolment code not recognised, revoked, expired or used up: ask an administrator for a new one")
	probeSources = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,40}$`)
)

type probeToken struct {
	probeID string
	expires time.Time
}

type probeState struct {
	mu         sync.Mutex
	tokens     map[string]probeToken
	challenges map[string]probeToken
}

func newProbeState() *probeState {
	return &probeState{tokens: map[string]probeToken{}, challenges: map[string]probeToken{}}
}

func (p *probeState) prune(now time.Time) {
	for k, t := range p.tokens {
		if now.After(t.expires) {
			delete(p.tokens, k)
		}
	}
	for k, t := range p.challenges {
		if now.After(t.expires) {
			delete(p.challenges, k)
		}
	}
}

func (p *probeState) revoke(probeID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, t := range p.tokens {
		if t.probeID == probeID {
			delete(p.tokens, k)
		}
	}
}

func (s *Server) probePrincipal(ctx context.Context, raw string) (*Principal, error) {
	s.probes.mu.Lock()
	t, ok := s.probes.tokens[hashB64(raw)]
	s.probes.mu.Unlock()
	if !ok || time.Now().After(t.expires) {
		return nil, errBadToken
	}
	d, err := s.Store.Get(ctx, model.CollProbes, t.probeID)
	if err != nil || str(d.Data["status"]) == "disabled" {
		return nil, errBadToken
	}
	return &Principal{UserID: "probe:" + d.ID, Name: "Probe on " + str(d.Data["hostname"]),
		Perms: auth.PermissionSet{auth.PermIngest}, ProbeID: d.ID, ProbeHost: str(d.Data["hostId"]), ProbeSource: str(d.Data["source"])}, nil
}

// checkProbeBatch makes sure a probe sends only its own host's items.
func checkProbeBatch(p *Principal, source string, req ingestRequest) error {
	if source != p.ProbeSource {
		return fmt.Errorf("this probe sends to %s, not %s", p.ProbeSource, source)
	}
	prefix := probe.HostKey(p.ProbeHost)
	if req.KeyPrefix != prefix {
		return fmt.Errorf("a probe's batches must set keyPrefix to %s", prefix)
	}
	for i, it := range req.Items {
		if it.Key != prefix && !strings.HasPrefix(it.Key, prefix+":") {
			return fmt.Errorf("item %d: a probe may only send items for its own host (%s…)", i, prefix)
		}
	}
	return nil
}

// touchProbe records a probe's run.
func (s *Server) touchProbe(ctx context.Context, id string, req ingestRequest, res ingestResult) {
	d, err := s.Store.Get(ctx, model.CollProbes, id)
	if err != nil {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	d.Data["lastSeen"] = now
	d.Data["lastRunId"] = req.RunID
	d.Data["lastResult"] = map[string]any{"new": res.New, "updated": res.Updated, "unchanged": res.Unchanged,
		"missing": res.Missing, "relations": res.Relations, "errors": len(res.Errors)}
	var warns []any
	for i, w := range req.Warnings {
		if i >= 20 {
			break
		}
		warns = append(warns, truncate(w, 300))
	}
	d.Data["warnings"] = warns
	for _, it := range req.Items {
		if it.Type == "server" && it.Key == probe.HostKey(str(d.Data["hostId"])) {
			for k, dst := range map[string]string{"name": "hostname", "os": "os", "osVersion": "osVersion", "probeVersion": "version", "ipAddress": "ipAddress"} {
				if v, ok := it.Data[k].(string); ok && v != "" {
					d.Data[dst] = truncate(v, 120)
				}
			}
		}
	}
	_, _ = s.Store.Update(ctx, model.CollProbes, id, d.Data, 0, "probe:"+id)
}

// probeStatus: online (checked in within the last 45 minutes), reporting
// (reported within a day: a probe from before check-ins), silent, enrolled
// (never reported), disabled or removed.
func probeStatus(d store.Doc, now time.Time) string {
	switch str(d.Data["status"]) {
	case "disabled", "removed":
		return str(d.Data["status"])
	}
	if c, err := time.Parse(time.RFC3339, str(d.Data["lastCheck"])); err == nil && now.Sub(c) <= 45*time.Minute {
		return "online"
	}
	last, err := time.Parse(time.RFC3339, str(d.Data["lastSeen"]))
	if err != nil {
		if _, err := time.Parse(time.RFC3339, str(d.Data["lastCheck"])); err == nil {
			return "silent"
		}
		return "enrolled"
	}
	if now.Sub(last) <= probeOnline {
		return "reporting"
	}
	return "silent"
}

func probeView(d store.Doc, now time.Time) map[string]any {
	v := map[string]any{"id": d.ID, "status": probeStatus(d, now)}
	v["group"] = firstNonEmpty(str(d.Data["group"]), defaultGroup)
	v["commands"] = toAnySlice(d.Data["commands"])
	v["history"] = toAnySlice(d.Data["history"])
	for _, k := range []string{"hostname", "hostId", "os", "osVersion", "ipAddress", "version", "source", "keyId", "keyName",
		"enrolledAt", "lastSeen", "lastCheck", "lastResult", "warnings", "keyChangedAt", "enrolIp", "platform", "updateOffered", "deploymentId"} {
		if x, ok := d.Data[k]; ok {
			v[k] = x
		}
	}
	return v
}

func keyView(d store.Doc, now time.Time) map[string]any {
	v := map[string]any{"id": d.ID}
	v["group"] = firstNonEmpty(str(d.Data["group"]), defaultGroup)
	for _, k := range []string{"name", "source", "expiresAt", "maxHosts", "used", "createdAt", "revoked", "lastUsed", "deploymentId"} {
		if x, ok := d.Data[k]; ok {
			v[k] = x
		}
	}
	exp, _ := time.Parse(time.RFC3339, str(d.Data["expiresAt"]))
	state := "active"
	switch {
	case d.Data["revoked"] == true:
		state = "revoked"
	case now.After(exp):
		state = "expired"
	case numOf(d.Data["maxHosts"]) > 0 && numOf(d.Data["used"]) >= numOf(d.Data["maxHosts"]):
		state = "used up"
	}
	v["state"] = state
	return v
}

func numOf(v any) float64 {
	switch t := v.(type) {
	case float64:
		return t
	case int:
		return float64(t)
	}
	return 0
}

func (s *Server) listProbes(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	now := time.Now().UTC()
	probes, err := store.ListAll(ctx, s.Store, model.CollProbes, store.ListOptions{})
	if err != nil {
		storeErr(w, err)
		return
	}
	keys, err := store.ListAll(ctx, s.Store, model.CollProbeKeys, store.ListOptions{})
	if err != nil {
		storeErr(w, err)
		return
	}
	sort.Slice(probes, func(a, b int) bool { return str(probes[a].Data["hostname"]) < str(probes[b].Data["hostname"]) })
	sort.Slice(keys, func(a, b int) bool { return str(keys[a].Data["createdAt"]) > str(keys[b].Data["createdAt"]) })
	ps := make([]map[string]any, 0, len(probes))
	for _, d := range probes {
		ps = append(ps, probeView(d, now))
	}
	ks := make([]map[string]any, 0, len(keys))
	for _, d := range keys {
		ks = append(ks, keyView(d, now))
	}
	writeJSON(w, http.StatusOK, map[string]any{"probes": ps, "keys": ks, "pinned": s.TLSPin != "", "downloads": s.probeDownloads(),
		"serverVersion": Version, "curlPin": curlPin(s.TLSPin)})
}

// probeDownloads lists the builds this server can hand out.
func (s *Server) probeDownloads() []map[string]any {
	out := []map[string]any{}
	if s.Cfg.ProbeDir == "" {
		return out
	}
	for _, t := range probeTargets {
		if st, err := os.Stat(filepath.Join(s.Cfg.ProbeDir, t.file)); err == nil {
			out = append(out, map[string]any{"os": t.os, "arch": t.arch, "label": t.label, "size": st.Size(),
				"path": "/api/probe/download/" + t.os + "/" + t.arch})
		}
	}
	return out
}

var probeTargets = []struct{ os, arch, file, label string }{
	{"linux", "amd64", "taisclann-probe-linux-amd64", "Linux (x86-64)"},
	{"linux", "arm64", "taisclann-probe-linux-arm64", "Linux (ARM64)"},
	{"windows", "amd64", "taisclann-probe-windows-amd64.exe", "Windows (x64)"},
	{"windows", "arm64", "taisclann-probe-windows-arm64.exe", "Windows (ARM64)"},
	{"darwin", "arm64", "taisclann-probe-darwin-arm64", "macOS (Apple silicon)"},
	{"darwin", "amd64", "taisclann-probe-darwin-amd64", "macOS (Intel)"},
}

func (s *Server) createProbeKey(w http.ResponseWriter, r *http.Request) {
	var b probeKeyRequest
	if !readJSON(w, r, &b, 0) {
		return
	}
	key, code, status, err := s.newProbeKey(r, b, "")
	if err != nil {
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"key": keyView(key, time.Now().UTC()), "code": code, "curlPin": curlPin(s.TLSPin)})
}

type probeKeyRequest struct {
	Name     string `json:"name"`
	Source   string `json:"source"`
	Days     int    `json:"days"`
	MaxHosts int    `json:"maxHosts"`
	Group    string `json:"group"`
}

// newProbeKey makes an enrolment key and returns it with its code.
func (s *Server) newProbeKey(r *http.Request, b probeKeyRequest, deploymentID string) (store.Doc, string, int, error) {
	bad := func(msg string) (store.Doc, string, int, error) {
		return store.Doc{}, "", http.StatusBadRequest, errors.New(msg)
	}
	b.Name = strings.TrimSpace(b.Name)
	if !collectorNameRe.MatchString(b.Name) {
		return bad("name the key with letters, digits, spaces, dots, dashes or underscores (up to 60)")
	}
	if b.Source == "" {
		b.Source = "probes"
	}
	if !probeSources.MatchString(b.Source) {
		return bad("the source is 2-41 lowercase letters, digits, - or _")
	}
	if b.Days <= 0 {
		b.Days = 30
	}
	if b.Days > 365 {
		return bad("an enrolment key lasts at most 365 days")
	}
	if b.MaxHosts < 0 || b.MaxHosts > 100000 {
		return bad("the host limit is 0 (none) to 100000")
	}
	ctx := r.Context()
	if b.Group == "" {
		b.Group = defaultGroup
	}
	if b.Group == defaultGroup {
		s.group(ctx, defaultGroup)
	} else if _, err := s.Store.Get(ctx, model.CollAgentGroups, b.Group); err != nil {
		return bad("no such group: " + b.Group)
	}
	if src, err := s.Store.Get(ctx, model.CollSources, b.Source); err == nil && (str(src.Data["collectorId"]) != "" || str(src.Data["adapter"]) != "") {
		return store.Doc{}, "", http.StatusConflict, errors.New("the source " + b.Source + " belongs to a connection; choose another name")
	}
	secret := randomB64(32)
	now := time.Now().UTC()
	data := map[string]any{
		"name": b.Name, "source": b.Source, "maxHosts": float64(b.MaxHosts), "used": float64(0), "group": b.Group,
		"secretHash": hashB64(secret), "createdAt": now.Format(time.RFC3339),
		"expiresAt": now.Add(time.Duration(b.Days) * 24 * time.Hour).Format(time.RFC3339)}
	if deploymentID != "" {
		data["deploymentId"] = deploymentID
	}
	d, err := s.Store.Create(ctx, model.CollProbeKeys, "", data, principal(r).UserID)
	if err != nil {
		return store.Doc{}, "", http.StatusInternalServerError, err
	}
	if _, err := s.ensureSource(ctx, b.Source, "Taisclann probes"); err != nil {
		return store.Doc{}, "", http.StatusInternalServerError, err
	}
	code := probe.EnrolPrefix + d.ID + "." + secret
	if s.TLSPin != "" {
		code += "." + s.TLSPin
	}
	s.audit(r, "probe-key.create", model.CollProbeKeys, d.ID, b.Name, nil, map[string]any{"source": b.Source, "days": b.Days, "maxHosts": b.MaxHosts, "group": b.Group})
	return d, code, 0, nil
}

// curlPin turns the pin into curl's --pinnedpubkey form.
func curlPin(pin string) string {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(pin, "sha256-"))
	if pin == "" || err != nil {
		return ""
	}
	return "sha256//" + base64.StdEncoding.EncodeToString(raw)
}

func (s *Server) revokeProbeKey(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, err := s.Store.Get(ctx, model.CollProbeKeys, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	d.Data["revoked"] = true
	delete(d.Data, "secretHash")
	if _, err := s.Store.Update(ctx, model.CollProbeKeys, d.ID, d.Data, 0, principal(r).UserID); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "probe-key.revoke", model.CollProbeKeys, d.ID, str(d.Data["name"]), nil, nil)
	writeJSON(w, http.StatusOK, keyView(d, time.Now().UTC()))
}

func (s *Server) updateProbe(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Disabled *bool `json:"disabled"`
	}
	if !readJSON(w, r, &b, 0) {
		return
	}
	ctx := r.Context()
	d, err := s.Store.Get(ctx, model.CollProbes, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	if b.Disabled != nil {
		if *b.Disabled {
			d.Data["status"] = "disabled"
			s.probes.revoke(d.ID)
		} else {
			d.Data["status"] = "enrolled"
		}
	}
	if _, err := s.Store.Update(ctx, model.CollProbes, d.ID, d.Data, 0, principal(r).UserID); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "probe.update", model.CollProbes, d.ID, str(d.Data["hostname"]), nil, map[string]any{"status": d.Data["status"]})
	writeJSON(w, http.StatusOK, probeView(d, time.Now().UTC()))
}

func (s *Server) deleteProbe(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, err := s.Store.Get(ctx, model.CollProbes, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	s.probes.revoke(d.ID)
	if err := s.Store.Delete(ctx, model.CollProbes, d.ID); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "probe.delete", model.CollProbes, d.ID, str(d.Data["hostname"]), nil, nil)
	w.WriteHeader(http.StatusNoContent)
}

// Public endpoints the probe calls, rate-limited per address.

func (s *Server) probeEnrol(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Code      string `json:"code"`
		HostID    string `json:"hostId"`
		Hostname  string `json:"hostname"`
		OS        string `json:"os"`
		Version   string `json:"version"`
		PublicKey string `json:"publicKey"`
	}
	if !readJSON(w, r, &b, 16<<10) {
		return
	}
	ip := s.clientIP(r)
	if s.limiter.Blocked("probe-enrol:"+ip, 10) {
		writeErr(w, http.StatusTooManyRequests, "too many failed enrolments from this address; wait 15 minutes")
		return
	}
	fail := func() {
		s.limiter.Fail("probe-enrol:" + ip)
		writeErr(w, http.StatusUnauthorized, errBadEnrol.Error())
	}
	keyID, secret, _, err := probe.ParseEnrolCode(b.Code)
	if err != nil {
		fail()
		return
	}
	if !hostIDRe.MatchString(b.HostID) {
		writeErr(w, http.StatusBadRequest, "hostId must be the probe's 20-character host ID")
		return
	}
	pub, err := base64.RawURLEncoding.DecodeString(b.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		writeErr(w, http.StatusBadRequest, "publicKey must be an Ed25519 public key, base64url")
		return
	}
	ctx := r.Context()
	s.setupMu.Lock() // serialise enrolments so host limits hold
	defer s.setupMu.Unlock()
	k, err := s.Store.Get(ctx, model.CollProbeKeys, keyID)
	if err != nil || str(k.Data["secretHash"]) == "" || k.Data["revoked"] == true {
		fail()
		return
	}
	exp, _ := time.Parse(time.RFC3339, str(k.Data["expiresAt"]))
	if subtle.ConstantTimeCompare([]byte(hashB64(secret)), []byte(str(k.Data["secretHash"]))) != 1 || time.Now().After(exp) {
		fail()
		return
	}
	source := str(k.Data["source"])
	now := time.Now().UTC().Format(time.RFC3339)
	// One probe per host and source: enrolling again (a reinstall) replaces
	// the key, and the audit log says so.
	existing, _ := store.ListAll(ctx, s.Store, model.CollProbes, store.ListOptions{Filter: map[string]string{"hostId": b.HostID}})
	var d store.Doc
	found := false
	for _, e := range existing {
		if str(e.Data["source"]) == source {
			d, found = e, true
			break
		}
	}
	if found && str(d.Data["status"]) == "disabled" {
		writeErr(w, http.StatusForbidden, "this host's probe has been disabled in Taisclann; an administrator must enable or delete it first")
		return
	}
	if !found {
		if max := numOf(k.Data["maxHosts"]); max > 0 && numOf(k.Data["used"]) >= max {
			fail()
			return
		}
	}
	data := map[string]any{"hostId": b.HostID, "hostname": truncate(b.Hostname, 120), "os": truncate(b.OS, 120),
		"version": truncate(b.Version, 60), "publicKey": b.PublicKey, "source": source, "keyId": k.ID, "keyName": k.Data["name"],
		"status": "enrolled", "enrolIp": ip}
	if !found || str(d.Data["group"]) == "" {
		data["group"] = firstNonEmpty(str(k.Data["group"]), defaultGroup)
	}
	if dep := str(k.Data["deploymentId"]); dep != "" {
		data["deploymentId"] = dep
	}
	action := "probe.enrol"
	if found {
		for k, v := range data {
			d.Data[k] = v
		}
		d.Data["keyChangedAt"] = now
		action = "probe.re-enrol"
		d, err = s.Store.Update(ctx, model.CollProbes, d.ID, d.Data, 0, "probe:"+d.ID)
		s.probes.revoke(d.ID)
	} else {
		data["enrolledAt"] = now
		d, err = s.Store.Create(ctx, model.CollProbes, "", data, "probe")
		if err == nil {
			k.Data["used"] = numOf(k.Data["used"]) + 1
		}
	}
	if err != nil {
		storeErr(w, err)
		return
	}
	k.Data["lastUsed"] = now
	_, _ = s.Store.Update(ctx, model.CollProbeKeys, k.ID, k.Data, 0, "probe")
	s.audit(r, action, model.CollProbes, d.ID, str(d.Data["hostname"]), nil, map[string]any{"key": k.Data["name"], "hostId": b.HostID,
		"actor": "probe:" + d.ID, "actorName": "Probe on " + str(d.Data["hostname"])})
	writeJSON(w, http.StatusOK, map[string]any{"probeId": d.ID, "source": source, "updateKey": s.updatePublicKey(ctx), "tenant": s.Cfg.TenantID})
}

func (s *Server) probeChallenge(w http.ResponseWriter, r *http.Request) {
	if !s.limiter.Allow("probe-ip:" + s.clientIP(r)) {
		writeErr(w, http.StatusTooManyRequests, "too many probe requests from this address; wait a few minutes")
		return
	}
	var b struct {
		ProbeID string `json:"probeId"`
	}
	if !readJSON(w, r, &b, 4<<10) {
		return
	}
	nonce := randomB64(32)
	now := time.Now()
	s.probes.mu.Lock()
	s.probes.prune(now)
	if len(s.probes.challenges) > 20000 {
		s.probes.mu.Unlock()
		writeErr(w, http.StatusServiceUnavailable, "too many outstanding challenges")
		return
	}
	s.probes.challenges[nonce] = probeToken{probeID: b.ProbeID, expires: now.Add(challengeTTL)}
	s.probes.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"nonce": nonce})
}

func (s *Server) probeTokenIssue(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ProbeID   string `json:"probeId"`
		Nonce     string `json:"nonce"`
		Signature string `json:"signature"`
	}
	if !readJSON(w, r, &b, 4<<10) {
		return
	}
	ip := s.clientIP(r)
	if s.limiter.Blocked("probe-auth:"+ip, 20) {
		writeErr(w, http.StatusTooManyRequests, "too many failed probe sign-ins from this address")
		return
	}
	fail := func(msg string) {
		s.limiter.Fail("probe-auth:" + ip)
		writeErr(w, http.StatusUnauthorized, msg)
	}
	s.probes.mu.Lock()
	ch, ok := s.probes.challenges[b.Nonce]
	delete(s.probes.challenges, b.Nonce)
	s.probes.mu.Unlock()
	if !ok || time.Now().After(ch.expires) || ch.probeID != b.ProbeID {
		fail("challenge expired or unknown")
		return
	}
	d, err := s.Store.Get(r.Context(), model.CollProbes, b.ProbeID)
	if err != nil {
		fail("this probe is not enrolled (it may have been deleted): enrol it again")
		return
	}
	if str(d.Data["status"]) == "disabled" {
		fail("this probe has been disabled in Taisclann")
		return
	}
	pub, _ := base64.RawURLEncoding.DecodeString(str(d.Data["publicKey"]))
	sig, err := base64.RawURLEncoding.DecodeString(b.Signature)
	if err != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, probe.SignedMessage(d.ID, b.Nonce), sig) {
		fail("signature does not match this probe's key: enrol it again")
		return
	}
	tok := probeTokenPrefix + randomB64(32)
	exp := time.Now().Add(probeTokenTTL)
	s.probes.mu.Lock()
	s.probes.prune(time.Now())
	s.probes.tokens[hashB64(tok)] = probeToken{probeID: d.ID, expires: exp}
	s.probes.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"token": tok, "expiresAt": exp.UTC().Format(time.RFC3339)})
}

// probeDownload serves a probe build. The probe is open source and holds no
// secret, so no sign-in is needed: hosts fetch it while being set up.
func (s *Server) probeDownload(w http.ResponseWriter, r *http.Request) {
	if !s.limiter.Allow("probe-dl:" + s.clientIP(r)) {
		writeErr(w, http.StatusTooManyRequests, "too many downloads from this address; wait a few minutes")
		return
	}
	goos, arch := r.PathValue("os"), r.PathValue("arch")
	for _, t := range probeTargets {
		if t.os != goos || t.arch != arch || s.Cfg.ProbeDir == "" {
			continue
		}
		path := filepath.Join(s.Cfg.ProbeDir, t.file)
		f, err := os.Open(path)
		if err != nil {
			break
		}
		defer f.Close()
		st, _ := f.Stat()
		name := "taisclann-probe"
		if goos == "windows" {
			name += ".exe"
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
		http.ServeContent(w, r, name, st.ModTime(), f)
		return
	}
	writeErr(w, http.StatusNotFound, "this Taisclann has no probe build for "+goos+"/"+arch)
}

// probeInstallScript serves a shell installer for Linux and macOS that
// fetches the probe from this server, checking its certificate against the
// pin when there is one, and installs it with the enrolment code given in
// TAISCLANN_PROBE_CODE.
func (s *Server) probeInstallScript(w http.ResponseWriter, r *http.Request) {
	if !s.limiter.Allow("probe-dl:" + s.clientIP(r)) {
		writeErr(w, http.StatusTooManyRequests, "too many downloads from this address; wait a few minutes")
		return
	}
	host := r.Host
	if !hostRe.MatchString(host) {
		writeErr(w, http.StatusBadRequest, "unexpected Host header")
		return
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = fmt.Fprint(w, InstallScript("https://"+host, curlPin(s.TLSPin), ""))
}

var hostRe = regexp.MustCompile(`^[A-Za-z0-9.\-\[\]:]{1,255}$`)

// InstallScript is the Linux and macOS installer.
func InstallScript(url, pin, code string) string {
	return `#!/bin/sh
# Installs the Taisclann probe from ` + url + `.
# Usage: curl ... /api/probe/install.sh | sudo TAISCLANN_PROBE_CODE=tcpe_... sh
set -eu
URL='` + url + `'
PIN='` + pin + `'
CODE="${TAISCLANN_PROBE_CODE:-` + code + `}"
if [ -z "$CODE" ]; then
  echo "Set TAISCLANN_PROBE_CODE to an enrolment code from Taisclann (Discovery > Probes)." >&2
  exit 1
fi
if [ "$(id -u)" != "0" ]; then
  echo "Run this as root (sudo), so the probe can see every service and the update state." >&2
  exit 1
fi
case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) echo "The probe installer supports Linux and macOS; on Windows use the .exe from Taisclann." >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "No probe build for $(uname -m)." >&2; exit 1 ;;
esac
umask 077
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
if [ -n "$PIN" ]; then
  # Taisclann's certificate is self-signed: trust exactly its public key.
  curl -fsS -k --pinnedpubkey "$PIN" -o "$tmp/taisclann-probe" "$URL/api/probe/download/$os/$arch"
else
  curl -fsS -o "$tmp/taisclann-probe" "$URL/api/probe/download/$os/$arch"
fi
chmod 700 "$tmp/taisclann-probe"
printf '%s' "$CODE" > "$tmp/code"
"$tmp/taisclann-probe" install --url "$URL" --code-file "$tmp/code"
`
}

// probeWindowsInstaller serves install.ps1 for this server.
func (s *Server) probeWindowsInstaller(w http.ResponseWriter, r *http.Request) {
	if !s.limiter.Allow("probe-dl:" + s.clientIP(r)) {
		writeErr(w, http.StatusTooManyRequests, "too many downloads from this address; wait a few minutes")
		return
	}
	if !hostRe.MatchString(r.Host) {
		writeErr(w, http.StatusBadRequest, "unexpected Host header")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = fmt.Fprint(w, probe.WindowsInstaller("https://"+r.Host, s.TLSCertSHA256, ""))
}

// probePackages returns the deployment packages with the enrolment code left
// as a placeholder; the browser fills in a new key's code, which Taisclann
// never keeps.
func (s *Server) probePackages(w http.ResponseWriter, r *http.Request) {
	url := r.URL.Query().Get("url")
	if !strings.HasPrefix(url, "https://") || strings.ContainsAny(url, " '\"`$;\\") || len(url) > 300 {
		url = "https://" + r.Host
	}
	url = strings.TrimRight(url, "/")
	shas := map[string]string{}
	for _, t := range probeTargets {
		if u, ok := s.build(t.os, t.arch); ok {
			shas[t.os+"/"+t.arch] = u.SHA256
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"placeholder": probe.CodePlaceholder,
		"files": []map[string]string{
			{"name": "taisclann-probe.yml", "label": "Ansible playbook (Linux, macOS, Windows)", "content": probe.AnsiblePlaybook(url, shas)},
			{"name": "Install-TaisclannProbe.ps1", "label": "PowerShell for Intune, Configuration Manager or a Group Policy startup script", "content": probe.WindowsInstaller(url, s.TLSCertSHA256, probe.CodePlaceholder)},
			{"name": "Deploy-TaisclannProbe.ps1", "label": "PowerShell remoting (WinRM) to many Windows servers, with your own sign-in", "content": probe.RemotingScript(url, s.TLSCertSHA256, probe.CodePlaceholder)},
			{"name": "install-taisclann-probe.sh", "label": "Shell script for Linux and macOS", "content": InstallScript(url, curlPin(s.TLSPin), probe.CodePlaceholder)},
		},
	})
}

// probeRoutes are the routes of this component (see modules.go).
func (s *Server) probeRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/probes", need(auth.PermReview, s.listProbes))
	mux.HandleFunc("POST /api/probe-keys", need(auth.PermCollectors, s.createProbeKey))
	mux.HandleFunc("POST /api/probe-keys/{id}/revoke", need(auth.PermCollectors, s.revokeProbeKey))
	mux.HandleFunc("PUT /api/probes/{id}", need(auth.PermCollectors, s.updateProbe))
	mux.HandleFunc("DELETE /api/probes/{id}", need(auth.PermCollectors, s.deleteProbe))
	mux.HandleFunc("POST /api/probes/actions", need(auth.PermCollectors, s.probeActions))
	mux.HandleFunc("GET /api/agent-groups", need(auth.PermReview, s.listGroups))
	mux.HandleFunc("POST /api/agent-groups", need(auth.PermCollectors, s.saveGroup))
	mux.HandleFunc("PUT /api/agent-groups/{id}", need(auth.PermCollectors, s.saveGroup))
	mux.HandleFunc("DELETE /api/agent-groups/{id}", need(auth.PermCollectors, s.deleteGroup))
	mux.HandleFunc("GET /api/probe/install.ps1", s.probeWindowsInstaller)
	mux.HandleFunc("GET /api/probe/packages", need(auth.PermReview, s.probePackages))
	mux.HandleFunc("GET /api/probe/config", probeOnly(s.probeConfig))
	mux.HandleFunc("POST /api/probe/commands/{id}", probeOnly(s.probeAck))
	mux.HandleFunc("POST /api/probe/enrol", s.probeEnrol)
	mux.HandleFunc("POST /api/probe/challenge", s.probeChallenge)
	mux.HandleFunc("POST /api/probe/token", s.probeTokenIssue)
	mux.HandleFunc("GET /api/probe/download/{os}/{arch}", s.probeDownload)
	mux.HandleFunc("GET /api/probe/install.sh", s.probeInstallScript)
}
