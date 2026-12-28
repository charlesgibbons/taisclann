package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/seal"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Collector agents.
//
// An administrator adds a collector in Taisclann, which returns a one-time
// join code: tcj_<collector id>.<32 random bytes>[.<certificate pin>].
// Taisclann keeps only the SHA-256 of the secret, for one hour.
//
// The collector generates two key pairs it never shares (Ed25519 to sign in,
// P-256 to receive sealed secrets), checks Taisclann's certificate against
// the pin, and sends the code with its public keys. From then on it signs in
// by signing a fresh challenge, and receives a 15-minute access token that
// can only fetch its own connections, send items for them and report runs.

const (
	agentTokenPrefix = "tca_"
	joinCodePrefix   = "tcj_"
	joinCodeTTL      = time.Hour
	agentTokenTTL    = 15 * time.Minute
	challengeTTL     = 2 * time.Minute
	onlineWindow     = 2 * time.Minute
)

var collectorNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,59}$`)

type agentToken struct {
	collectorID string
	expires     time.Time
}

type agentState struct {
	mu         sync.Mutex
	tokens     map[string]agentToken // sha256(token) -> token
	challenges map[string]agentToken // nonce -> collector
	signals    map[string]chan struct{}
}

func newAgentState() *agentState {
	return &agentState{tokens: map[string]agentToken{}, challenges: map[string]agentToken{}, signals: map[string]chan struct{}{}}
}

// signal wakes a collector waiting for configuration changes.
func (a *agentState) signal(collectorID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ch, ok := a.signals[collectorID]; ok {
		close(ch)
		delete(a.signals, collectorID)
	}
}

func (a *agentState) wait(collectorID string) <-chan struct{} {
	a.mu.Lock()
	defer a.mu.Unlock()
	ch, ok := a.signals[collectorID]
	if !ok {
		ch = make(chan struct{})
		a.signals[collectorID] = ch
	}
	return ch
}

func (a *agentState) prune(now time.Time) {
	for k, t := range a.tokens {
		if now.After(t.expires) {
			delete(a.tokens, k)
		}
	}
	for k, t := range a.challenges {
		if now.After(t.expires) {
			delete(a.challenges, k)
		}
	}
}

func (a *agentState) revoke(collectorID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for k, t := range a.tokens {
		if t.collectorID == collectorID {
			delete(a.tokens, k)
		}
	}
}

func randomB64(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashB64(s string) string {
	h := sha256.Sum256([]byte(s))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// agentPrincipal authenticates a collector access token.
func (s *Server) agentPrincipal(ctx context.Context, raw string) (*Principal, error) {
	s.agents.mu.Lock()
	t, ok := s.agents.tokens[hashB64(raw)]
	s.agents.mu.Unlock()
	if !ok || time.Now().After(t.expires) {
		return nil, errBadToken
	}
	c, err := s.Store.Get(ctx, model.CollCollectors, t.collectorID)
	if err != nil || str(c.Data["status"]) == "disabled" {
		return nil, errBadToken
	}
	return &Principal{UserID: "collector:" + c.ID, Name: "Collector " + str(c.Data["name"]),
		Perms: auth.PermissionSet{auth.PermIngest, auth.PermCollectorSelf}, CollectorID: c.ID}, nil
}

// agentOnly wraps endpoints only collector agents may call.
func agentOnly(h http.HandlerFunc) http.HandlerFunc {
	return need(auth.PermCollectorSelf, func(w http.ResponseWriter, r *http.Request) {
		if principal(r).CollectorID == "" {
			writeErr(w, http.StatusForbidden, "only collector agents may call this")
			return
		}
		h(w, r)
	})
}

func collectorStatus(d store.Doc, now time.Time) string {
	switch st := str(d.Data["status"]); st {
	case "disabled", "awaiting":
		return st
	}
	last, _ := time.Parse(time.RFC3339, str(d.Data["lastSeen"]))
	if now.Sub(last) <= onlineWindow {
		return "online"
	}
	return "offline"
}

func (s *Server) collectorView(ctx context.Context, d store.Doc) map[string]any {
	v := map[string]any{"id": d.ID, "status": collectorStatus(d, time.Now().UTC())}
	for _, k := range []string{"name", "zone", "hostname", "version", "lastSeen", "joinedAt", "keyFingerprint", "joinExpiresAt", "createdAt", "lastJoinIp"} {
		if x, ok := d.Data[k]; ok {
			v[k] = x
		}
	}
	v["sealingKey"] = d.Data["sealingKey"]
	conns, _ := store.ListAll(ctx, s.Store, model.CollSources, store.ListOptions{Filter: map[string]string{"collectorId": d.ID}})
	names := []string{}
	for _, c := range conns {
		names = append(names, c.ID)
	}
	v["connections"] = names
	return v
}

func (s *Server) listCollectors(w http.ResponseWriter, r *http.Request) {
	docs, err := store.ListAll(r.Context(), s.Store, model.CollCollectors, store.ListOptions{Sort: "name"})
	if err != nil {
		storeErr(w, err)
		return
	}
	out := make([]map[string]any, 0, len(docs))
	for _, d := range docs {
		out = append(out, s.collectorView(r.Context(), d))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out, "pinned": s.TLSPin != ""})
}

// newJoinCode stores a fresh join secret on the collector and returns the code.
func (s *Server) newJoinCode(d *store.Doc) (string, time.Time) {
	secret := randomB64(32)
	exp := time.Now().UTC().Add(joinCodeTTL)
	d.Data["joinHash"] = hashB64(secret)
	d.Data["joinExpiresAt"] = exp.Format(time.RFC3339)
	code := joinCodePrefix + d.ID + "." + secret
	if s.TLSPin != "" {
		code += "." + s.TLSPin
	}
	return code, exp
}

func (s *Server) createCollector(w http.ResponseWriter, r *http.Request) {
	var b struct{ Name, Zone string }
	if !readJSON(w, r, &b, 0) {
		return
	}
	b.Name, b.Zone = strings.TrimSpace(b.Name), strings.TrimSpace(b.Zone)
	if !collectorNameRe.MatchString(b.Name) {
		writeErr(w, http.StatusBadRequest, "name the collector with letters, digits, spaces, dots, dashes or underscores (up to 60)")
		return
	}
	ctx := r.Context()
	if _, err := store.FindOne(ctx, s.Store, model.CollCollectors, "name", b.Name); err == nil {
		writeErr(w, http.StatusConflict, "a collector with that name already exists")
		return
	}
	d, err := s.Store.Create(ctx, model.CollCollectors, "", map[string]any{
		"name": b.Name, "zone": b.Zone, "status": "awaiting", "createdAt": time.Now().UTC().Format(time.RFC3339)}, principal(r).UserID)
	if err != nil {
		storeErr(w, err)
		return
	}
	code, exp := s.newJoinCode(&d)
	if _, err := s.Store.Update(ctx, model.CollCollectors, d.ID, d.Data, 0, principal(r).UserID); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "collector.create", model.CollCollectors, d.ID, b.Name, nil, map[string]any{"zone": b.Zone})
	writeJSON(w, http.StatusCreated, map[string]any{"collector": s.collectorView(ctx, d), "joinCode": code, "expiresAt": exp.Format(time.RFC3339)})
}

// rejoinCollector issues a new join code. The collector's current key keeps
// working until a new one joins, so disable it first if it is compromised.
func (s *Server) rejoinCollector(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, err := s.Store.Get(ctx, model.CollCollectors, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	code, exp := s.newJoinCode(&d)
	if _, err := s.Store.Update(ctx, model.CollCollectors, d.ID, d.Data, 0, principal(r).UserID); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "collector.join-code", model.CollCollectors, d.ID, str(d.Data["name"]), nil, nil)
	writeJSON(w, http.StatusOK, map[string]any{"collector": s.collectorView(ctx, d), "joinCode": code, "expiresAt": exp.Format(time.RFC3339)})
}

func (s *Server) updateCollector(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Name     *string `json:"name"`
		Zone     *string `json:"zone"`
		Disabled *bool   `json:"disabled"`
	}
	if !readJSON(w, r, &b, 0) {
		return
	}
	ctx := r.Context()
	d, err := s.Store.Get(ctx, model.CollCollectors, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	if b.Name != nil {
		n := strings.TrimSpace(*b.Name)
		if !collectorNameRe.MatchString(n) {
			writeErr(w, http.StatusBadRequest, "invalid name")
			return
		}
		d.Data["name"] = n
	}
	if b.Zone != nil {
		d.Data["zone"] = strings.TrimSpace(*b.Zone)
	}
	if b.Disabled != nil {
		switch {
		case *b.Disabled:
			d.Data["status"] = "disabled"
			s.agents.revoke(d.ID)
		case str(d.Data["signingKey"]) != "":
			d.Data["status"] = "joined"
		default:
			d.Data["status"] = "awaiting"
		}
	}
	if _, err := s.Store.Update(ctx, model.CollCollectors, d.ID, d.Data, 0, principal(r).UserID); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "collector.update", model.CollCollectors, d.ID, str(d.Data["name"]), nil, map[string]any{"status": d.Data["status"]})
	s.agents.signal(d.ID)
	writeJSON(w, http.StatusOK, s.collectorView(ctx, d))
}

func (s *Server) deleteCollector(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, err := s.Store.Get(ctx, model.CollCollectors, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	conns, _ := store.ListAll(ctx, s.Store, model.CollSources, store.ListOptions{Filter: map[string]string{"collectorId": d.ID}})
	if len(conns) > 0 {
		writeErr(w, http.StatusConflict, "move or delete this collector's connections first")
		return
	}
	s.agents.revoke(d.ID)
	if err := s.Store.Delete(ctx, model.CollCollectors, d.ID); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "collector.delete", model.CollCollectors, d.ID, str(d.Data["name"]), nil, nil)
	w.WriteHeader(http.StatusNoContent)
}

// Public endpoints used by collectors. Each is rate-limited per address.

func (s *Server) agentLimited(w http.ResponseWriter, r *http.Request) bool {
	ip := s.clientIP(r)
	if !s.limiter.Allow("agent-ip:" + ip) {
		writeErr(w, http.StatusTooManyRequests, "too many collector requests from this address; wait a few minutes")
		return true
	}
	return false
}

var errBadJoin = errors.New("join code not recognised, used or expired: ask an administrator for a new one")

func (s *Server) agentJoin(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Code       string `json:"code"`
		SigningKey string `json:"signingKey"` // Ed25519, base64url
		SealingKey string `json:"sealingKey"` // P-256, base64url uncompressed point
		Hostname   string `json:"hostname"`
		Version    string `json:"version"`
	}
	if !readJSON(w, r, &b, 64<<10) {
		return
	}
	ip := s.clientIP(r)
	if s.limiter.Blocked("join-ip:"+ip, 10) {
		writeErr(w, http.StatusTooManyRequests, "too many failed join attempts from this address; wait 15 minutes")
		return
	}
	fail := func() {
		s.limiter.Fail("join-ip:" + ip)
		writeErr(w, http.StatusUnauthorized, errBadJoin.Error())
	}
	code := strings.TrimSpace(b.Code)
	if !strings.HasPrefix(code, joinCodePrefix) {
		fail()
		return
	}
	parts := strings.Split(strings.TrimPrefix(code, joinCodePrefix), ".")
	if len(parts) < 2 || len(parts) > 3 {
		fail()
		return
	}
	id, secret := parts[0], parts[1]
	sk, err := base64.RawURLEncoding.DecodeString(b.SigningKey)
	if err != nil || len(sk) != ed25519.PublicKeySize {
		writeErr(w, http.StatusBadRequest, "signingKey must be an Ed25519 public key, base64url")
		return
	}
	sealPub, err := seal.DecodePublic(b.SealingKey)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "sealingKey must be a P-256 public key, base64url uncompressed point")
		return
	}
	ctx := r.Context()
	s.setupMu.Lock() // serialise joins so a code is used once
	defer s.setupMu.Unlock()
	d, err := s.Store.Get(ctx, model.CollCollectors, id)
	if err != nil || str(d.Data["joinHash"]) == "" {
		fail()
		return
	}
	exp, _ := time.Parse(time.RFC3339, str(d.Data["joinExpiresAt"]))
	if subtle.ConstantTimeCompare([]byte(hashB64(secret)), []byte(str(d.Data["joinHash"]))) != 1 || time.Now().After(exp) || str(d.Data["status"]) == "disabled" {
		fail()
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	delete(d.Data, "joinHash")
	delete(d.Data, "joinExpiresAt")
	d.Data["signingKey"] = b.SigningKey
	d.Data["sealingKey"] = b.SealingKey
	d.Data["keyFingerprint"] = seal.Fingerprint(append(append([]byte{}, sk...), sealPub.Bytes()...))
	d.Data["hostname"] = truncate(b.Hostname, 120)
	d.Data["version"] = truncate(b.Version, 60)
	d.Data["joinedAt"] = now
	d.Data["lastSeen"] = now
	d.Data["lastJoinIp"] = ip
	d.Data["status"] = "joined"
	if _, err := s.Store.Update(ctx, model.CollCollectors, d.ID, d.Data, 0, "collector:"+d.ID); err != nil {
		storeErr(w, err)
		return
	}
	s.agents.revoke(d.ID) // tokens from any earlier key
	s.audit(r, "collector.join", model.CollCollectors, d.ID, str(d.Data["name"]), nil,
		map[string]any{"keyFingerprint": d.Data["keyFingerprint"], "hostname": d.Data["hostname"]})
	writeJSON(w, http.StatusOK, map[string]any{"collectorId": d.ID, "name": d.Data["name"], "keyFingerprint": d.Data["keyFingerprint"], "tenant": s.Cfg.TenantID})
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (s *Server) agentChallenge(w http.ResponseWriter, r *http.Request) {
	if s.agentLimited(w, r) {
		return
	}
	var b struct {
		CollectorID string `json:"collectorId"`
	}
	if !readJSON(w, r, &b, 4<<10) {
		return
	}
	nonce := randomB64(32)
	now := time.Now()
	s.agents.mu.Lock()
	s.agents.prune(now)
	if len(s.agents.challenges) > 10000 {
		s.agents.mu.Unlock()
		writeErr(w, http.StatusServiceUnavailable, "too many outstanding challenges")
		return
	}
	s.agents.challenges[nonce] = agentToken{collectorID: b.CollectorID, expires: now.Add(challengeTTL)}
	s.agents.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"nonce": nonce})
}

// AgentSignedMessage is what a collector signs to get an access token.
func AgentSignedMessage(collectorID, nonce string) []byte {
	return []byte("taisclann collector token v1\n" + collectorID + "\n" + nonce)
}

func (s *Server) agentToken(w http.ResponseWriter, r *http.Request) {
	var b struct {
		CollectorID string `json:"collectorId"`
		Nonce       string `json:"nonce"`
		Signature   string `json:"signature"`
	}
	if !readJSON(w, r, &b, 4<<10) {
		return
	}
	ip := s.clientIP(r)
	if s.limiter.Blocked("agent-auth:"+ip, 20) {
		writeErr(w, http.StatusTooManyRequests, "too many failed collector sign-ins from this address")
		return
	}
	fail := func(msg string) {
		s.limiter.Fail("agent-auth:" + ip)
		writeErr(w, http.StatusUnauthorized, msg)
	}
	s.agents.mu.Lock()
	ch, ok := s.agents.challenges[b.Nonce]
	delete(s.agents.challenges, b.Nonce)
	s.agents.mu.Unlock()
	if !ok || time.Now().After(ch.expires) || ch.collectorID != b.CollectorID {
		fail("challenge expired or unknown")
		return
	}
	ctx := r.Context()
	d, err := s.Store.Get(ctx, model.CollCollectors, b.CollectorID)
	if err != nil || str(d.Data["signingKey"]) == "" {
		fail("collector not joined")
		return
	}
	if str(d.Data["status"]) == "disabled" {
		fail("this collector has been disabled in Taisclann")
		return
	}
	pub, _ := base64.RawURLEncoding.DecodeString(str(d.Data["signingKey"]))
	sig, err := base64.RawURLEncoding.DecodeString(b.Signature)
	if err != nil || len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, AgentSignedMessage(d.ID, b.Nonce), sig) {
		fail("signature does not match this collector's key: re-join it")
		return
	}
	tok := agentTokenPrefix + randomB64(32)
	exp := time.Now().Add(agentTokenTTL)
	s.agents.mu.Lock()
	s.agents.prune(time.Now())
	s.agents.tokens[hashB64(tok)] = agentToken{collectorID: d.ID, expires: exp}
	s.agents.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"token": tok, "expiresAt": exp.UTC().Format(time.RFC3339)})
}

// touchCollector records that a collector checked in.
func (s *Server) touchCollector(ctx context.Context, id string, extra map[string]any) {
	d, err := s.Store.Get(ctx, model.CollCollectors, id)
	if err != nil {
		return
	}
	last, _ := time.Parse(time.RFC3339, str(d.Data["lastSeen"]))
	changed := false
	for k, v := range extra {
		if s, ok := v.(string); ok && s != "" && str(d.Data[k]) != s {
			d.Data[k] = truncate(s, 120)
			changed = true
		}
	}
	if !changed && time.Since(last) < 30*time.Second {
		return
	}
	d.Data["lastSeen"] = time.Now().UTC().Format(time.RFC3339)
	_, _ = s.Store.Update(ctx, model.CollCollectors, id, d.Data, 0, "collector:"+id)
}

// collectorRoutes are the routes of this component (see modules.go).
func (s *Server) collectorRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/collectors", need(auth.PermReview, s.listCollectors))
	mux.HandleFunc("POST /api/collectors", need(auth.PermCollectors, s.createCollector))
	mux.HandleFunc("PUT /api/collectors/{id}", need(auth.PermCollectors, s.updateCollector))
	mux.HandleFunc("DELETE /api/collectors/{id}", need(auth.PermCollectors, s.deleteCollector))
	mux.HandleFunc("POST /api/collectors/{id}/join-code", need(auth.PermCollectors, s.rejoinCollector))
	mux.HandleFunc("POST /api/collector/join", s.agentJoin)
	mux.HandleFunc("POST /api/collector/challenge", s.agentChallenge)
	mux.HandleFunc("POST /api/collector/token", s.agentToken)
	mux.HandleFunc("GET /api/collector/config", agentOnly(s.agentConfig))
	mux.HandleFunc("POST /api/collector/runs", agentOnly(s.agentReportRun))
	mux.HandleFunc("POST /api/collector/tests/{id}", agentOnly(s.agentTestResult))
}
