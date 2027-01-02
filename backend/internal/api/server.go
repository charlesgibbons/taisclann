// Package api is Taisclann's HTTP API and static file server.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/config"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Version is set at build time with -ldflags "-X .../api.Version=...".
var Version = "dev"

const sessionCookie = "tc_session"

type Server struct {
	Cfg      config.Config
	Store    store.Store
	Sessions *auth.Sessions
	OIDC     *auth.OIDC // unused since 0.2.2; providers are looked up per sign-in
	limiter  *auth.Limiter
	// Identity providers' OpenID Connect clients, reused while unchanged.
	idpMu sync.Mutex
	idps  map[string]idpClient
	// oidcHTTP, if set, is the HTTP client for identity providers (tests).
	oidcHTTP *http.Client
	// intelHTTP and intelSleep, if set, replace the security data feeds'
	// HTTP client and their wait between NVD requests (tests).
	intelHTTP  *http.Client
	intelSleep func(time.Duration)
	setupMu    sync.Mutex
	deployMu   sync.Mutex
	packMu     sync.Mutex
	webhook    webhookState
	// TLSPin is "sha256-" + base64url of the SHA-256 of the server
	// certificate's public key, put into join codes so new collectors can
	// trust a self-signed certificate. Empty when TLS ends at a proxy.
	TLSPin string
	// TLSCertSHA256 is the hex SHA-256 of the whole certificate, for Windows
	// installers, which can check that but not the public key.
	TLSCertSHA256 string
	agents        *agentState
	probes        *probeState
	// Context for background work (server-side connection runs).
	bg context.Context
	// raw is the store without field encryption, for backups and rotation.
	raw store.Store
	// Sensitive fields by fact sheet type, from the metamodel (sensitive.go).
	sensMu    sync.Mutex
	sens      map[string]map[string]bool
	sensUntil time.Time
	backups   backupState
	mfa       mfaState
	// assetsAPI replaces https://api.atlassian.com for Jira Assets (tests).
	assetsAPI string
	checks    checkState
}

func New(cfg config.Config, s store.Store) *Server {
	srv := &Server{
		Cfg:      cfg,
		Store:    s,
		Sessions: &auth.Sessions{Store: s, TTL: cfg.SessionTTL, Idle: cfg.SessionIdle},
		limiter:  auth.NewLimiter(60, 15*time.Minute),
		agents:   newAgentState(),
		probes:   newProbeState(),
		bg:       context.Background(),
		raw:      s,
	}
	if len(cfg.FieldKeyBytes) == 32 {
		if fs, err := store.WithFieldEncryption(s, cfg.FieldKeyBytes, srv.sensitiveFields); err == nil {
			srv.Store = fs
			srv.Sessions.Store = fs
		}
	}
	return srv
}

// SetBackground gives the server a context for background work, such as
// running uploaded-file connections, that ends when the server stops.
func (s *Server) SetBackground(ctx context.Context) { s.bg = ctx }

// Principal is the signed-in user for a request.
type Principal struct {
	UserID  string
	Email   string
	Name    string
	Roles   []string
	Perms   auth.PermissionSet
	Session auth.Session
	// Set when the request was authenticated with an API token.
	TokenID   string
	TokenName string
	// Set when the request came from a collector agent.
	CollectorID string
	// Set when the request came from a probe: it may only send items for
	// its own host to its own source.
	ProbeID, ProbeHost, ProbeSource string
}

type ctxKey struct{}

func principal(r *http.Request) *Principal {
	p, _ := r.Context().Value(ctxKey{}).(*Principal)
	return p
}

// Handler returns the complete HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.routes(mux)
	var h http.Handler = mux
	h = s.withAuth(h)
	h = s.withCSRF(h)
	h = s.withTenant(h)
	h = withSecurityHeaders(h, s.wantHSTS())
	h = withLogging(h)
	h = withRecover(h)
	return h
}

// ---- middleware ----

func withRecover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				slog.Error("panic", "path", r.URL.Path, "err", v, "stack", string(debug.Stack()))
				writeErr(w, http.StatusInternalServerError, "internal error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) { w.status = code; w.ResponseWriter.WriteHeader(code) }

func withLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: 200}
		next.ServeHTTP(sw, r)
		// Query strings are not logged: they can contain search terms and OIDC codes.
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/scim/") {
			slog.Info("request", "method", r.Method, "path", r.URL.Path, "status", sw.status, "ms", time.Since(start).Milliseconds())
		}
	})
}

// wantHSTS reports whether to send Strict-Transport-Security: only with a
// real certificate. With a self-signed one it would stop browsers letting
// people past the certificate warning, for that host, for two years.
func (s *Server) wantHSTS() bool {
	return s.Cfg.TLSMode == config.TLSFiles || (s.Cfg.TLSMode == config.TLSProxy && strings.HasPrefix(s.Cfg.PublicURL, "https://"))
}

func withSecurityHeaders(next http.Handler, hsts bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if hsts {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/scim/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// withCSRF blocks cross-site state changes. Three layers: SameSite=Strict
// cookies, an Origin check, and (once signed in) a per-session token that
// must be sent in the X-CSRF-Token header.
func (s *Server) withCSRF(next http.Handler) http.Handler {
	public, _ := url.Parse(s.Cfg.PublicURL)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !safeMethod(r.Method) && strings.HasPrefix(r.URL.Path, "/api/") {
			if origin := r.Header.Get("Origin"); origin != "" {
				o, err := url.Parse(origin)
				if err != nil || (o.Host != r.Host && (public == nil || o.Host != public.Host)) {
					writeErr(w, http.StatusForbidden, "cross-origin request refused")
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) clientIP(r *http.Request) string {
	if s.Cfg.TrustProxyHdr {
		if xf := r.Header.Get("X-Forwarded-For"); xf != "" {
			return strings.TrimSpace(strings.Split(xf, ",")[0])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// withAuth attaches the signed-in user, if any, and enforces the CSRF token.
func (s *Server) withAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// SCIM authenticates with its own per-provider tokens (scim.go).
		if strings.HasPrefix(r.URL.Path, "/scim/") {
			next.ServeHTTP(w, r)
			return
		}
		if h := r.Header.Get("Authorization"); h != "" {
			if !strings.HasPrefix(h, "Bearer ") {
				writeErr(w, http.StatusUnauthorized, "use Authorization: Bearer <token>")
				return
			}
			if _, err := r.Cookie(sessionCookie); err == nil {
				writeErr(w, http.StatusBadRequest, "send either a session cookie or an API token, not both")
				return
			}
			ip := s.clientIP(r)
			if s.limiter.Blocked("token-ip:"+ip, 30) {
				writeErr(w, http.StatusTooManyRequests, "too many invalid tokens from this address; wait a few minutes")
				return
			}
			raw := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
			var p *Principal
			var err error
			if strings.HasPrefix(raw, agentTokenPrefix) {
				p, err = s.agentPrincipal(r.Context(), raw)
			} else if strings.HasPrefix(raw, probeTokenPrefix) {
				p, err = s.probePrincipal(r.Context(), raw)
			} else {
				p, err = s.tokenPrincipal(r, raw)
			}
			if err != nil {
				s.limiter.Fail("token-ip:" + ip)
				writeErr(w, http.StatusUnauthorized, errBadToken.Error())
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
			return
		}
		c, err := r.Cookie(sessionCookie)
		if err == nil && c.Value != "" {
			if p, err := s.loadPrincipal(r.Context(), c.Value); err == nil {
				if !safeMethod(r.Method) && strings.HasPrefix(r.URL.Path, "/api/") &&
					r.Header.Get("X-CSRF-Token") != p.Session.CSRF {
					writeErr(w, http.StatusForbidden, "missing or invalid CSRF token")
					return
				}
				// An administrator who must set up two-step sign-in can only
				// reach their own account endpoints until they have.
				if p.Session.MFA == "setup" && strings.HasPrefix(r.URL.Path, "/api/") && !strings.HasPrefix(r.URL.Path, "/api/auth/") {
					writeJSON(w, http.StatusForbidden, map[string]any{"error": "set up two-step sign-in first: administrators need it", "mfaSetupRequired": true})
					return
				}
				r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, p))
			} else {
				http.SetCookie(w, s.clearCookie())
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) loadPrincipal(ctx context.Context, token string) (*Principal, error) {
	sess, err := s.Sessions.Lookup(ctx, token)
	if err != nil {
		return nil, err
	}
	u, err := s.Store.Get(ctx, model.CollUsers, sess.UserID)
	if err != nil || str(u.Data["status"]) != "active" {
		_ = s.Sessions.Delete(ctx, sess.ID)
		return nil, auth.ErrNoSession
	}
	roles := strSlice(u.Data["roles"])
	perms, err := s.permissionsFor(ctx, roles)
	if err != nil {
		return nil, err
	}
	return &Principal{UserID: u.ID, Email: str(u.Data["email"]), Name: str(u.Data["displayName"]),
		Roles: roles, Perms: perms, Session: sess}, nil
}

func (s *Server) permissionsFor(ctx context.Context, roles []string) (auth.PermissionSet, error) {
	var perms auth.PermissionSet
	for _, rk := range roles {
		rd, err := s.Store.Get(ctx, model.CollRoles, rk)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, p := range strSlice(rd.Data["permissions"]) {
			perms = append(perms, auth.Permission(p))
		}
	}
	return perms, nil
}

// need wraps a handler so it runs only for signed-in users holding perm.
func need(perm auth.Permission, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := principal(r)
		if p == nil {
			writeErr(w, http.StatusUnauthorized, "sign in required")
			return
		}
		if perm != "" && !p.Perms.Has(perm) {
			writeErr(w, http.StatusForbidden, "you do not have permission to do that ("+string(perm)+")")
			return
		}
		h(w, r)
	}
}

func signedIn(h http.HandlerFunc) http.HandlerFunc { return need("", h) }

func (s *Server) sessionCookieFor(token string) *http.Cookie {
	return &http.Cookie{Name: sessionCookie, Value: token, Path: "/", HttpOnly: true,
		Secure: s.Cfg.SecureCookies(), SameSite: http.SameSiteStrictMode, MaxAge: int(s.Cfg.SessionTTL.Seconds())}
}

func (s *Server) clearCookie() *http.Cookie {
	return &http.Cookie{Name: sessionCookie, Value: "", Path: "/", HttpOnly: true,
		Secure: s.Cfg.SecureCookies(), SameSite: http.SameSiteStrictMode, MaxAge: -1}
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// storeErr maps store errors to HTTP responses without leaking internals.
func storeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, store.ErrConflict):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrExists):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrBadCollection), errors.Is(err, store.ErrBadField):
		writeErr(w, http.StatusBadRequest, err.Error())
	default:
		slog.Error("store error", "err", err)
		writeErr(w, http.StatusInternalServerError, "internal error")
	}
}

const maxBody = 2 << 20 // 2 MiB for ordinary requests

func readJSON(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	if limit == 0 {
		limit = maxBody
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		writeErr(w, http.StatusUnsupportedMediaType, "expected application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	if err := dec.Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return false
	}
	if _, err := dec.Token(); err != io.EOF {
		writeErr(w, http.StatusBadRequest, "invalid JSON: trailing data")
		return false
	}
	return true
}

func str(v any) string { s, _ := v.(string); return s }

func strSlice(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func queryInt(r *http.Request, name string, def, max int) int {
	n, err := strconv.Atoi(r.URL.Query().Get(name))
	if err != nil || n < 0 {
		return def
	}
	if n > max {
		return max
	}
	return n
}

// audit records a change. Values are not recorded, only which fields
// changed, so the audit log does not duplicate sensitive data.
func (s *Server) audit(r *http.Request, action, collection, docID, docName string, fields []string, extra map[string]any) {
	data := map[string]any{
		"at": time.Now().UTC().Format(time.RFC3339), "action": action, "collection": collection,
		"docId": docID, "docName": docName, "ip": s.clientIP(r),
	}
	if p := principal(r); p != nil {
		data["actor"], data["actorName"] = p.UserID, p.Name
		if p.TokenID != "" {
			data["token"] = p.TokenName
		}
	}
	if len(fields) > 0 {
		data["fields"] = fields
	}
	for k, v := range extra {
		data[k] = v
	}
	actor, _ := data["actor"].(string)
	if _, err := s.Store.Create(r.Context(), model.CollAudit, "", data, actor); err != nil {
		slog.Error("writing audit record", "err", err)
	}
	s.eventFromAudit(r.Context(), data)
}

// changedFields lists top-level keys whose values differ.
func changedFields(before, after map[string]any) []string {
	var out []string
	seen := map[string]bool{}
	for k, v := range after {
		seen[k] = true
		b1, _ := json.Marshal(v)
		b2, _ := json.Marshal(before[k])
		if string(b1) != string(b2) {
			out = append(out, k)
		}
	}
	for k := range before {
		if !seen[k] {
			out = append(out, k)
		}
	}
	return out
}
