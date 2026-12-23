package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"net/mail"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "version": Version})
}

func (s *Server) needsSetup(ctx context.Context) (bool, error) {
	_, total, err := s.Store.List(ctx, model.CollUsers, store.ListOptions{Limit: 1})
	return total == 0, err
}

func (s *Server) setting(ctx context.Context, key string) string {
	d, err := s.Store.Get(ctx, model.CollSettings, "global")
	if err != nil {
		return ""
	}
	return str(d.Data[key])
}

func (s *Server) authConfig(w http.ResponseWriter, r *http.Request) {
	needs, err := s.needsSetup(r.Context())
	if err != nil {
		storeErr(w, err)
		return
	}
	resp := map[string]any{
		"needsSetup":         needs,
		"organisationName":   s.setting(r.Context(), "organisationName"),
		"oidcEnabled":        s.OIDC != nil,
		"oidcName":           s.Cfg.OIDC.DisplayName,
		"setupTokenRequired": needs && s.Cfg.SetupToken != "",
		"version":            Version,
	}
	writeJSON(w, http.StatusOK, resp)
}

type setupRequest struct {
	OrganisationName string `json:"organisationName"`
	Email            string `json:"email"`
	DisplayName      string `json:"displayName"`
	Password         string `json:"password"`
	LoadSampleData   bool   `json:"loadSampleData"`
	SetupToken       string `json:"setupToken"`
}

func normaliseEmail(e string) (string, error) {
	e = strings.ToLower(strings.TrimSpace(e))
	a, err := mail.ParseAddress(e)
	if err != nil || a.Address != e || len(e) > 254 {
		return "", errors.New("enter a valid email address")
	}
	return e, nil
}

// setup creates the first administrator. It only works while no users exist.
func (s *Server) setup(w http.ResponseWriter, r *http.Request) {
	var req setupRequest
	if !readJSON(w, r, &req, 0) {
		return
	}
	if s.Cfg.SetupToken != "" && subtle.ConstantTimeCompare([]byte(req.SetupToken), []byte(s.Cfg.SetupToken)) != 1 {
		writeErr(w, http.StatusForbidden, "the set-up token is incorrect")
		return
	}
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	ctx := r.Context()
	needs, err := s.needsSetup(ctx)
	if err != nil {
		storeErr(w, err)
		return
	}
	if !needs {
		writeErr(w, http.StatusConflict, "setup has already been completed")
		return
	}
	email, err := normaliseEmail(req.Email)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := auth.ValidatePassword(req.Password); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	org := strings.TrimSpace(req.OrganisationName)
	if org == "" || len(org) > 200 {
		writeErr(w, http.StatusBadRequest, "enter an organisation name")
		return
	}
	name := strings.TrimSpace(req.DisplayName)
	if name == "" {
		name = email
	}

	if err := s.seed(ctx, org, req.LoadSampleData); err != nil {
		slog.Error("seeding", "err", err)
		writeErr(w, http.StatusInternalServerError, "could not initialise the database")
		return
	}
	s.RefreshLifecycles(ctx)
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal error")
		return
	}
	u, err := s.Store.Create(ctx, model.CollUsers, "", map[string]any{
		"email": email, "displayName": name, "passwordHash": hash, "roles": []string{"admin"},
		"status": "active", "authSource": "local", "createdVia": "setup",
	}, "setup")
	if err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "setup", model.CollUsers, u.ID, email, nil, map[string]any{"organisationName": org, "sampleData": req.LoadSampleData})
	s.startSession(w, r, u.ID, "local")
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true})
}

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, userID, via string) {
	token, _, err := s.Sessions.Create(r.Context(), userID, s.clientIP(r), r.UserAgent(), via)
	if err != nil {
		slog.Error("creating session", "err", err)
		return
	}
	http.SetCookie(w, s.sessionCookieFor(token))
	if u, err := s.Store.Get(r.Context(), model.CollUsers, userID); err == nil {
		u.Data["lastLoginAt"] = time.Now().UTC().Format(time.RFC3339)
		_, _ = s.Store.Update(r.Context(), model.CollUsers, userID, u.Data, 0, userID)
	}
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if !readJSON(w, r, &req, 64<<10) {
		return
	}
	email := strings.ToLower(strings.TrimSpace(req.Email))
	ip := s.clientIP(r)
	// Only failures count: 10 per account and 100 per address in 15 minutes.
	if s.limiter.Blocked("acct:"+email, 10) || s.limiter.Blocked("ip:"+ip, 100) {
		writeErr(w, http.StatusTooManyRequests, "too many sign-in attempts; wait a few minutes and try again")
		return
	}
	const generic = "email or password is incorrect"
	u, err := store.FindOne(r.Context(), s.Store, model.CollUsers, "email", email)
	hash := ""
	if err == nil {
		hash = str(u.Data["passwordHash"])
	}
	if !auth.CheckPassword(req.Password, hash) || err != nil {
		s.limiter.Fail("acct:"+email, "ip:"+ip)
		s.audit(r, "login_failed", model.CollUsers, "", email, nil, nil)
		writeErr(w, http.StatusUnauthorized, generic)
		return
	}
	if str(u.Data["status"]) != "active" {
		s.limiter.Fail("acct:"+email, "ip:"+ip)
		writeErr(w, http.StatusUnauthorized, generic)
		return
	}
	if auth.NeedsRehash(hash) {
		if nh, err := auth.HashPassword(req.Password); err == nil {
			u.Data["passwordHash"] = nh
			_, _ = s.Store.Update(r.Context(), model.CollUsers, u.ID, u.Data, 0, u.ID)
		}
	}
	s.limiter.Reset("acct:" + email)
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, &Principal{UserID: u.ID, Name: str(u.Data["displayName"])}))
	s.audit(r, "login", model.CollUsers, u.ID, email, nil, map[string]any{"via": "local"})
	s.startSession(w, r, u.ID, "local")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p.TokenID != "" {
		writeErr(w, http.StatusBadRequest, "API tokens have no session to sign out of")
		return
	}
	_ = s.Sessions.Delete(r.Context(), p.Session.ID)
	http.SetCookie(w, s.clearCookie())
	s.audit(r, "logout", model.CollUsers, p.UserID, p.Email, nil, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	perms := p.Perms
	if perms.Has(auth.PermAll) {
		perms = nil
		for _, info := range auth.AllPermissions() {
			perms = append(perms, info.Key)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": p.UserID, "email": p.Email, "displayName": p.Name, "roles": p.Roles,
		"permissions": perms, "csrfToken": p.Session.CSRF, "authVia": p.Session.AuthVia,
		"sessionExpiresAt": p.Session.ExpiresAt,
		"organisationName": s.setting(r.Context(), "organisationName"),
	})
}

func (s *Server) changeOwnPassword(w http.ResponseWriter, r *http.Request) {
	if principal(r).TokenID != "" {
		writeErr(w, http.StatusForbidden, "passwords cannot be changed with an API token")
		return
	}
	var req struct {
		Current string `json:"currentPassword"`
		New     string `json:"newPassword"`
	}
	if !readJSON(w, r, &req, 64<<10) {
		return
	}
	p := principal(r)
	if s.limiter.Blocked("pw:"+p.UserID, 10) {
		writeErr(w, http.StatusTooManyRequests, "too many attempts; wait a few minutes")
		return
	}
	u, err := s.Store.Get(r.Context(), model.CollUsers, p.UserID)
	if err != nil {
		storeErr(w, err)
		return
	}
	if str(u.Data["authSource"]) != "local" {
		writeErr(w, http.StatusBadRequest, "this account signs in through single sign-on")
		return
	}
	if !auth.CheckPassword(req.Current, str(u.Data["passwordHash"])) {
		s.limiter.Fail("pw:" + p.UserID)
		writeErr(w, http.StatusUnauthorized, "current password is incorrect")
		return
	}
	if err := auth.ValidatePassword(req.New); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	hash, _ := auth.HashPassword(req.New)
	u.Data["passwordHash"] = hash
	if _, err := s.Store.Update(r.Context(), model.CollUsers, u.ID, u.Data, 0, p.UserID); err != nil {
		storeErr(w, err)
		return
	}
	// End all other sessions; keep this one.
	docs, _ := store.ListAll(r.Context(), s.Store, model.CollSessions, store.ListOptions{Filter: map[string]string{"userId": p.UserID}})
	for _, d := range docs {
		if d.ID != p.Session.ID {
			_ = s.Sessions.Delete(r.Context(), d.ID)
		}
	}
	s.audit(r, "password_changed", model.CollUsers, u.ID, p.Email, nil, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

const oidcCookie = "tc_oidc_state"

func (s *Server) oidcLogin(w http.ResponseWriter, r *http.Request) {
	if s.OIDC == nil {
		writeErr(w, http.StatusNotFound, "single sign-on is not configured")
		return
	}
	if !s.limiter.Allow("oidc:" + s.clientIP(r)) { // starts, not failures: caps state-record creation
		writeErr(w, http.StatusTooManyRequests, "too many sign-in attempts")
		return
	}
	u, state, err := s.OIDC.Begin(r.Context())
	if err != nil {
		slog.Error("OIDC begin", "err", err)
		http.Redirect(w, r, "/login?error=sso_unavailable", http.StatusFound)
		return
	}
	// Bind the login to this browser (prevents login CSRF). Lax so the cookie
	// is sent on the provider's top-level redirect back to us.
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: state, Path: "/api/auth/oidc/", HttpOnly: true,
		Secure: s.Cfg.SecureCookies(), SameSite: http.SameSiteLaxMode, MaxAge: 600})
	http.Redirect(w, r, u, http.StatusFound)
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if s.OIDC == nil {
		writeErr(w, http.StatusNotFound, "single sign-on is not configured")
		return
	}
	fail := func(reason string, err error) {
		slog.Warn("OIDC sign-in failed", "reason", reason, "err", err)
		s.audit(r, "login_failed", model.CollUsers, "", "", nil, map[string]any{"via": "oidc", "reason": reason})
		http.Redirect(w, r, "/login?error="+reason, http.StatusFound)
	}
	if e := r.URL.Query().Get("error"); e != "" {
		fail("sso_refused", errors.New(e))
		return
	}
	state := r.URL.Query().Get("state")
	bound, cerr := r.Cookie(oidcCookie)
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: "", Path: "/api/auth/oidc/", MaxAge: -1, HttpOnly: true, Secure: s.Cfg.SecureCookies()})
	if cerr != nil || subtle.ConstantTimeCompare([]byte(bound.Value), []byte(state)) != 1 {
		fail("sso_state_mismatch", errors.New("state cookie missing or different"))
		return
	}
	claims, err := s.OIDC.Complete(r.Context(), state, r.URL.Query().Get("code"))
	if err != nil {
		fail("sso_failed", err)
		return
	}
	ctx := r.Context()
	u, err := store.FindOne(ctx, s.Store, model.CollUsers, "oidcSubject", claims.Subject)
	if errors.Is(err, store.ErrNotFound) && claims.Email != "" && (claims.EmailVerified == nil || *claims.EmailVerified) {
		// Link a pre-created account by verified email on first SSO sign-in.
		// Only accounts an administrator pre-created for single sign-on are
		// linked by email. Password accounts are never linked this way, because
		// some providers let users assert an email they do not own ("nOAuth").
		if byEmail, err2 := store.FindOne(ctx, s.Store, model.CollUsers, "email", strings.ToLower(claims.Email)); err2 == nil &&
			str(byEmail.Data["oidcSubject"]) == "" && str(byEmail.Data["authSource"]) == "oidc" {
			byEmail.Data["oidcSubject"] = claims.Subject
			u, err = s.Store.Update(ctx, model.CollUsers, byEmail.ID, byEmail.Data, 0, "oidc")
		}
	}
	if errors.Is(err, store.ErrNotFound) {
		needs, _ := s.needsSetup(ctx)
		if needs || !s.Cfg.OIDC.AutoProvision {
			fail("not_registered", errors.New("no matching account"))
			return
		}
		name := claims.Name
		if name == "" {
			name = claims.PreferredName
		}
		u, err = s.Store.Create(ctx, model.CollUsers, "", map[string]any{
			"email": strings.ToLower(claims.Email), "displayName": name, "roles": []string{s.Cfg.OIDC.DefaultRole},
			"status": "active", "authSource": "oidc", "oidcSubject": claims.Subject, "createdVia": "oidc-auto-provision",
		}, "oidc")
	}
	if err != nil {
		fail("sso_failed", err)
		return
	}
	if str(u.Data["status"]) != "active" {
		fail("account_disabled", nil)
		return
	}
	r = r.WithContext(context.WithValue(ctx, ctxKey{}, &Principal{UserID: u.ID, Name: str(u.Data["displayName"])}))
	s.audit(r, "login", model.CollUsers, u.ID, str(u.Data["email"]), nil, map[string]any{"via": "oidc"})
	s.startSession(w, r, u.ID, "oidc")
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) scimNotYet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(http.StatusNotImplemented)
	_, _ = w.Write([]byte(`{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"501","detail":"SCIM provisioning is on the Taisclann roadmap and not yet available"}`))
}
