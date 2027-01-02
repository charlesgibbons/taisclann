package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	v := map[string]any{"status": "ok", "version": Version}
	if s.Cfg.TenantID != "" {
		v["tenant"] = s.Cfg.TenantID
	}
	writeJSON(w, http.StatusOK, v)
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
	providers := []map[string]any{}
	for _, p := range s.enabledProviders(r.Context()) {
		providers = append(providers, map[string]any{"id": p.ID, "name": p.Name})
	}
	oidcName := ""
	if len(providers) > 0 {
		oidcName = str(providers[0]["name"])
	}
	resp := map[string]any{
		"needsSetup":         needs,
		"organisationName":   s.setting(r.Context(), "organisationName"),
		"oidcEnabled":        len(providers) > 0, // kept for older front ends
		"oidcName":           oidcName,
		"providers":          providers,
		"ssoOnly":            !needs && s.policy(r.Context()).SSOOnly,
		"setupTokenRequired": needs && s.Cfg.SetupToken != "",
		"version":            Version,
		"modulesOff":         append([]string{}, s.Cfg.ModulesOff...),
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
	via := "local"
	if pol := s.policy(r.Context()); pol.SSOOnly {
		if u.ID != pol.EmergencyUserID {
			s.audit(r, "login_failed", model.CollUsers, u.ID, email, nil, map[string]any{"via": "local", "reason": "sso_only"})
			writeErr(w, http.StatusForbidden, "password sign-in is turned off: sign in with single sign-on")
			return
		}
		via = "emergency"
		slog.Warn("emergency administrator signed in with a password", "email", email, "ip", ip)
	}
	if auth.NeedsRehash(hash) {
		if nh, err := auth.HashPassword(req.Password); err == nil {
			u.Data["passwordHash"] = nh
			_, _ = s.Store.Update(r.Context(), model.CollUsers, u.ID, u.Data, 0, u.ID)
		}
	}
	// With a second factor set up, the password only earns a challenge.
	if s.beginMFA(w, r, u, via) {
		return
	}
	s.limiter.Reset("acct:" + email)
	mfa := ""
	if s.mfaRequiredFor(r.Context(), u) {
		mfa = "setup"
	}
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, &Principal{UserID: u.ID, Name: str(u.Data["displayName"])}))
	s.audit(r, "login", model.CollUsers, u.ID, email, nil, map[string]any{"via": via})
	s.startSessionMFA(w, r, u.ID, via, mfa)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "mfaSetupRequired": mfa == "setup"})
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
		"sessionExpiresAt": p.Session.ExpiresAt, "mfa": p.Session.MFA, "mfaSetupRequired": p.Session.MFA == "setup",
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
	ctx := r.Context()
	enabled := s.enabledProviders(ctx)
	id := r.URL.Query().Get("provider")
	if id == "" && len(enabled) == 1 {
		id = enabled[0].ID // older links, from when there was only one
	}
	var p *identityProvider
	for i := range enabled {
		if enabled[i].ID == id {
			p = &enabled[i]
		}
	}
	if p == nil {
		http.Redirect(w, r, "/login?error=sso_unavailable", http.StatusFound)
		return
	}
	if !s.limiter.Allow("oidc:" + s.clientIP(r)) { // starts, not failures: caps state-record creation
		writeErr(w, http.StatusTooManyRequests, "too many sign-in attempts")
		return
	}
	u, state, err := s.oidcClient(*p).Begin(ctx)
	if err != nil {
		slog.Error("OIDC begin", "provider", p.ID, "err", err)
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
	ctx := r.Context()
	providerID := ""
	fail := func(reason string, err error) {
		slog.Warn("OIDC sign-in failed", "provider", providerID, "reason", reason, "err", err)
		s.audit(r, "login_failed", model.CollUsers, "", "", nil, map[string]any{"via": "oidc", "provider": providerID, "reason": reason})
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
	providerID = auth.StateProvider(ctx, s.Store, state)
	p, err := s.provider(ctx, providerID)
	if err != nil || !p.Enabled {
		fail("sso_unavailable", fmt.Errorf("provider %q not found or turned off", providerID))
		return
	}
	claims, err := s.oidcClient(p).Complete(ctx, state, r.URL.Query().Get("code"))
	if err != nil {
		fail("sso_failed", err)
		return
	}
	if !p.mfaSatisfied(claims) {
		fail("mfa_required", fmt.Errorf("no multi-factor sign-in in the ID token (amr %v, acr %q)", claims.AMR, claims.ACR))
		return
	}
	roles, matched := p.rolesFor(groupsFrom(claims, p.GroupsClaim))
	deny := len(p.RoleMappings) > 0 && !matched && p.UnmappedAction == "deny"

	u, err := s.oidcUser(ctx, p, claims)
	if errors.Is(err, store.ErrNotFound) {
		needs, _ := s.needsSetup(ctx)
		if needs || !p.AutoProvision {
			fail("not_registered", errors.New("no matching account"))
			return
		}
		if deny {
			fail("no_role", errors.New("in none of the mapped groups"))
			return
		}
		name := claims.Name
		if name == "" {
			name = claims.PreferredName
		}
		u, err = s.Store.Create(ctx, model.CollUsers, "", map[string]any{
			"email": strings.ToLower(claims.Email), "displayName": name, "roles": roles,
			"status": "active", "authSource": "oidc", "oidcSubject": claims.Subject, "oidcProvider": p.ID, "createdVia": "oidc-auto-provision",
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
	// An account the provider provisions by SCIM takes its roles from its SCIM
	// groups, not from the ID token's claims.
	scimManaged := str(u.Data["scimProvider"]) == p.ID
	if p.SyncRoles && len(p.RoleMappings) > 0 && !scimManaged {
		if deny {
			fail("no_role", errors.New("in none of the mapped groups"))
			return
		}
		u = s.syncRoles(r, u, roles, p)
	}
	r = r.WithContext(context.WithValue(ctx, ctxKey{}, &Principal{UserID: u.ID, Name: str(u.Data["displayName"])}))
	s.audit(r, "login", model.CollUsers, u.ID, str(u.Data["email"]), nil, map[string]any{"via": "oidc", "provider": p.ID, "mfa": p.RequireMFA})
	s.startSession(w, r, u.ID, "oidc")
	http.Redirect(w, r, "/", http.StatusFound)
}

// oidcUser finds the account a provider's subject signs in to, linking a
// pre-created single sign-on account by verified email the first time.
func (s *Server) oidcUser(ctx context.Context, p identityProvider, c auth.Claims) (store.Doc, error) {
	bySub, err := store.ListAll(ctx, s.Store, model.CollUsers, store.ListOptions{Filter: map[string]string{"oidcSubject": c.Subject}})
	if err != nil {
		return store.Doc{}, err
	}
	for _, u := range bySub {
		if userProvider(u) == p.ID {
			return u, nil
		}
	}
	if c.Email == "" || (c.EmailVerified != nil && !*c.EmailVerified) {
		return store.Doc{}, store.ErrNotFound
	}
	// Only accounts an administrator pre-created for single sign-on (with this
	// provider, or any) are linked by email. Password accounts are never linked
	// this way, because some providers let users assert an email they do not own
	// ("nOAuth").
	byEmail, err := store.FindOne(ctx, s.Store, model.CollUsers, "email", strings.ToLower(c.Email))
	if err != nil {
		return store.Doc{}, err
	}
	want := str(byEmail.Data["oidcProvider"])
	if str(byEmail.Data["oidcSubject"]) != "" || str(byEmail.Data["authSource"]) != "oidc" || (want != "" && want != p.ID) {
		return store.Doc{}, store.ErrNotFound
	}
	byEmail.Data["oidcSubject"] = c.Subject
	byEmail.Data["oidcProvider"] = p.ID
	return s.Store.Update(ctx, model.CollUsers, byEmail.ID, byEmail.Data, 0, "oidc")
}

// syncRoles sets a user's roles from their provider groups, unless that would
// leave no active administrator.
func (s *Server) syncRoles(r *http.Request, u store.Doc, roles []string, p identityProvider) store.Doc {
	ctx := r.Context()
	before := strSlice(u.Data["roles"])
	cur := slices.Clone(before)
	slices.Sort(cur)
	if slices.Equal(cur, roles) {
		return u
	}
	if perms, _ := s.permissionsFor(ctx, roles); !perms.Has(auth.PermAll) {
		if was, _ := s.permissionsFor(ctx, before); was.Has(auth.PermAll) {
			if n, err := s.activeAdmins(ctx, u.ID); err != nil || n == 0 {
				slog.Warn("not removing the last administrator's role from provider groups", "user", u.ID, "provider", p.ID)
				return u
			}
		}
	}
	u.Data["roles"] = roles
	d, err := s.Store.Update(ctx, model.CollUsers, u.ID, u.Data, 0, "oidc")
	if err != nil {
		slog.Error("syncing roles from provider groups", "err", err)
		return u
	}
	s.audit(r, "update", model.CollUsers, u.ID, str(u.Data["email"]), []string{"roles"},
		map[string]any{"roles": roles, "previousRoles": before, "via": "identity provider groups", "provider": p.ID})
	return d
}
