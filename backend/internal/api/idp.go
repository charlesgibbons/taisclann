package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/config"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Identity providers: any number of OpenID Connect providers, each with its
// own sign-in button, mapping of groups to roles and multi-factor rule.
//
// The provider set by the TAISCLANN_OIDC_* environment variables, if any, is
// "env": its connection settings stay in the environment, and its record
// holds only the mapping and the multi-factor rule.

const envIdP = "env"

type roleMapping struct {
	Group string   `json:"group"`
	Roles []string `json:"roles"`
}

type identityProvider struct {
	ID             string        `json:"id"`
	Name           string        `json:"name"`
	Issuer         string        `json:"issuer"`
	ClientID       string        `json:"clientId"`
	ClientSecret   string        `json:"-"`
	Scopes         []string      `json:"scopes"`
	Enabled        bool          `json:"enabled"`
	AutoProvision  bool          `json:"autoProvision"`
	DefaultRole    string        `json:"defaultRole"`
	GroupsClaim    string        `json:"groupsClaim"`
	RoleMappings   []roleMapping `json:"roleMappings"`
	SyncRoles      bool          `json:"syncRoles"`
	UnmappedAction string        `json:"unmappedAction"` // "default": give the default role; "deny": refuse sign-in
	RequireMFA     bool          `json:"requireMfa"`
	MFAAmr         []string      `json:"mfaAmr"`
	ACRValues      string        `json:"acrValues"`
	ManagedBy      string        `json:"managedBy"` // "environment" or "taisclann"
	version        int
}

func (p identityProvider) view(publicURL string) map[string]any {
	return map[string]any{
		"id": p.ID, "name": p.Name, "issuer": p.Issuer, "clientId": p.ClientID, "hasClientSecret": p.ClientSecret != "",
		"scopes": p.Scopes, "enabled": p.Enabled, "autoProvision": p.AutoProvision, "defaultRole": p.DefaultRole,
		"groupsClaim": p.GroupsClaim, "roleMappings": p.RoleMappings, "syncRoles": p.SyncRoles,
		"unmappedAction": p.UnmappedAction, "requireMfa": p.RequireMFA, "mfaAmr": p.MFAAmr, "acrValues": p.ACRValues,
		"managedBy": p.ManagedBy, "redirectUrl": strings.TrimRight(publicURL, "/") + "/api/auth/oidc/callback", "version": p.version,
	}
}

func providerFromDoc(d store.Doc) identityProvider {
	p := identityProvider{
		ID: d.ID, Name: str(d.Data["name"]), Issuer: str(d.Data["issuer"]), ClientID: str(d.Data["clientId"]),
		ClientSecret: str(d.Data["clientSecret"]), Scopes: strSlice(d.Data["scopes"]), Enabled: d.Data["enabled"] != false,
		AutoProvision: d.Data["autoProvision"] == true, DefaultRole: str(d.Data["defaultRole"]), GroupsClaim: str(d.Data["groupsClaim"]),
		SyncRoles: d.Data["syncRoles"] == true, UnmappedAction: str(d.Data["unmappedAction"]),
		RequireMFA: d.Data["requireMfa"] == true, MFAAmr: strSlice(d.Data["mfaAmr"]), ACRValues: str(d.Data["acrValues"]),
		ManagedBy: "taisclann", version: d.Version,
	}
	if raw, ok := d.Data["roleMappings"].([]any); ok {
		for _, x := range raw {
			if m, ok := x.(map[string]any); ok && str(m["group"]) != "" {
				p.RoleMappings = append(p.RoleMappings, roleMapping{Group: str(m["group"]), Roles: strSlice(m["roles"])})
			}
		}
	}
	return p.withDefaults()
}

func (p identityProvider) withDefaults() identityProvider {
	if len(p.Scopes) == 0 {
		p.Scopes = []string{"openid", "profile", "email"}
	}
	if p.DefaultRole == "" {
		p.DefaultRole = "viewer"
	}
	if p.GroupsClaim == "" {
		p.GroupsClaim = "groups"
	}
	if p.UnmappedAction == "" {
		p.UnmappedAction = "default"
	}
	if len(p.MFAAmr) == 0 {
		p.MFAAmr = []string{"mfa"}
	}
	if p.RoleMappings == nil {
		p.RoleMappings = []roleMapping{}
	}
	return p
}

func (p identityProvider) policyData() map[string]any {
	ms := make([]any, 0, len(p.RoleMappings))
	for _, m := range p.RoleMappings {
		ms = append(ms, map[string]any{"group": m.Group, "roles": toAny(m.Roles)})
	}
	return map[string]any{
		"name": p.Name, "enabled": p.Enabled, "autoProvision": p.AutoProvision, "defaultRole": p.DefaultRole,
		"groupsClaim": p.GroupsClaim, "roleMappings": ms, "syncRoles": p.SyncRoles, "unmappedAction": p.UnmappedAction,
		"requireMfa": p.RequireMFA, "mfaAmr": toAny(p.MFAAmr), "acrValues": p.ACRValues,
	}
}

func toAny(xs []string) []any {
	out := make([]any, len(xs))
	for i, x := range xs {
		out[i] = x
	}
	return out
}

// envProvider is the environment's provider, with the mapping and rules an
// administrator saved for it.
func (s *Server) envProvider(ctx context.Context) (identityProvider, bool) {
	c := s.Cfg.OIDC
	if !c.Enabled() {
		return identityProvider{}, false
	}
	p := identityProvider{ID: envIdP, Name: c.DisplayName, Enabled: true, AutoProvision: c.AutoProvision, DefaultRole: c.DefaultRole}
	if d, err := s.Store.Get(ctx, model.CollIdPs, envIdP); err == nil {
		p = providerFromDoc(d)
	}
	p.ID, p.ManagedBy = envIdP, "environment"
	p.Issuer, p.ClientID, p.ClientSecret, p.Scopes = c.Issuer, c.ClientID, c.ClientSecret, c.Scopes
	if p.Name == "" {
		p.Name = c.DisplayName
	}
	return p.withDefaults(), true
}

func (s *Server) providers(ctx context.Context) ([]identityProvider, error) {
	var out []identityProvider
	if p, ok := s.envProvider(ctx); ok {
		out = append(out, p)
	}
	docs, err := store.ListAll(ctx, s.Store, model.CollIdPs, store.ListOptions{})
	if err != nil {
		return nil, err
	}
	var own []identityProvider
	for _, d := range docs {
		if d.ID != envIdP {
			own = append(own, providerFromDoc(d))
		}
	}
	slices.SortFunc(own, func(a, b identityProvider) int {
		return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return append(out, own...), nil
}

func (s *Server) provider(ctx context.Context, id string) (identityProvider, error) {
	if id == envIdP {
		if p, ok := s.envProvider(ctx); ok {
			return p, nil
		}
		return identityProvider{}, store.ErrNotFound
	}
	d, err := s.Store.Get(ctx, model.CollIdPs, id)
	if err != nil {
		return identityProvider{}, err
	}
	return providerFromDoc(d), nil
}

func (s *Server) enabledProviders(ctx context.Context) []identityProvider {
	all, _ := s.providers(ctx)
	var out []identityProvider
	for _, p := range all {
		if p.Enabled {
			out = append(out, p)
		}
	}
	return out
}

// oidcClient returns the OpenID Connect client for a provider, reusing it
// (and its cached discovery document and keys) while its settings are unchanged.
func (s *Server) oidcClient(p identityProvider) *auth.OIDC {
	redirect := strings.TrimRight(s.Cfg.PublicURL, "/") + "/api/auth/oidc/callback"
	if p.ID == envIdP && s.Cfg.OIDC.RedirectURL != "" {
		redirect = s.Cfg.OIDC.RedirectURL
	}
	cfg := config.OIDC{ID: p.ID, Issuer: strings.TrimRight(p.Issuer, "/"), ClientID: p.ClientID, ClientSecret: p.ClientSecret,
		RedirectURL: redirect, Scopes: p.Scopes, ACRValues: p.ACRValues, DisplayName: p.Name}
	key := fmt.Sprintf("%s|%s|%s|%s|%s|%s|%s", cfg.ID, cfg.Issuer, cfg.ClientID, cfg.ClientSecret, cfg.RedirectURL, strings.Join(cfg.Scopes, " "), cfg.ACRValues)
	s.idpMu.Lock()
	defer s.idpMu.Unlock()
	if s.idps == nil {
		s.idps = map[string]idpClient{}
	}
	if c, ok := s.idps[p.ID]; ok && c.key == key {
		return c.o
	}
	o := &auth.OIDC{Cfg: cfg, Store: s.Store, Client: s.oidcHTTP}
	s.idps[p.ID] = idpClient{key: key, o: o}
	return o
}

type idpClient struct {
	key string
	o   *auth.OIDC
}

// groupsFrom reads a provider's groups (or roles) claim: a list, or a single
// string.
func groupsFrom(c auth.Claims, claim string) []string {
	var out []string
	switch v := c.Raw[claim].(type) {
	case []any:
		for _, x := range v {
			if g := strings.TrimSpace(str(x)); g != "" {
				out = append(out, g)
			}
		}
	case string:
		if g := strings.TrimSpace(v); g != "" {
			out = append(out, g)
		}
	}
	if len(out) == 0 && claim == "groups" {
		out = c.Groups
	}
	return out
}

// rolesFor works out the roles a provider's groups give. matched is false when
// none of the person's groups is mapped.
func (p identityProvider) rolesFor(groups []string) (roles []string, matched bool) {
	for _, m := range p.RoleMappings {
		for _, g := range groups {
			if strings.EqualFold(strings.TrimSpace(m.Group), g) {
				matched = true
				for _, r := range m.Roles {
					if !slices.Contains(roles, r) {
						roles = append(roles, r)
					}
				}
			}
		}
	}
	if !matched {
		return []string{p.DefaultRole}, false
	}
	slices.Sort(roles)
	return roles, true
}

// mfaSatisfied reports whether the ID token says the person signed in with
// more than one factor, where the provider requires it.
func (p identityProvider) mfaSatisfied(c auth.Claims) bool {
	if !p.RequireMFA {
		return true
	}
	if c.ACR != "" && slices.Contains(strings.Fields(p.ACRValues), c.ACR) {
		return true
	}
	for _, a := range c.AMR {
		if slices.ContainsFunc(p.MFAAmr, func(want string) bool { return strings.EqualFold(want, a) }) {
			return true
		}
	}
	return false
}

func validIssuer(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("the issuer should be like https://login.example.org/tenant")
	}
	local := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return errors.New("the issuer must use https://")
	}
	return nil
}

// ---- API: providers ---------------------------------------------------------

func (s *Server) listIdPs(w http.ResponseWriter, r *http.Request) {
	ps, err := s.providers(r.Context())
	if err != nil {
		storeErr(w, err)
		return
	}
	out := make([]map[string]any, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.view(s.Cfg.PublicURL))
	}
	writeJSON(w, http.StatusOK, out)
}

type idpRequest struct {
	Name           *string       `json:"name"`
	Issuer         *string       `json:"issuer"`
	ClientID       *string       `json:"clientId"`
	ClientSecret   *string       `json:"clientSecret"` // empty keeps the current one
	Scopes         []string      `json:"scopes"`
	Enabled        *bool         `json:"enabled"`
	AutoProvision  *bool         `json:"autoProvision"`
	DefaultRole    *string       `json:"defaultRole"`
	GroupsClaim    *string       `json:"groupsClaim"`
	RoleMappings   []roleMapping `json:"roleMappings"`
	SyncRoles      *bool         `json:"syncRoles"`
	UnmappedAction *string       `json:"unmappedAction"`
	RequireMFA     *bool         `json:"requireMfa"`
	MFAAmr         []string      `json:"mfaAmr"`
	ACRValues      *string       `json:"acrValues"`
}

// apply changes p, checking each value. Connection settings of the
// environment's provider cannot be changed here.
func (s *Server) applyIdP(ctx context.Context, p *identityProvider, b idpRequest) error {
	env := p.ManagedBy == "environment"
	if env && (b.Issuer != nil || b.ClientID != nil || (b.ClientSecret != nil && *b.ClientSecret != "") || b.Scopes != nil) {
		return errors.New("this provider's issuer, client and scopes are set by TAISCLANN_OIDC_* environment variables")
	}
	set := func(dst *string, v *string) {
		if v != nil {
			*dst = strings.TrimSpace(*v)
		}
	}
	set(&p.Name, b.Name)
	set(&p.Issuer, b.Issuer)
	p.Issuer = strings.TrimRight(p.Issuer, "/")
	set(&p.ClientID, b.ClientID)
	if b.ClientSecret != nil && *b.ClientSecret != "" {
		p.ClientSecret = *b.ClientSecret
	}
	if b.Scopes != nil {
		p.Scopes = nil
		for _, sc := range b.Scopes {
			if sc = strings.TrimSpace(sc); sc != "" && !slices.Contains(p.Scopes, sc) {
				p.Scopes = append(p.Scopes, sc)
			}
		}
		if !slices.Contains(p.Scopes, "openid") {
			p.Scopes = append([]string{"openid"}, p.Scopes...)
		}
	}
	for _, f := range []struct {
		dst *bool
		v   *bool
	}{{&p.Enabled, b.Enabled}, {&p.AutoProvision, b.AutoProvision}, {&p.SyncRoles, b.SyncRoles}, {&p.RequireMFA, b.RequireMFA}} {
		if f.v != nil {
			*f.dst = *f.v
		}
	}
	set(&p.DefaultRole, b.DefaultRole)
	set(&p.GroupsClaim, b.GroupsClaim)
	set(&p.UnmappedAction, b.UnmappedAction)
	set(&p.ACRValues, b.ACRValues)
	if b.MFAAmr != nil {
		p.MFAAmr = nil
		for _, a := range b.MFAAmr {
			if a = strings.TrimSpace(a); a != "" {
				p.MFAAmr = append(p.MFAAmr, a)
			}
		}
	}
	if b.RoleMappings != nil {
		p.RoleMappings = []roleMapping{}
		for _, m := range b.RoleMappings {
			m.Group = strings.TrimSpace(m.Group)
			if m.Group == "" {
				continue
			}
			if err := s.validRoles(ctx, m.Roles); err != nil {
				return fmt.Errorf("group %s: %v", m.Group, err)
			}
			p.RoleMappings = append(p.RoleMappings, m)
		}
	}
	*p = p.withDefaults()
	switch {
	case p.Name == "":
		return errors.New("give the provider a name, shown on its sign-in button")
	case len(p.Name) > 60:
		return errors.New("the name is too long")
	case !env && p.ClientID == "":
		return errors.New("the client ID is required")
	case p.UnmappedAction != "default" && p.UnmappedAction != "deny":
		return errors.New("for people in no mapped group, choose default or deny")
	case p.RequireMFA && len(p.MFAAmr) == 0 && p.ACRValues == "":
		return errors.New("say which amr or acr values count as multi-factor sign-in")
	}
	if !env {
		if err := validIssuer(p.Issuer); err != nil {
			return err
		}
	}
	if _, err := s.Store.Get(ctx, model.CollRoles, p.DefaultRole); err != nil {
		return errors.New("unknown default role " + p.DefaultRole)
	}
	return nil
}

func (p identityProvider) data() map[string]any {
	d := p.policyData()
	if p.ManagedBy != "environment" {
		d["issuer"], d["clientId"], d["clientSecret"], d["scopes"] = p.Issuer, p.ClientID, p.ClientSecret, toAny(p.Scopes)
	}
	return d
}

func (s *Server) createIdP(w http.ResponseWriter, r *http.Request) {
	var b idpRequest
	if !readJSON(w, r, &b, 0) {
		return
	}
	ctx := r.Context()
	p := identityProvider{Enabled: true, ManagedBy: "taisclann"}
	if err := s.applyIdP(ctx, &p, b); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	d, err := s.Store.Create(ctx, model.CollIdPs, "", p.data(), principal(r).UserID)
	if err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "create", model.CollIdPs, d.ID, p.Name, nil, map[string]any{"issuer": p.Issuer})
	writeJSON(w, http.StatusCreated, providerFromDoc(d).view(s.Cfg.PublicURL))
}

func (s *Server) updateIdP(w http.ResponseWriter, r *http.Request) {
	var b idpRequest
	if !readJSON(w, r, &b, 0) {
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	p, err := s.provider(ctx, id)
	if err != nil {
		storeErr(w, err)
		return
	}
	before := p
	if err := s.applyIdP(ctx, &p, b); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !p.Enabled && before.Enabled {
		if err := s.checkSSOStillPossible(ctx, id); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	var d store.Doc
	if _, gerr := s.Store.Get(ctx, model.CollIdPs, id); errors.Is(gerr, store.ErrNotFound) && id == envIdP {
		d, err = s.Store.Create(ctx, model.CollIdPs, envIdP, p.data(), principal(r).UserID)
	} else {
		d, err = s.Store.Update(ctx, model.CollIdPs, id, p.data(), 0, principal(r).UserID)
	}
	if err != nil {
		storeErr(w, err)
		return
	}
	var changed []string
	for k, v := range map[string]bool{
		"name": before.Name != p.Name, "issuer": before.Issuer != p.Issuer, "clientId": before.ClientID != p.ClientID,
		"clientSecret": before.ClientSecret != p.ClientSecret, "enabled": before.Enabled != p.Enabled,
		"roleMappings": fmt.Sprint(before.RoleMappings) != fmt.Sprint(p.RoleMappings), "syncRoles": before.SyncRoles != p.SyncRoles,
		"requireMfa": before.RequireMFA != p.RequireMFA, "defaultRole": before.DefaultRole != p.DefaultRole,
		"autoProvision": before.AutoProvision != p.AutoProvision, "unmappedAction": before.UnmappedAction != p.UnmappedAction,
		"acrValues": before.ACRValues != p.ACRValues, "mfaAmr": fmt.Sprint(before.MFAAmr) != fmt.Sprint(p.MFAAmr),
		"groupsClaim": before.GroupsClaim != p.GroupsClaim, "scopes": fmt.Sprint(before.Scopes) != fmt.Sprint(p.Scopes),
	} {
		if v {
			changed = append(changed, k)
		}
	}
	slices.Sort(changed)
	s.audit(r, "update", model.CollIdPs, id, p.Name, changed, nil)
	out := providerFromDoc(d)
	if id == envIdP {
		out, _ = s.envProvider(ctx)
	}
	writeJSON(w, http.StatusOK, out.view(s.Cfg.PublicURL))
}

func (s *Server) deleteIdP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	if id == envIdP {
		writeErr(w, http.StatusBadRequest, "this provider is set by TAISCLANN_OIDC_* environment variables: remove them to remove it")
		return
	}
	p, err := s.provider(ctx, id)
	if err != nil {
		storeErr(w, err)
		return
	}
	if err := s.checkSSOStillPossible(ctx, id); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.Store.Delete(ctx, model.CollIdPs, id); err != nil {
		storeErr(w, err)
		return
	}
	s.forgetSCIM(ctx, id)
	s.audit(r, "delete", model.CollIdPs, id, p.Name, nil, nil)
	w.WriteHeader(http.StatusNoContent)
}

// testIdP reads a provider's discovery document, for the form's Test button.
func (s *Server) testIdP(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Issuer string `json:"issuer"`
	}
	if !readJSON(w, r, &b, 0) {
		return
	}
	issuer := strings.TrimRight(strings.TrimSpace(b.Issuer), "/")
	if err := validIssuer(issuer); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	o := &auth.OIDC{Cfg: config.OIDC{Issuer: issuer}, Store: s.Store, Client: s.oidcHTTP}
	if err := o.Discover(ctx); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "detail": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "detail": "The provider's discovery document was read and its issuer matches."})
}

// ---- Sign-in policy: single sign-on only -----------------------------------

type signInPolicy struct {
	SSOOnly         bool   `json:"ssoOnly"`
	EmergencyUserID string `json:"emergencyUserId"`
	// MFAForAdmins makes administrators who sign in with a password set
	// up a second factor (mfa.go).
	MFAForAdmins bool `json:"mfaForAdmins"`
}

func (s *Server) policy(ctx context.Context) signInPolicy {
	d, err := s.Store.Get(ctx, model.CollSettings, "global")
	if err != nil {
		return signInPolicy{}
	}
	return signInPolicy{SSOOnly: d.Data["ssoOnly"] == true, EmergencyUserID: str(d.Data["emergencyUserId"]), MFAForAdmins: d.Data["mfaForAdmins"] == true}
}

func (s *Server) getPolicy(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.policy(r.Context()))
}

// ssoAdmins counts active administrators who sign in with an enabled
// provider (and have done so, so the link is known to work), leaving out one
// provider if asked.
func (s *Server) ssoAdmins(ctx context.Context, withoutProvider string) (int, error) {
	enabled := map[string]bool{}
	for _, p := range s.enabledProviders(ctx) {
		if p.ID != withoutProvider {
			enabled[p.ID] = true
		}
	}
	users, err := store.ListAll(ctx, s.Store, model.CollUsers, store.ListOptions{Filter: map[string]string{"status": "active"}})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, u := range users {
		if str(u.Data["authSource"]) != "oidc" || str(u.Data["oidcSubject"]) == "" || !enabled[userProvider(u)] {
			continue
		}
		if perms, err := s.permissionsFor(ctx, strSlice(u.Data["roles"])); err == nil && perms.Has(auth.PermAll) {
			n++
		}
	}
	return n, nil
}

func userProvider(u store.Doc) string {
	if p := str(u.Data["oidcProvider"]); p != "" {
		return p
	}
	return envIdP // linked before there could be more than one
}

// checkSSOStillPossible refuses to remove or turn off a provider when, with
// passwords turned off, no administrator could sign in through another.
func (s *Server) checkSSOStillPossible(ctx context.Context, providerID string) error {
	if !s.policy(ctx).SSOOnly {
		return nil
	}
	if n, err := s.ssoAdmins(ctx, providerID); err != nil || n == 0 {
		return errors.New("passwords are turned off, and no administrator could then sign in with another provider: allow passwords first")
	}
	return nil
}

func (s *Server) putPolicy(w http.ResponseWriter, r *http.Request) {
	var b signInPolicy
	if !readJSON(w, r, &b, 0) {
		return
	}
	ctx := r.Context()
	g, err := s.Store.Get(ctx, model.CollSettings, "global")
	if err != nil {
		storeErr(w, err)
		return
	}
	if b.SSOOnly {
		if b.EmergencyUserID == "" {
			writeErr(w, http.StatusBadRequest, "choose an emergency administrator who can still sign in with a password")
			return
		}
		u, err := s.Store.Get(ctx, model.CollUsers, b.EmergencyUserID)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "unknown emergency administrator")
			return
		}
		perms, _ := s.permissionsFor(ctx, strSlice(u.Data["roles"]))
		if !perms.Has(auth.PermAll) || str(u.Data["status"]) != "active" || str(u.Data["passwordHash"]) == "" {
			writeErr(w, http.StatusBadRequest, "the emergency account must be an active administrator with a password")
			return
		}
		if n, err := s.ssoAdmins(ctx, ""); err != nil || n == 0 {
			writeErr(w, http.StatusBadRequest, "first, at least one administrator must have signed in with an enabled identity provider")
			return
		}
	}
	before := s.policy(ctx)
	g.Data["ssoOnly"] = b.SSOOnly
	g.Data["emergencyUserId"] = b.EmergencyUserID
	g.Data["mfaForAdmins"] = b.MFAForAdmins
	if _, err := s.Store.Update(ctx, model.CollSettings, "global", g.Data, 0, principal(r).UserID); err != nil {
		storeErr(w, err)
		return
	}
	if b.SSOOnly && !before.SSOOnly {
		// Sign out everyone who signed in with a password, except the emergency account.
		users, _ := store.ListAll(ctx, s.Store, model.CollUsers, store.ListOptions{})
		for _, u := range users {
			if u.ID != b.EmergencyUserID && str(u.Data["authSource"]) != "oidc" && str(u.Data["authSource"]) != "service" {
				_ = s.Sessions.DeleteForUser(ctx, u.ID)
			}
		}
	}
	s.audit(r, "update", model.CollSettings, "global", "sign-in policy", []string{"ssoOnly", "emergencyUserId"},
		map[string]any{"ssoOnly": b.SSOOnly, "emergencyUserId": b.EmergencyUserID})
	writeJSON(w, http.StatusOK, s.policy(ctx))
}

// AllowPasswords turns single-sign-on-only mode off, for the command line
// when no one can sign in.
func (s *Server) AllowPasswords(ctx context.Context) error {
	g, err := s.Store.Get(ctx, model.CollSettings, "global")
	if err != nil {
		return err
	}
	g.Data["ssoOnly"] = false
	if _, err := s.Store.Update(ctx, model.CollSettings, "global", g.Data, 0, ""); err != nil {
		return err
	}
	rec := map[string]any{"at": time.Now().UTC().Format(time.RFC3339), "action": "update", "collection": model.CollSettings,
		"docId": "global", "docName": "sign-in policy", "fields": []any{"ssoOnly"}, "ssoOnly": false,
		"actorName": "Command line (taisclann allow-passwords)"}
	if _, err := s.Store.Create(ctx, model.CollAudit, "", rec, ""); err != nil {
		slog.Error("writing audit record", "err", err)
	}
	return nil
}
