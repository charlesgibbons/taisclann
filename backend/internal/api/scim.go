package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// SCIM 2.0 provisioning (RFC 7643 and RFC 7644), per identity provider.
//
// Each identity provider can have SCIM turned on, with a bearer token of its
// own. The provider then creates, updates, disables and deletes the accounts
// that sign in through it, and keeps its groups, whose membership gives roles
// through the provider's own group-to-role mapping (the same mapping single
// sign-on uses). Disabling or deleting an account ends its sessions and
// revokes its API tokens at once.
//
// A provider sees and manages only single sign-on accounts that belong to it:
// those it provisioned, those created for it by an administrator, and those
// created for "any provider" (which it adopts). Password and service accounts
// are never visible to SCIM.

const (
	scimTokenPrefix = "tcscim_"
	scimSchemaUser  = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimSchemaGroup = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimSchemaList  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimSchemaPatch = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	scimSchemaError = "urn:ietf:params:scim:api:messages:2.0:Error"
	scimEnterprise  = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
	scimMaxResults  = 500
	scimMaxBody     = 1 << 20
)

// ---- errors and responses ---------------------------------------------------

type scimError struct {
	status   int
	scimType string
	detail   string
}

func (e *scimError) Error() string { return e.detail }

func scimErr(status int, scimType, format string, a ...any) *scimError {
	return &scimError{status: status, scimType: scimType, detail: fmt.Sprintf(format, a...)}
}

func scimWrite(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func scimFail(w http.ResponseWriter, err error) {
	var se *scimError
	if !errors.As(err, &se) {
		switch {
		case errors.Is(err, store.ErrNotFound):
			se = scimErr(http.StatusNotFound, "", "no such resource")
		default:
			slog.Error("SCIM request", "err", err)
			se = scimErr(http.StatusInternalServerError, "", "something went wrong in Taisclann")
		}
	}
	body := map[string]any{"schemas": []string{scimSchemaError}, "status": strconv.Itoa(se.status), "detail": se.detail}
	if se.scimType != "" {
		body["scimType"] = se.scimType
	}
	scimWrite(w, se.status, body)
}

// ---- configuration: one per identity provider -------------------------------

type scimConfig struct {
	Provider   string
	TokenHash  string
	CreatedAt  string
	LastUsedAt string
}

func (s *Server) scimConfig(ctx context.Context, providerID string) (scimConfig, bool) {
	d, err := s.Store.Get(ctx, model.CollSCIM, providerID)
	if err != nil || str(d.Data["tokenHash"]) == "" {
		return scimConfig{Provider: providerID}, false
	}
	return scimConfig{Provider: providerID, TokenHash: str(d.Data["tokenHash"]), CreatedAt: str(d.Data["createdAt"]),
		LastUsedAt: str(d.Data["lastUsedAt"])}, true
}

func (s *Server) scimBase() string { return strings.TrimRight(s.Cfg.PublicURL, "/") + "/scim/v2" }

// GET /api/identity-providers/{id}/scim
func (s *Server) getSCIM(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.provider(ctx, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	c, on := s.scimConfig(ctx, p.ID)
	users, groups := 0, 0
	all, _ := store.ListAll(ctx, s.Store, model.CollUsers, store.ListOptions{Filter: map[string]string{"scimProvider": p.ID}})
	users = len(all)
	gs, _ := store.ListAll(ctx, s.Store, model.CollSCIMGroups, store.ListOptions{Filter: map[string]string{"provider": p.ID}})
	groups = len(gs)
	writeJSON(w, http.StatusOK, map[string]any{"enabled": on, "baseUrl": s.scimBase(), "tokenCreatedAt": c.CreatedAt,
		"lastUsedAt": c.LastUsedAt, "users": users, "groups": groups})
}

// POST /api/identity-providers/{id}/scim/token: turns SCIM on with a new
// token, or replaces the token. The token is shown once.
func (s *Server) newSCIMToken(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.provider(ctx, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	raw := scimTokenPrefix + auth.RandomToken(32)
	data := map[string]any{"provider": p.ID, "tokenHash": tokenHash(raw), "createdAt": time.Now().UTC().Format(time.RFC3339)}
	_, replaced := s.scimConfig(ctx, p.ID)
	if _, err := s.Store.Get(ctx, model.CollSCIM, p.ID); err == nil {
		_, err = s.Store.Update(ctx, model.CollSCIM, p.ID, data, 0, principal(r).UserID)
		if err != nil {
			storeErr(w, err)
			return
		}
	} else if _, err := s.Store.Create(ctx, model.CollSCIM, p.ID, data, principal(r).UserID); err != nil {
		storeErr(w, err)
		return
	}
	action := "scim_enabled"
	if replaced {
		action = "scim_token_replaced"
	}
	s.audit(r, action, model.CollIdPs, p.ID, p.Name, nil, nil)
	writeJSON(w, http.StatusOK, map[string]any{"token": raw, "baseUrl": s.scimBase(), "enabled": true})
}

// DELETE /api/identity-providers/{id}/scim: turns SCIM off. Accounts and
// groups it provisioned stay as they are.
func (s *Server) deleteSCIM(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.provider(ctx, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	if err := s.Store.Delete(ctx, model.CollSCIM, p.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		storeErr(w, err)
		return
	}
	s.audit(r, "scim_disabled", model.CollIdPs, p.ID, p.Name, nil, nil)
	w.WriteHeader(http.StatusNoContent)
}

// forgetSCIM removes a deleted provider's SCIM token and groups.
func (s *Server) forgetSCIM(ctx context.Context, providerID string) {
	_ = s.Store.Delete(ctx, model.CollSCIM, providerID)
	gs, _ := store.ListAll(ctx, s.Store, model.CollSCIMGroups, store.ListOptions{Filter: map[string]string{"provider": providerID}})
	for _, g := range gs {
		_ = s.Store.Delete(ctx, model.CollSCIMGroups, g.ID)
	}
}

// ---- the SCIM endpoint --------------------------------------------------------

type scimCtx struct {
	p    identityProvider
	r    *http.Request
	base string
}

// scimAuth finds the provider whose token this is.
func (s *Server) scimAuth(r *http.Request) (identityProvider, error) {
	ctx := r.Context()
	h := r.Header.Get("Authorization")
	raw := strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	if !strings.HasPrefix(h, "Bearer ") || !strings.HasPrefix(raw, scimTokenPrefix) {
		return identityProvider{}, errors.New("no SCIM token")
	}
	want := tokenHash(raw)
	cfgs, err := store.ListAll(ctx, s.Store, model.CollSCIM, store.ListOptions{Filter: map[string]string{"tokenHash": want}})
	if err != nil || len(cfgs) != 1 {
		return identityProvider{}, errors.New("unknown SCIM token")
	}
	p, err := s.provider(ctx, cfgs[0].ID)
	if err != nil {
		return identityProvider{}, err
	}
	// Note the last use, at most once a minute.
	d := cfgs[0]
	if t, _ := time.Parse(time.RFC3339, str(d.Data["lastUsedAt"])); time.Since(t) > time.Minute {
		d.Data["lastUsedAt"] = time.Now().UTC().Format(time.RFC3339)
		_, _ = s.Store.Update(ctx, model.CollSCIM, d.ID, d.Data, 0, "scim")
	}
	return p, nil
}

// scim serves /scim/v2/...
func (s *Server) scim(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if s.limiter.Blocked("scim-ip:"+ip, 30) {
		scimFail(w, scimErr(http.StatusTooManyRequests, "", "too many invalid tokens from this address; wait a few minutes"))
		return
	}
	p, err := s.scimAuth(r)
	if err != nil {
		s.limiter.Fail("scim-ip:" + ip)
		w.Header().Set("WWW-Authenticate", `Bearer realm="taisclann-scim"`)
		scimFail(w, scimErr(http.StatusUnauthorized, "", "a valid SCIM bearer token is needed: make one under Administration, Sign-in & identity"))
		return
	}
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, &Principal{UserID: "scim:" + p.ID, Name: "SCIM from " + p.Name}))
	c := &scimCtx{p: p, r: r, base: s.scimBase()}

	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, "/scim/v2"), "/"), "/")
	res, id := parts[0], ""
	if len(parts) > 1 {
		id = parts[1]
	}
	if len(parts) > 2 {
		scimFail(w, scimErr(http.StatusNotFound, "", "no such endpoint"))
		return
	}
	var out any
	status := http.StatusOK
	switch {
	case res == "ServiceProviderConfig" && r.Method == http.MethodGet:
		out = s.scimServiceProviderConfig(c)
	case res == "ResourceTypes" && r.Method == http.MethodGet:
		if out = scimResourceTypes(c, id); out == nil {
			err = scimErr(http.StatusNotFound, "", "no such resource type")
		}
	case res == "Schemas" && r.Method == http.MethodGet:
		if out = scimSchemas(id); out == nil {
			err = scimErr(http.StatusNotFound, "", "no such schema")
		}
	case res == "Users":
		out, status, err = s.scimUsers(c, id)
	case res == "Groups":
		out, status, err = s.scimGroups(c, id)
	case res == "Bulk":
		err = scimErr(http.StatusNotImplemented, "", "bulk operations are not supported")
	default:
		err = scimErr(http.StatusNotFound, "", "no such endpoint")
	}
	if err != nil {
		scimFail(w, err)
		return
	}
	if out == nil {
		w.WriteHeader(status)
		return
	}
	if m, ok := out.(map[string]any); ok {
		if meta, ok := m["meta"].(map[string]any); ok {
			if v, ok := meta["version"].(string); ok {
				w.Header().Set("ETag", v)
			}
			if loc, ok := meta["location"].(string); ok && status == http.StatusCreated {
				w.Header().Set("Location", loc)
			}
		}
	}
	scimWrite(w, status, out)
}

func scimBody(r *http.Request) (map[string]any, error) {
	ct := r.Header.Get("Content-Type")
	if ct != "" && !strings.HasPrefix(ct, "application/scim+json") && !strings.HasPrefix(ct, "application/json") {
		return nil, scimErr(http.StatusUnsupportedMediaType, "", "send application/scim+json")
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, scimMaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(b) > scimMaxBody {
		return nil, scimErr(http.StatusRequestEntityTooLarge, "", "the request is too large")
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, scimErr(http.StatusBadRequest, "invalidSyntax", "the body is not valid JSON: %v", err)
	}
	return m, nil
}

// ---- discovery ----------------------------------------------------------------

func (s *Server) scimServiceProviderConfig(c *scimCtx) map[string]any {
	return map[string]any{
		"schemas":          []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"documentationUri": "https://github.com/charlesgibbons/taisclann/blob/main/docs/SCIM.md",
		"patch":            map[string]any{"supported": true},
		"bulk":             map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":           map[string]any{"supported": true, "maxResults": scimMaxResults},
		"changePassword":   map[string]any{"supported": false},
		"sort":             map[string]any{"supported": false},
		"etag":             map[string]any{"supported": true},
		"authenticationSchemes": []any{map[string]any{"type": "oauthbearertoken", "name": "Bearer token",
			"description": "A token made for this identity provider under Administration, Sign-in & identity", "primary": true}},
		"meta": map[string]any{"resourceType": "ServiceProviderConfig", "location": c.base + "/ServiceProviderConfig"},
	}
}

func scimResourceTypes(c *scimCtx, id string) any {
	types := []map[string]any{
		{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": "User", "name": "User", "endpoint": "/Users",
			"description": "A person who signs in through this identity provider", "schema": scimSchemaUser,
			"schemaExtensions": []any{map[string]any{"schema": scimEnterprise, "required": false}},
			"meta":             map[string]any{"resourceType": "ResourceType", "location": c.base + "/ResourceTypes/User"}},
		{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": "Group", "name": "Group", "endpoint": "/Groups",
			"description": "A group whose members get roles through the provider's group mapping", "schema": scimSchemaGroup,
			"meta": map[string]any{"resourceType": "ResourceType", "location": c.base + "/ResourceTypes/Group"}},
	}
	for _, t := range types {
		if id != "" && t["id"] == id {
			return t
		}
	}
	if id != "" {
		return nil
	}
	return scimList(anyList(types), len(types), 1)
}

func scimSchemas(id string) any {
	attr := func(name, typ string, multi, required bool, uniq string) map[string]any {
		return map[string]any{"name": name, "type": typ, "multiValued": multi, "required": required, "caseExact": false,
			"mutability": "readWrite", "returned": "default", "uniqueness": uniq}
	}
	user := map[string]any{"id": scimSchemaUser, "name": "User", "description": "A Taisclann account",
		"attributes": []any{attr("userName", "string", false, true, "server"), attr("displayName", "string", false, false, "none"),
			attr("name", "complex", false, false, "none"), attr("emails", "complex", true, false, "none"),
			attr("active", "boolean", false, false, "none"), attr("externalId", "string", false, false, "none")}}
	group := map[string]any{"id": scimSchemaGroup, "name": "Group", "description": "A group of accounts",
		"attributes": []any{attr("displayName", "string", false, true, "server"), attr("members", "complex", true, false, "none"),
			attr("externalId", "string", false, false, "none")}}
	all := []any{user, group}
	switch id {
	case "":
		return scimList(all, 2, 1)
	case scimSchemaUser:
		return user
	case scimSchemaGroup:
		return group
	}
	return nil
}

func anyList[T any](xs []T) []any {
	out := make([]any, len(xs))
	for i, x := range xs {
		out[i] = x
	}
	return out
}

func scimList(items []any, total, start int) map[string]any {
	if items == nil {
		items = []any{}
	}
	return map[string]any{"schemas": []string{scimSchemaList}, "totalResults": total, "startIndex": start,
		"itemsPerPage": len(items), "Resources": items}
}

// ---- filters and paging --------------------------------------------------------

var scimFilterRe = regexp.MustCompile(`(?i)^\s*([A-Za-z0-9_.:\[\]"= ]+?)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*$`)

// scimFilter reads the simple filters identity providers send: one
// attribute, "eq", a quoted value.
func scimFilter(r *http.Request) (attr, value string, err error) {
	f := strings.TrimSpace(r.URL.Query().Get("filter"))
	if f == "" {
		return "", "", nil
	}
	m := scimFilterRe.FindStringSubmatch(f)
	if m == nil {
		return "", "", scimErr(http.StatusBadRequest, "invalidFilter", "only filters of the form attribute eq \"value\" are supported")
	}
	v, uerr := strconv.Unquote(`"` + m[2] + `"`)
	if uerr != nil {
		v = m[2]
	}
	a := strings.ToLower(strings.TrimSpace(m[1]))
	a = strings.TrimPrefix(a, strings.ToLower(scimSchemaUser)+":")
	a = strings.TrimPrefix(a, strings.ToLower(scimSchemaGroup)+":")
	if a == `emails[type eq "work"].value` {
		a = "emails.value"
	}
	return a, v, nil
}

func scimPage(r *http.Request, items []any) map[string]any {
	start, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
	if start < 1 {
		start = 1
	}
	count := 100
	if c, err := strconv.Atoi(r.URL.Query().Get("count")); err == nil && c >= 0 {
		count = min(c, scimMaxResults)
	}
	total := len(items)
	from := min(start-1, total)
	to := min(from+count, total)
	return scimList(items[from:to], total, start)
}

// ---- users ---------------------------------------------------------------------

// scimMine reports whether an account belongs to this provider for SCIM.
func scimMine(u store.Doc, pid string) bool {
	if str(u.Data["authSource"]) != "oidc" {
		return false
	}
	op, sp := str(u.Data["oidcProvider"]), str(u.Data["scimProvider"])
	return (op == "" || op == pid) && (sp == "" || sp == pid)
}

func (c *scimCtx) userView(u store.Doc, groups []store.Doc) map[string]any {
	email := str(u.Data["email"])
	userName := str(u.Data["scimUserName"])
	if userName == "" {
		userName = email
	}
	v := map[string]any{
		"schemas":     []string{scimSchemaUser},
		"id":          u.ID,
		"userName":    userName,
		"displayName": str(u.Data["displayName"]),
		"active":      str(u.Data["status"]) == "active",
		"emails":      []any{map[string]any{"value": email, "type": "work", "primary": true}},
		"meta": map[string]any{"resourceType": "User", "created": u.CreatedAt.UTC().Format(time.RFC3339),
			"lastModified": u.UpdatedAt.UTC().Format(time.RFC3339), "location": c.base + "/Users/" + u.ID,
			"version": fmt.Sprintf(`W/"%d"`, u.Version)},
	}
	if x := str(u.Data["externalId"]); x != "" {
		v["externalId"] = x
	}
	name := map[string]any{}
	for _, k := range []string{"givenName", "familyName"} {
		if x := str(u.Data[k]); x != "" {
			name[k] = x
		}
	}
	if len(name) > 0 {
		name["formatted"] = strings.TrimSpace(str(u.Data["givenName"]) + " " + str(u.Data["familyName"]))
		v["name"] = name
	}
	var gs []any
	for _, g := range groups {
		if slices.Contains(strSlice(g.Data["members"]), u.ID) {
			gs = append(gs, map[string]any{"value": g.ID, "display": str(g.Data["displayName"]), "$ref": c.base + "/Groups/" + g.ID})
		}
	}
	if len(gs) > 0 {
		v["groups"] = gs
	}
	return v
}

func (s *Server) providerGroups(ctx context.Context, pid string) []store.Doc {
	gs, _ := store.ListAll(ctx, s.Store, model.CollSCIMGroups, store.ListOptions{Filter: map[string]string{"provider": pid}})
	return gs
}

func (s *Server) scimUsers(c *scimCtx, id string) (any, int, error) {
	ctx := c.r.Context()
	pid := c.p.ID
	get := func() (store.Doc, error) {
		u, err := s.Store.Get(ctx, model.CollUsers, id)
		if err != nil || !scimMine(u, pid) {
			return store.Doc{}, scimErr(http.StatusNotFound, "", "no such user")
		}
		return u, nil
	}
	switch {
	case id == "" && c.r.Method == http.MethodGet:
		attr, val, err := scimFilter(c.r)
		if err != nil {
			return nil, 0, err
		}
		var all []store.Doc
		switch attr {
		case "":
			all, err = store.ListAll(ctx, s.Store, model.CollUsers, store.ListOptions{Filter: map[string]string{"authSource": "oidc"}})
		case "username", "emails.value", "emails":
			all, err = store.ListAll(ctx, s.Store, model.CollUsers, store.ListOptions{Filter: map[string]string{"email": strings.ToLower(val)}})
			if attr == "username" {
				more, _ := store.ListAll(ctx, s.Store, model.CollUsers, store.ListOptions{Filter: map[string]string{"scimUserName": val}})
				for _, m := range more {
					if !slices.ContainsFunc(all, func(d store.Doc) bool { return d.ID == m.ID }) {
						all = append(all, m)
					}
				}
			}
		case "externalid":
			all, err = store.ListAll(ctx, s.Store, model.CollUsers, store.ListOptions{Filter: map[string]string{"externalId": val}})
		case "id":
			if u, gerr := s.Store.Get(ctx, model.CollUsers, val); gerr == nil {
				all = []store.Doc{u}
			}
		case "displayname":
			all, err = store.ListAll(ctx, s.Store, model.CollUsers, store.ListOptions{Filter: map[string]string{"displayName": val}})
		default:
			return nil, 0, scimErr(http.StatusBadRequest, "invalidFilter", "users can be filtered by userName, emails.value, externalId, id or displayName")
		}
		if err != nil {
			return nil, 0, err
		}
		groups := s.providerGroups(ctx, pid)
		var items []any
		for _, u := range all {
			// A filter for one person also finds an account made for "any
			// provider", so the provider adopts it rather than making a second.
			if scimMine(u, pid) && (attr != "" || str(u.Data["scimProvider"]) == pid || str(u.Data["oidcProvider"]) == pid) {
				items = append(items, c.userView(u, groups))
			}
		}
		return scimPage(c.r, items), http.StatusOK, nil

	case id == "" && c.r.Method == http.MethodPost:
		body, err := scimBody(c.r)
		if err != nil {
			return nil, 0, err
		}
		u, err := s.scimCreateUser(c, body)
		if err != nil {
			return nil, 0, err
		}
		return c.userView(u, nil), http.StatusCreated, nil

	case id != "" && c.r.Method == http.MethodGet:
		u, err := get()
		if err != nil {
			return nil, 0, err
		}
		return c.userView(u, s.providerGroups(ctx, pid)), http.StatusOK, nil

	case id != "" && (c.r.Method == http.MethodPut || c.r.Method == http.MethodPatch):
		u, err := get()
		if err != nil {
			return nil, 0, err
		}
		body, err := scimBody(c.r)
		if err != nil {
			return nil, 0, err
		}
		changes := map[string]any{}
		if c.r.Method == http.MethodPut {
			changes, err = scimUserAttrs(body, true)
		} else {
			changes, err = scimUserPatch(body)
		}
		if err != nil {
			return nil, 0, err
		}
		u, err = s.scimApplyUser(c, u, changes)
		if err != nil {
			return nil, 0, err
		}
		return c.userView(u, s.providerGroups(ctx, pid)), http.StatusOK, nil

	case id != "" && c.r.Method == http.MethodDelete:
		u, err := get()
		if err != nil {
			return nil, 0, err
		}
		if err := s.scimDeleteUser(c, u); err != nil {
			return nil, 0, err
		}
		return nil, http.StatusNoContent, nil
	}
	return nil, 0, scimErr(http.StatusMethodNotAllowed, "", "method not allowed here")
}

// scimBool reads a boolean that may come as true or as "True" (Entra ID).
func scimBool(v any) (bool, bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		b, err := strconv.ParseBool(strings.TrimSpace(x))
		return b, err == nil
	}
	return false, false
}

// scimUserAttrs reads the attributes Taisclann keeps from a whole user
// resource: userName, emails, name, displayName, externalId, active.
func scimUserAttrs(body map[string]any, whole bool) (map[string]any, error) {
	out := map[string]any{}
	if v, ok := body["userName"]; ok {
		out["userName"] = strings.TrimSpace(str(v))
	}
	if v, ok := body["externalId"]; ok {
		out["externalId"] = strings.TrimSpace(str(v))
	}
	if v, ok := body["displayName"]; ok {
		out["displayName"] = strings.TrimSpace(str(v))
	}
	if n, ok := body["name"].(map[string]any); ok {
		for _, k := range []string{"givenName", "familyName", "formatted"} {
			if v, ok := n[k]; ok {
				out["name."+k] = strings.TrimSpace(str(v))
			}
		}
	}
	if es, ok := body["emails"].([]any); ok {
		if e := primaryEmail(es); e != "" {
			out["email"] = e
		}
	}
	if v, ok := body["active"]; ok {
		b, good := scimBool(v)
		if !good {
			return nil, scimErr(http.StatusBadRequest, "invalidValue", "active must be true or false")
		}
		out["active"] = b
	} else if whole {
		out["active"] = true
	}
	return out, nil
}

func primaryEmail(es []any) string {
	first := ""
	for _, x := range es {
		m, ok := x.(map[string]any)
		if !ok {
			continue
		}
		v := strings.TrimSpace(str(m["value"]))
		if v == "" {
			continue
		}
		if p, _ := scimBool(m["primary"]); p {
			return v
		}
		if first == "" {
			first = v
		}
	}
	return first
}

// scimUserPatch turns a PatchOp into attribute changes. Entra ID, Okta and
// Keycloak send replace and add operations with a path, or with no path and
// an object of attributes; "remove" clears an attribute.
func scimUserPatch(body map[string]any) (map[string]any, error) {
	ops, ok := body["Operations"].([]any)
	if !ok {
		return nil, scimErr(http.StatusBadRequest, "invalidSyntax", "a PATCH needs Operations")
	}
	out := map[string]any{}
	for _, x := range ops {
		op, _ := x.(map[string]any)
		kind := strings.ToLower(str(op["op"]))
		path := strings.TrimSpace(str(op["path"]))
		val := op["value"]
		if kind != "add" && kind != "replace" && kind != "remove" {
			return nil, scimErr(http.StatusBadRequest, "invalidSyntax", "unknown operation %q", str(op["op"]))
		}
		if path == "" {
			m, ok := val.(map[string]any)
			if !ok {
				return nil, scimErr(http.StatusBadRequest, "noTarget", "an operation without a path needs an object value")
			}
			// Paths may be written as keys ("name.givenName", or with the schema).
			flat := map[string]any{}
			for k, v := range m {
				k = strings.TrimPrefix(k, scimSchemaUser+":")
				if strings.HasPrefix(k, "name.") {
					flat["name"] = mergeMap(flat["name"], strings.TrimPrefix(k, "name."), v)
					continue
				}
				if strings.HasPrefix(k, "emails[") && strings.HasSuffix(k, "].value") {
					flat["emails"] = []any{map[string]any{"value": v, "primary": true}}
					continue
				}
				flat[k] = v
			}
			attrs, err := scimUserAttrs(flat, false)
			if err != nil {
				return nil, err
			}
			for k, v := range attrs {
				out[k] = v
			}
			continue
		}
		key := strings.ToLower(strings.TrimPrefix(path, scimSchemaUser+":"))
		if kind == "remove" {
			val = ""
		}
		switch {
		case key == "active":
			if kind == "remove" {
				continue
			}
			b, good := scimBool(val)
			if !good {
				return nil, scimErr(http.StatusBadRequest, "invalidValue", "active must be true or false")
			}
			out["active"] = b
		case key == "username":
			out["userName"] = strings.TrimSpace(str(val))
		case key == "displayname":
			out["displayName"] = strings.TrimSpace(str(val))
		case key == "externalid":
			out["externalId"] = strings.TrimSpace(str(val))
		case key == "name.givenname":
			out["name.givenName"] = strings.TrimSpace(str(val))
		case key == "name.familyname":
			out["name.familyName"] = strings.TrimSpace(str(val))
		case key == "name.formatted":
			out["name.formatted"] = strings.TrimSpace(str(val))
		case key == "name":
			if m, ok := val.(map[string]any); ok {
				attrs, _ := scimUserAttrs(map[string]any{"name": m}, false)
				for k, v := range attrs {
					out[k] = v
				}
			}
		case key == "emails" || (strings.HasPrefix(key, "emails[") && strings.HasSuffix(key, ".value")):
			if kind == "remove" {
				continue // an account always keeps its email
			}
			switch v := val.(type) {
			case string:
				out["email"] = strings.TrimSpace(v)
			case []any:
				if e := primaryEmail(v); e != "" {
					out["email"] = e
				}
			}
		default:
			// Attributes Taisclann does not keep (title, phone numbers, the
			// enterprise extension) are accepted and ignored.
		}
	}
	return out, nil
}

func mergeMap(m any, k string, v any) map[string]any {
	out, _ := m.(map[string]any)
	if out == nil {
		out = map[string]any{}
	}
	out[k] = v
	return out
}

func validEmail(e string) bool {
	at := strings.LastIndex(e, "@")
	return at > 0 && at < len(e)-1 && !strings.ContainsAny(e, " \t\r\n<>")
}

func (s *Server) scimCreateUser(c *scimCtx, body map[string]any) (store.Doc, error) {
	ctx := c.r.Context()
	attrs, err := scimUserAttrs(body, true)
	if err != nil {
		return store.Doc{}, err
	}
	userName := str(attrs["userName"])
	if userName == "" {
		return store.Doc{}, scimErr(http.StatusBadRequest, "invalidValue", "userName is required")
	}
	email := str(attrs["email"])
	if email == "" && validEmail(userName) {
		email = userName
	}
	email = strings.ToLower(email)
	if !validEmail(email) {
		return store.Doc{}, scimErr(http.StatusBadRequest, "invalidValue", "Taisclann needs an email address: send one in emails, or as the userName")
	}
	if existing, err := store.FindOne(ctx, s.Store, model.CollUsers, "email", email); err == nil {
		if scimMine(existing, c.p.ID) {
			return store.Doc{}, scimErr(http.StatusConflict, "uniqueness", "a user with this email already exists (id %s)", existing.ID)
		}
		return store.Doc{}, scimErr(http.StatusConflict, "uniqueness", "an account with this email exists and does not sign in through this identity provider")
	} else if !errors.Is(err, store.ErrNotFound) {
		return store.Doc{}, err
	}
	data := map[string]any{
		"email": email, "scimUserName": userName, "authSource": "oidc", "oidcProvider": c.p.ID, "scimProvider": c.p.ID,
		"createdVia": "scim", "status": "active",
	}
	setNames(data, attrs)
	if attrs["active"] == false {
		data["status"] = "disabled"
	}
	if x := str(attrs["externalId"]); x != "" {
		data["externalId"] = x
	}
	roles, _ := s.scimRolesFor(ctx, c.p, "")
	data["roles"] = roles
	u, err := s.Store.Create(ctx, model.CollUsers, "", data, "scim:"+c.p.ID)
	if err != nil {
		return store.Doc{}, err
	}
	s.audit(c.r, "create", model.CollUsers, u.ID, email, nil, map[string]any{"via": "scim", "provider": c.p.ID, "roles": roles})
	return u, nil
}

// setNames keeps the display name and the parts of the name.
func setNames(data map[string]any, attrs map[string]any) {
	if v, ok := attrs["name.givenName"]; ok {
		data["givenName"] = v
	}
	if v, ok := attrs["name.familyName"]; ok {
		data["familyName"] = v
	}
	if v, ok := attrs["displayName"]; ok && str(v) != "" {
		data["displayName"] = v
		return
	}
	if str(data["displayName"]) != "" {
		if _, given := attrs["name.givenName"]; !given {
			if _, fam := attrs["name.familyName"]; !fam {
				return
			}
		}
	}
	name := str(attrs["name.formatted"])
	if name == "" {
		name = strings.TrimSpace(str(data["givenName"]) + " " + str(data["familyName"]))
	}
	if name == "" && str(data["displayName"]) == "" {
		name = str(data["email"])
	}
	if name != "" {
		data["displayName"] = name
	}
}

func (s *Server) scimApplyUser(c *scimCtx, u store.Doc, attrs map[string]any) (store.Doc, error) {
	ctx := c.r.Context()
	before := map[string]any{"email": u.Data["email"], "displayName": u.Data["displayName"], "status": u.Data["status"],
		"externalId": u.Data["externalId"], "givenName": u.Data["givenName"], "familyName": u.Data["familyName"]}
	if v := str(attrs["userName"]); v != "" {
		u.Data["scimUserName"] = v
		if _, has := attrs["email"]; !has && validEmail(v) {
			attrs["email"] = v
		}
	}
	if v, ok := attrs["email"]; ok {
		e := strings.ToLower(str(v))
		if !validEmail(e) {
			return store.Doc{}, scimErr(http.StatusBadRequest, "invalidValue", "not an email address: %q", e)
		}
		if e != str(u.Data["email"]) {
			if other, err := store.FindOne(ctx, s.Store, model.CollUsers, "email", e); err == nil && other.ID != u.ID {
				return store.Doc{}, scimErr(http.StatusConflict, "uniqueness", "another account has the email %s", e)
			}
			u.Data["email"] = e
		}
	}
	if v, ok := attrs["externalId"]; ok {
		u.Data["externalId"] = v
	}
	setNames(u.Data, attrs)
	disabling := false
	if v, ok := attrs["active"]; ok {
		if v == false && str(u.Data["status"]) == "active" {
			if err := s.notLastAdmin(ctx, u); err != nil {
				return store.Doc{}, err
			}
			disabling = true
			u.Data["status"] = "disabled"
		} else if v == true {
			u.Data["status"] = "active"
		}
	}
	// The provider now manages this account.
	u.Data["scimProvider"] = c.p.ID
	u.Data["oidcProvider"] = c.p.ID
	after := map[string]any{"email": u.Data["email"], "displayName": u.Data["displayName"], "status": u.Data["status"],
		"externalId": u.Data["externalId"], "givenName": u.Data["givenName"], "familyName": u.Data["familyName"]}
	changed := changedFields(before, after)
	d, err := s.Store.Update(ctx, model.CollUsers, u.ID, u.Data, 0, "scim:"+c.p.ID)
	if err != nil {
		return store.Doc{}, err
	}
	if disabling {
		s.endAccess(ctx, u.ID)
	}
	if len(changed) > 0 {
		s.audit(c.r, "update", model.CollUsers, u.ID, str(d.Data["email"]), changed,
			map[string]any{"via": "scim", "provider": c.p.ID, "status": d.Data["status"]})
	}
	return d, nil
}

// endAccess ends a person's sessions and revokes their API tokens.
func (s *Server) endAccess(ctx context.Context, userID string) {
	_ = s.Sessions.DeleteForUser(ctx, userID)
	s.revokeTokensFor(ctx, userID)
}

// notLastAdmin refuses to disable or delete the last active administrator.
func (s *Server) notLastAdmin(ctx context.Context, u store.Doc) error {
	perms, _ := s.permissionsFor(ctx, strSlice(u.Data["roles"]))
	if !perms.Has(auth.PermAll) || str(u.Data["status"]) != "active" {
		return nil
	}
	if n, err := s.activeAdmins(ctx, u.ID); err == nil && n == 0 {
		return scimErr(http.StatusConflict, "mutability", "this is the last active Taisclann administrator: make another administrator first")
	}
	return nil
}

func (s *Server) scimDeleteUser(c *scimCtx, u store.Doc) error {
	ctx := c.r.Context()
	if err := s.notLastAdmin(ctx, u); err != nil {
		return err
	}
	s.endAccess(ctx, u.ID)
	if err := s.Store.Delete(ctx, model.CollUsers, u.ID); err != nil {
		return err
	}
	for _, g := range s.providerGroups(ctx, c.p.ID) {
		ms := strSlice(g.Data["members"])
		if i := slices.Index(ms, u.ID); i >= 0 {
			g.Data["members"] = toAny(slices.Delete(ms, i, i+1))
			_, _ = s.Store.Update(ctx, model.CollSCIMGroups, g.ID, g.Data, 0, "scim:"+c.p.ID)
		}
	}
	s.audit(c.r, "delete", model.CollUsers, u.ID, str(u.Data["email"]), nil, map[string]any{"via": "scim", "provider": c.p.ID})
	return nil
}

// ---- roles from groups -----------------------------------------------------

// scimRolesFor works out a person's roles from the provider's groups they are
// in, through the provider's group mapping. Groups match a mapping by display
// name, external ID or SCIM ID. ok is false when the provider maps no groups,
// so roles are left to administrators.
func (s *Server) scimRolesFor(ctx context.Context, p identityProvider, userID string) ([]string, bool) {
	if len(p.RoleMappings) == 0 {
		return []string{p.DefaultRole}, false
	}
	var names []string
	if userID != "" {
		for _, g := range s.providerGroups(ctx, p.ID) {
			if slices.Contains(strSlice(g.Data["members"]), userID) {
				names = append(names, str(g.Data["displayName"]), g.ID)
				if x := str(g.Data["externalId"]); x != "" {
					names = append(names, x)
				}
			}
		}
	}
	roles, matched := p.rolesFor(names)
	if !matched && p.UnmappedAction == "deny" {
		return []string{}, true
	}
	return roles, true
}

// scimSyncRoles sets the roles of each person given from their groups.
func (s *Server) scimSyncRoles(c *scimCtx, userIDs []string) {
	ctx := c.r.Context()
	for _, id := range userIDs {
		u, err := s.Store.Get(ctx, model.CollUsers, id)
		if err != nil || !scimMine(u, c.p.ID) {
			continue
		}
		roles, ok := s.scimRolesFor(ctx, c.p, id)
		if !ok {
			continue
		}
		s.syncRoles(c.r, u, roles, c.p)
	}
}

// ---- groups ----------------------------------------------------------------

func (c *scimCtx) groupView(g store.Doc, users map[string]store.Doc, withMembers bool) map[string]any {
	v := map[string]any{
		"schemas":     []string{scimSchemaGroup},
		"id":          g.ID,
		"displayName": str(g.Data["displayName"]),
		"meta": map[string]any{"resourceType": "Group", "created": g.CreatedAt.UTC().Format(time.RFC3339),
			"lastModified": g.UpdatedAt.UTC().Format(time.RFC3339), "location": c.base + "/Groups/" + g.ID,
			"version": fmt.Sprintf(`W/"%d"`, g.Version)},
	}
	if x := str(g.Data["externalId"]); x != "" {
		v["externalId"] = x
	}
	if withMembers {
		ms := []any{}
		for _, id := range strSlice(g.Data["members"]) {
			m := map[string]any{"value": id, "$ref": c.base + "/Users/" + id, "type": "User"}
			if u, ok := users[id]; ok {
				m["display"] = str(u.Data["displayName"])
			}
			ms = append(ms, m)
		}
		v["members"] = ms
	}
	return v
}

func (s *Server) usersByID(ctx context.Context) map[string]store.Doc {
	all, _ := store.ListAll(ctx, s.Store, model.CollUsers, store.ListOptions{Filter: map[string]string{"authSource": "oidc"}})
	out := make(map[string]store.Doc, len(all))
	for _, u := range all {
		out[u.ID] = u
	}
	return out
}

func excluded(r *http.Request, attr string) bool {
	for _, a := range strings.Split(r.URL.Query().Get("excludedAttributes"), ",") {
		if strings.EqualFold(strings.TrimSpace(a), attr) {
			return true
		}
	}
	return false
}

func (s *Server) scimGroups(c *scimCtx, id string) (any, int, error) {
	ctx := c.r.Context()
	pid := c.p.ID
	get := func() (store.Doc, error) {
		g, err := s.Store.Get(ctx, model.CollSCIMGroups, id)
		if err != nil || str(g.Data["provider"]) != pid {
			return store.Doc{}, scimErr(http.StatusNotFound, "", "no such group")
		}
		return g, nil
	}
	withMembers := !excluded(c.r, "members")
	switch {
	case id == "" && c.r.Method == http.MethodGet:
		attr, val, err := scimFilter(c.r)
		if err != nil {
			return nil, 0, err
		}
		var items []any
		users := s.usersByID(ctx)
		for _, g := range s.providerGroups(ctx, pid) {
			match := false
			switch attr {
			case "":
				match = true
			case "displayname":
				match = strings.EqualFold(str(g.Data["displayName"]), val)
			case "externalid":
				match = str(g.Data["externalId"]) == val
			case "id":
				match = g.ID == val
			case "members.value", "members":
				match = slices.Contains(strSlice(g.Data["members"]), val)
			default:
				return nil, 0, scimErr(http.StatusBadRequest, "invalidFilter", "groups can be filtered by displayName, externalId, id or members.value")
			}
			if match {
				items = append(items, c.groupView(g, users, withMembers))
			}
		}
		return scimPage(c.r, items), http.StatusOK, nil

	case id == "" && c.r.Method == http.MethodPost:
		body, err := scimBody(c.r)
		if err != nil {
			return nil, 0, err
		}
		name := strings.TrimSpace(str(body["displayName"]))
		if name == "" {
			return nil, 0, scimErr(http.StatusBadRequest, "invalidValue", "displayName is required")
		}
		for _, g := range s.providerGroups(ctx, pid) {
			if strings.EqualFold(str(g.Data["displayName"]), name) {
				return nil, 0, scimErr(http.StatusConflict, "uniqueness", "a group named %q already exists (id %s)", name, g.ID)
			}
		}
		members := s.scimMembers(ctx, pid, body["members"])
		g, err := s.Store.Create(ctx, model.CollSCIMGroups, "", map[string]any{"provider": pid, "displayName": name,
			"externalId": strings.TrimSpace(str(body["externalId"])), "members": toAny(members)}, "scim:"+pid)
		if err != nil {
			return nil, 0, err
		}
		s.audit(c.r, "create", model.CollSCIMGroups, g.ID, name, nil, map[string]any{"via": "scim", "provider": pid, "members": len(members)})
		s.scimSyncRoles(c, members)
		return c.groupView(g, s.usersByID(ctx), true), http.StatusCreated, nil

	case id != "" && c.r.Method == http.MethodGet:
		g, err := get()
		if err != nil {
			return nil, 0, err
		}
		return c.groupView(g, s.usersByID(ctx), withMembers), http.StatusOK, nil

	case id != "" && (c.r.Method == http.MethodPut || c.r.Method == http.MethodPatch):
		g, err := get()
		if err != nil {
			return nil, 0, err
		}
		body, err := scimBody(c.r)
		if err != nil {
			return nil, 0, err
		}
		before := strSlice(g.Data["members"])
		oldName := str(g.Data["displayName"])
		if c.r.Method == http.MethodPut {
			if n := strings.TrimSpace(str(body["displayName"])); n != "" {
				g.Data["displayName"] = n
			}
			if v, ok := body["externalId"]; ok {
				g.Data["externalId"] = strings.TrimSpace(str(v))
			}
			g.Data["members"] = toAny(s.scimMembers(ctx, pid, body["members"]))
		} else if err := s.scimGroupPatch(ctx, pid, g.Data, body); err != nil {
			return nil, 0, err
		}
		g, err = s.Store.Update(ctx, model.CollSCIMGroups, g.ID, g.Data, 0, "scim:"+pid)
		if err != nil {
			return nil, 0, err
		}
		after := strSlice(g.Data["members"])
		affected := symmetricDiff(before, after)
		if str(g.Data["displayName"]) != oldName {
			// A rename can change which mapping the group matches.
			affected = union(before, after)
		}
		s.audit(c.r, "update", model.CollSCIMGroups, g.ID, str(g.Data["displayName"]), nil,
			map[string]any{"via": "scim", "provider": pid, "added": len(minus(after, before)), "removed": len(minus(before, after))})
		s.scimSyncRoles(c, affected)
		if c.r.Method == http.MethodPatch && !withMembers {
			return nil, http.StatusNoContent, nil
		}
		return c.groupView(g, s.usersByID(ctx), withMembers), http.StatusOK, nil

	case id != "" && c.r.Method == http.MethodDelete:
		g, err := get()
		if err != nil {
			return nil, 0, err
		}
		if err := s.Store.Delete(ctx, model.CollSCIMGroups, g.ID); err != nil {
			return nil, 0, err
		}
		s.audit(c.r, "delete", model.CollSCIMGroups, g.ID, str(g.Data["displayName"]), nil, map[string]any{"via": "scim", "provider": pid})
		s.scimSyncRoles(c, strSlice(g.Data["members"]))
		return nil, http.StatusNoContent, nil
	}
	return nil, 0, scimErr(http.StatusMethodNotAllowed, "", "method not allowed here")
}

// scimMembers reads a members list, keeping accounts this provider manages.
func (s *Server) scimMembers(ctx context.Context, pid string, v any) []string {
	list, _ := v.([]any)
	var out []string
	for _, x := range list {
		m, _ := x.(map[string]any)
		id := strings.TrimSpace(str(m["value"]))
		if id == "" || slices.Contains(out, id) {
			continue
		}
		u, err := s.Store.Get(ctx, model.CollUsers, id)
		if err != nil || !scimMine(u, pid) {
			slog.Warn("SCIM group member is not an account of this provider; ignored", "provider", pid, "member", id)
			continue
		}
		out = append(out, id)
	}
	return out
}

var scimMemberPathRe = regexp.MustCompile(`(?i)^members\[value eq "([^"]+)"\]$`)

func (s *Server) scimGroupPatch(ctx context.Context, pid string, data map[string]any, body map[string]any) error {
	ops, ok := body["Operations"].([]any)
	if !ok {
		return scimErr(http.StatusBadRequest, "invalidSyntax", "a PATCH needs Operations")
	}
	members := strSlice(data["members"])
	for _, x := range ops {
		op, _ := x.(map[string]any)
		kind := strings.ToLower(str(op["op"]))
		path := strings.TrimSpace(str(op["path"]))
		val := op["value"]
		switch {
		case path == "" && (kind == "replace" || kind == "add"):
			m, ok := val.(map[string]any)
			if !ok {
				return scimErr(http.StatusBadRequest, "noTarget", "an operation without a path needs an object value")
			}
			if n := strings.TrimSpace(str(m["displayName"])); n != "" {
				data["displayName"] = n
			}
			if v, ok := m["externalId"]; ok {
				data["externalId"] = strings.TrimSpace(str(v))
			}
			if v, ok := m["members"]; ok {
				add := s.scimMembers(ctx, pid, v)
				if kind == "replace" {
					members = add
				} else {
					members = union(members, add)
				}
			}
		case strings.EqualFold(path, "displayName"):
			if n := strings.TrimSpace(str(val)); n != "" {
				data["displayName"] = n
			}
		case strings.EqualFold(path, "externalId"):
			data["externalId"] = strings.TrimSpace(str(val))
		case strings.EqualFold(path, "members"):
			list := val
			if _, isList := val.([]any); !isList && val != nil {
				list = []any{val}
			}
			ids := s.scimMembers(ctx, pid, list)
			switch kind {
			case "add":
				members = union(members, ids)
			case "replace":
				members = ids
			case "remove":
				if val == nil {
					members = nil
				} else {
					// Members removed may no longer be this provider's accounts, so
					// read their IDs without checking.
					var gone []string
					for _, y := range list.([]any) {
						if m, ok := y.(map[string]any); ok {
							gone = append(gone, str(m["value"]))
						}
					}
					members = minus(members, gone)
				}
			}
		case kind == "remove" && scimMemberPathRe.MatchString(path):
			members = minus(members, []string{scimMemberPathRe.FindStringSubmatch(path)[1]})
		default:
			return scimErr(http.StatusBadRequest, "invalidPath", "unsupported path %q", path)
		}
	}
	data["members"] = toAny(members)
	return nil
}

func union(a, b []string) []string {
	out := slices.Clone(a)
	for _, x := range b {
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

func minus(a, b []string) []string {
	var out []string
	for _, x := range a {
		if !slices.Contains(b, x) {
			out = append(out, x)
		}
	}
	return out
}

func symmetricDiff(a, b []string) []string { return union(minus(a, b), minus(b, a)) }
