package api

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

var keyRe = regexp.MustCompile(`^[a-z][a-z0-9_]{1,40}$`)

func userView(d store.Doc) map[string]any {
	return map[string]any{
		"id": d.ID, "email": d.Data["email"], "displayName": d.Data["displayName"],
		"roles": strSlice(d.Data["roles"]), "status": d.Data["status"], "authSource": d.Data["authSource"],
		"lastLoginAt": d.Data["lastLoginAt"], "externalId": d.Data["externalId"], "oidcProvider": d.Data["oidcProvider"],
		"scimProvider": d.Data["scimProvider"], "mfa": hasMFA(d),
		"linked":      str(d.Data["oidcSubject"]) != "",
		"hasPassword": str(d.Data["passwordHash"]) != "", "createdAt": d.CreatedAt, "version": d.Version,
	}
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	docs, err := store.ListAll(r.Context(), s.Store, model.CollUsers, store.ListOptions{Query: r.URL.Query().Get("q"), Sort: "email"})
	if err != nil {
		storeErr(w, err)
		return
	}
	out := make([]map[string]any, 0, len(docs))
	for _, d := range docs {
		out = append(out, userView(d))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) validRoles(ctx context.Context, roles []string) error {
	if len(roles) == 0 {
		return errors.New("give the user at least one role")
	}
	for _, rk := range roles {
		if _, err := s.Store.Get(ctx, model.CollRoles, rk); err != nil {
			return errors.New("unknown role " + rk)
		}
	}
	return nil
}

// activeAdmins counts active users whose roles grant "*".
func (s *Server) activeAdmins(ctx context.Context, exceptID string) (int, error) {
	users, err := store.ListAll(ctx, s.Store, model.CollUsers, store.ListOptions{Filter: map[string]string{"status": "active"}})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, u := range users {
		if u.ID == exceptID {
			continue
		}
		perms, err := s.permissionsFor(ctx, strSlice(u.Data["roles"]))
		if err != nil {
			return 0, err
		}
		if perms.Has(auth.PermAll) {
			n++
		}
	}
	return n, nil
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Email       string   `json:"email"`
		DisplayName string   `json:"displayName"`
		Roles       []string `json:"roles"`
		Password    string   `json:"password"`
		AuthSource  string   `json:"authSource"`
		Provider    string   `json:"provider"` // for single sign-on: which identity provider; empty for any
	}
	if !readJSON(w, r, &b, 0) {
		return
	}
	ctx := r.Context()
	email, err := normaliseEmail(b.Email)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := store.FindOne(ctx, s.Store, model.CollUsers, "email", email); err == nil {
		writeErr(w, http.StatusConflict, "a user with that email already exists")
		return
	}
	if err := s.validRoles(ctx, b.Roles); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	src := b.AuthSource
	if src == "" {
		src = "local"
	}
	data := map[string]any{"email": email, "displayName": strings.TrimSpace(b.DisplayName), "roles": b.Roles,
		"status": "active", "authSource": src}
	switch src {
	case "local":
		if err := auth.ValidatePassword(b.Password); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		h, _ := auth.HashPassword(b.Password)
		data["passwordHash"] = h
	case "oidc":
		// Linked to the identity provider account with this verified email at first sign-in.
		if b.Provider != "" {
			if _, err := s.provider(ctx, b.Provider); err != nil {
				writeErr(w, http.StatusBadRequest, "unknown identity provider")
				return
			}
			data["oidcProvider"] = b.Provider
		}
	default:
		writeErr(w, http.StatusBadRequest, "authSource must be local or oidc")
		return
	}
	if data["displayName"] == "" {
		data["displayName"] = email
	}
	d, err := s.Store.Create(ctx, model.CollUsers, "", data, principal(r).UserID)
	if err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "create", model.CollUsers, d.ID, email, []string{"roles"}, map[string]any{"roles": b.Roles})
	writeJSON(w, http.StatusCreated, userView(d))
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	var b struct {
		DisplayName *string  `json:"displayName"`
		Roles       []string `json:"roles"`
		Status      *string  `json:"status"`
	}
	if !readJSON(w, r, &b, 0) {
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	u, err := s.Store.Get(ctx, model.CollUsers, id)
	if err != nil {
		storeErr(w, err)
		return
	}
	before := map[string]any{"roles": u.Data["roles"], "status": u.Data["status"], "displayName": u.Data["displayName"]}
	if b.DisplayName != nil {
		u.Data["displayName"] = strings.TrimSpace(*b.DisplayName)
	}
	if b.Roles != nil {
		if err := s.validRoles(ctx, b.Roles); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		u.Data["roles"] = b.Roles
	}
	if b.Status != nil {
		if *b.Status != "active" && *b.Status != "disabled" {
			writeErr(w, http.StatusBadRequest, "status must be active or disabled")
			return
		}
		u.Data["status"] = *b.Status
	}
	// Never allow the last administrator to be demoted or disabled.
	if perms, _ := s.permissionsFor(ctx, strSlice(u.Data["roles"])); !perms.Has(auth.PermAll) || str(u.Data["status"]) != "active" {
		if n, err := s.activeAdmins(ctx, id); err == nil && n == 0 {
			writeErr(w, http.StatusBadRequest, "at least one active administrator must remain")
			return
		}
	}
	d, err := s.Store.Update(ctx, model.CollUsers, id, u.Data, 0, principal(r).UserID)
	if err != nil {
		storeErr(w, err)
		return
	}
	if str(d.Data["status"]) != "active" {
		_ = s.Sessions.DeleteForUser(ctx, id)
		s.revokeTokensFor(ctx, id)
	}
	after := map[string]any{"roles": d.Data["roles"], "status": d.Data["status"], "displayName": d.Data["displayName"]}
	s.audit(r, "update", model.CollUsers, id, str(d.Data["email"]), changedFields(before, after),
		map[string]any{"roles": d.Data["roles"], "status": d.Data["status"]})
	writeJSON(w, http.StatusOK, userView(d))
}

func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	if id == principal(r).UserID {
		writeErr(w, http.StatusBadRequest, "you cannot delete your own account")
		return
	}
	u, err := s.Store.Get(ctx, model.CollUsers, id)
	if err != nil {
		storeErr(w, err)
		return
	}
	if n, err := s.activeAdmins(ctx, id); err == nil && n == 0 {
		writeErr(w, http.StatusBadRequest, "at least one active administrator must remain")
		return
	}
	_ = s.Sessions.DeleteForUser(ctx, id)
	s.revokeTokensFor(ctx, id)
	if err := s.Store.Delete(ctx, model.CollUsers, id); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "delete", model.CollUsers, id, str(u.Data["email"]), nil, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) resetPassword(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, &b, 64<<10) {
		return
	}
	if err := auth.ValidatePassword(b.Password); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	u, err := s.Store.Get(ctx, model.CollUsers, id)
	if err != nil {
		storeErr(w, err)
		return
	}
	if str(u.Data["authSource"]) == "service" {
		writeErr(w, http.StatusBadRequest, "service accounts cannot have passwords; give them API tokens")
		return
	}
	h, _ := auth.HashPassword(b.Password)
	u.Data["passwordHash"] = h
	u.Data["authSource"] = "local"
	if _, err := s.Store.Update(ctx, model.CollUsers, id, u.Data, 0, principal(r).UserID); err != nil {
		storeErr(w, err)
		return
	}
	_ = s.Sessions.DeleteForUser(ctx, id)
	s.audit(r, "password_reset", model.CollUsers, id, str(u.Data["email"]), nil, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) listRoles(w http.ResponseWriter, r *http.Request) {
	docs, err := store.ListAll(r.Context(), s.Store, model.CollRoles, store.ListOptions{Sort: "name"})
	if err != nil {
		storeErr(w, err)
		return
	}
	users, _ := store.ListAll(r.Context(), s.Store, model.CollUsers, store.ListOptions{})
	out := make([]map[string]any, 0, len(docs))
	for _, d := range docs {
		n := 0
		for _, u := range users {
			if slices.Contains(strSlice(u.Data["roles"]), d.ID) {
				n++
			}
		}
		v := map[string]any{"key": d.ID, "userCount": n}
		for k, x := range d.Data {
			v[k] = x
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) putRole(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if !keyRe.MatchString(key) {
		writeErr(w, http.StatusBadRequest, "role key must be 2-41 lowercase letters, digits or underscores")
		return
	}
	var b struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Permissions []string `json:"permissions"`
	}
	if !readJSON(w, r, &b, 0) {
		return
	}
	if strings.TrimSpace(b.Name) == "" {
		writeErr(w, http.StatusBadRequest, "enter a role name")
		return
	}
	for _, p := range b.Permissions {
		if !auth.ValidPermission(auth.Permission(p)) {
			writeErr(w, http.StatusBadRequest, "unknown permission "+p)
			return
		}
	}
	ctx := r.Context()
	data := map[string]any{"name": strings.TrimSpace(b.Name), "description": b.Description, "permissions": b.Permissions}
	existing, err := s.Store.Get(ctx, model.CollRoles, key)
	actor := principal(r).UserID
	switch {
	case err == nil:
		if key == "admin" && !slices.Contains(b.Permissions, string(auth.PermAll)) {
			writeErr(w, http.StatusBadRequest, "the Administrator role must keep all permissions")
			return
		}
		data["builtIn"] = existing.Data["builtIn"]
		_, err = s.Store.Update(ctx, model.CollRoles, key, data, 0, actor)
		s.audit(r, "update", model.CollRoles, key, b.Name, changedFields(existing.Data, data), map[string]any{"permissions": b.Permissions})
	case errors.Is(err, store.ErrNotFound):
		data["builtIn"] = false
		_, err = s.Store.Create(ctx, model.CollRoles, key, data, actor)
		s.audit(r, "create", model.CollRoles, key, b.Name, nil, map[string]any{"permissions": b.Permissions})
	}
	if err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) deleteRole(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	key := r.PathValue("key")
	d, err := s.Store.Get(ctx, model.CollRoles, key)
	if err != nil {
		storeErr(w, err)
		return
	}
	if b, _ := d.Data["builtIn"].(bool); b {
		writeErr(w, http.StatusBadRequest, "built-in roles cannot be deleted")
		return
	}
	users, _ := store.ListAll(ctx, s.Store, model.CollUsers, store.ListOptions{})
	for _, u := range users {
		if slices.Contains(strSlice(u.Data["roles"]), key) {
			writeErr(w, http.StatusBadRequest, "remove this role from all users first")
			return
		}
	}
	if err := s.Store.Delete(ctx, model.CollRoles, key); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "delete", model.CollRoles, key, str(d.Data["name"]), nil, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) listPermissions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, auth.AllPermissions())
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	filter := map[string]string{}
	for _, f := range []string{"actor", "collection", "action", "docId"} {
		if v := q.Get(f); v != "" {
			filter[f] = v
		}
	}
	docs, total, err := s.Store.List(r.Context(), model.CollAudit, store.ListOptions{
		Filter: filter, Query: q.Get("q"), Limit: queryInt(r, "limit", 100, 1000), Offset: queryInt(r, "offset", 0, 1<<30)})
	if err != nil {
		storeErr(w, err)
		return
	}
	items := make([]map[string]any, 0, len(docs))
	for _, d := range docs {
		d.Data["id"] = d.ID
		items = append(items, d.Data)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": total})
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	resp := map[string]any{
		"organisationName": s.setting(r.Context(), "organisationName"),
		"version":          Version,
		"oidcEnabled":      len(s.enabledProviders(r.Context())) > 0,
		"scim":             "available",
	}
	if principal(r).Perms.Has(auth.PermSettings) {
		info := s.Store.Info()
		resp["store"] = info
		resp["tlsMode"] = s.Cfg.TLSMode
		resp["publicUrl"] = s.Cfg.PublicURL
		resp["sessionTtl"] = s.Cfg.SessionTTL.String()
		resp["sessionIdle"] = s.Cfg.SessionIdle.String()
		resp["oidc"] = map[string]any{"issuer": s.Cfg.OIDC.Issuer, "clientId": s.Cfg.OIDC.ClientID,
			"redirectUrl": s.Cfg.OIDC.RedirectURL, "autoProvision": s.Cfg.OIDC.AutoProvision, "defaultRole": s.Cfg.OIDC.DefaultRole}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var b struct {
		OrganisationName string `json:"organisationName"`
	}
	if !readJSON(w, r, &b, 0) {
		return
	}
	name := strings.TrimSpace(b.OrganisationName)
	if name == "" || len(name) > 200 {
		writeErr(w, http.StatusBadRequest, "enter an organisation name")
		return
	}
	ctx := r.Context()
	d, err := s.Store.Get(ctx, model.CollSettings, "global")
	if err != nil {
		storeErr(w, err)
		return
	}
	d.Data["organisationName"] = name
	if _, err := s.Store.Update(ctx, model.CollSettings, "global", d.Data, 0, principal(r).UserID); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "update", model.CollSettings, "global", "settings", []string{"organisationName"}, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- metamodel ----

func (s *Server) getMetamodel(w http.ResponseWriter, r *http.Request) {
	types, err := s.factSheetTypes(r.Context())
	if err != nil {
		storeErr(w, err)
		return
	}
	rels, err := store.ListAll(r.Context(), s.Store, model.CollRelationTypes, store.ListOptions{Sort: "label"})
	if err != nil {
		storeErr(w, err)
		return
	}
	relOut := make([]map[string]any, 0, len(rels))
	for _, d := range rels {
		relOut = append(relOut, d.Data)
	}
	writeJSON(w, http.StatusOK, map[string]any{"types": types, "relationTypes": relOut})
}

var colourRe = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

func (s *Server) putFactSheetType(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if !keyRe.MatchString(key) || key == model.CollRelations {
		writeErr(w, http.StatusBadRequest, "type key must be lowercase letters, digits or underscores")
		return
	}
	var t model.FactSheetType
	if !readJSON(w, r, &t, 0) {
		return
	}
	t.Key = key
	if strings.TrimSpace(t.Label) == "" {
		writeErr(w, http.StatusBadRequest, "enter a label")
		return
	}
	if t.Plural == "" {
		t.Plural = t.Label + "s"
	}
	if !colourRe.MatchString(t.Colour) {
		t.Colour = "#6c757d"
	}
	seen := map[string]bool{}
	for _, f := range t.Fields {
		if f.Key == "name" && f.Sensitive {
			writeErr(w, http.StatusBadRequest, "the name cannot be sensitive: every record is found and shown by its name")
			return
		}
		if !store.ValidField(f.Key) || seen[f.Key] {
			writeErr(w, http.StatusBadRequest, "field keys must be unique and start with a letter")
			return
		}
		seen[f.Key] = true
	}
	data := map[string]any{}
	if err := remarshal(t, &data); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx := r.Context()
	actor := principal(r).UserID
	if existing, err := s.Store.Get(ctx, model.CollFactSheetTypes, key); err == nil {
		_, err = s.Store.Update(ctx, model.CollFactSheetTypes, key, data, 0, actor)
		if err != nil {
			storeErr(w, err)
			return
		}
		s.audit(r, "update", model.CollFactSheetTypes, key, t.Label, changedFields(existing.Data, data), nil)
		if sensitiveChanged(existing.Data, data) {
			s.forgetSensitive()
			go s.rewriteType(key)
		}
	} else {
		if _, err := s.Store.Create(ctx, model.CollFactSheetTypes, key, data, actor); err != nil {
			storeErr(w, err)
			return
		}
		s.audit(r, "create", model.CollFactSheetTypes, key, t.Label, nil, nil)
		s.forgetSensitive()
	}
	writeJSON(w, http.StatusOK, data)
}

func (s *Server) deleteFactSheetType(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	ctx := r.Context()
	if _, total, err := s.Store.List(ctx, key, store.ListOptions{Limit: 1}); err != nil {
		storeErr(w, err)
		return
	} else if total > 0 {
		writeErr(w, http.StatusBadRequest, "delete or move this type's fact sheets first")
		return
	}
	if err := s.Store.Delete(ctx, model.CollFactSheetTypes, key); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "delete", model.CollFactSheetTypes, key, key, nil, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) putRelationType(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if !keyRe.MatchString(key) {
		writeErr(w, http.StatusBadRequest, "relation key must be lowercase letters, digits or underscores")
		return
	}
	var t model.RelationType
	if !readJSON(w, r, &t, 0) {
		return
	}
	t.Key = key
	if strings.TrimSpace(t.Label) == "" || strings.TrimSpace(t.Inverse) == "" {
		writeErr(w, http.StatusBadRequest, "enter a label and an inverse label")
		return
	}
	data := map[string]any{}
	_ = remarshal(t, &data)
	ctx := r.Context()
	actor := principal(r).UserID
	if _, err := s.Store.Get(ctx, model.CollRelationTypes, key); err == nil {
		_, err = s.Store.Update(ctx, model.CollRelationTypes, key, data, 0, actor)
		if err != nil {
			storeErr(w, err)
			return
		}
	} else if _, err := s.Store.Create(ctx, model.CollRelationTypes, key, data, actor); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "update", model.CollRelationTypes, key, t.Label, nil, nil)
	writeJSON(w, http.StatusOK, data)
}
