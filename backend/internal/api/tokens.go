package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// API tokens let programs (discovery collectors, scripts) call the API.
//
//   - Scoped: a token carries a subset of permissions, and can never exceed
//     what its owner currently holds.
//   - Hashed: only the SHA-256 of the token is stored; the token is shown once.
//   - Expiring: every token has an expiry date, capped by the server.
//
// Tokens belong to a service account (a user with authSource "service",
// which cannot sign in interactively) or to a person.

const tokenPrefix = "tc_"

func tokenHash(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

var errBadToken = errors.New("invalid, expired or revoked API token")

// tokenPrincipal authenticates a bearer token.
func (s *Server) tokenPrincipal(r *http.Request, raw string) (*Principal, error) {
	ctx := r.Context()
	if !strings.HasPrefix(raw, tokenPrefix) || len(raw) < 20 || len(raw) > 100 || s.tokenForAnotherTenant(raw) {
		return nil, errBadToken
	}
	d, err := store.FindOne(ctx, s.Store, model.CollTokens, "hash", tokenHash(raw))
	if err != nil {
		return nil, errBadToken
	}
	now := time.Now().UTC()
	exp, _ := d.Data["expiresAt"].(float64)
	if revoked, _ := d.Data["revoked"].(bool); revoked || now.Unix() > int64(exp) {
		return nil, errBadToken
	}
	if cidrs := strSlice(d.Data["allowedCidrs"]); len(cidrs) > 0 {
		ip := net.ParseIP(s.clientIP(r))
		ok := false
		for _, c := range cidrs {
			if _, n, err := net.ParseCIDR(c); err == nil && ip != nil && n.Contains(ip) {
				ok = true
			}
		}
		if !ok {
			return nil, errBadToken
		}
	}
	owner, err := s.Store.Get(ctx, model.CollUsers, str(d.Data["ownerId"]))
	if err != nil || str(owner.Data["status"]) != "active" {
		return nil, errBadToken
	}
	ownerPerms, err := s.permissionsFor(ctx, strSlice(owner.Data["roles"]))
	if err != nil {
		return nil, err
	}
	var perms auth.PermissionSet
	for _, sc := range strSlice(d.Data["scopes"]) {
		p := auth.Permission(sc)
		if p != auth.PermAll && ownerPerms.Has(p) {
			perms = append(perms, p)
		}
	}
	// Record use at most once a minute.
	last, _ := d.Data["lastUsedAt"].(float64)
	if now.Unix()-int64(last) > 60 {
		d.Data["lastUsedAt"] = now.Unix()
		d.Data["lastUsedIp"] = s.clientIP(r)
		_, _ = s.Store.Update(ctx, model.CollTokens, d.ID, d.Data, 0, "system")
	}
	return &Principal{UserID: owner.ID, Email: str(owner.Data["email"]), Name: str(owner.Data["displayName"]),
		Roles: strSlice(owner.Data["roles"]), Perms: perms, TokenID: d.ID, TokenName: str(d.Data["name"])}, nil
}

func tokenView(d store.Doc, ownerName string) map[string]any {
	exp, _ := d.Data["expiresAt"].(float64)
	last, _ := d.Data["lastUsedAt"].(float64)
	v := map[string]any{
		"id": d.ID, "name": d.Data["name"], "prefix": d.Data["prefix"], "scopes": strSlice(d.Data["scopes"]),
		"ownerId": d.Data["ownerId"], "ownerName": ownerName, "createdAt": d.CreatedAt, "createdBy": d.CreatedBy,
		"expiresAt": time.Unix(int64(exp), 0).UTC(), "revoked": d.Data["revoked"] == true,
		"allowedCidrs": strSlice(d.Data["allowedCidrs"]), "lastUsedIp": d.Data["lastUsedIp"],
	}
	if last > 0 {
		v["lastUsedAt"] = time.Unix(int64(last), 0).UTC()
	}
	return v
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	docs, err := store.ListAll(r.Context(), s.Store, model.CollTokens, store.ListOptions{})
	if err != nil {
		storeErr(w, err)
		return
	}
	out := make([]map[string]any, 0, len(docs))
	for _, d := range docs {
		name := ""
		if u, err := s.Store.Get(r.Context(), model.CollUsers, str(d.Data["ownerId"])); err == nil {
			name = str(u.Data["displayName"])
		}
		out = append(out, tokenView(d, name))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) maxTokenDays() int {
	if s.Cfg.TokenMaxDays > 0 {
		return s.Cfg.TokenMaxDays
	}
	return 365
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Name         string   `json:"name"`
		OwnerID      string   `json:"ownerId"`
		Scopes       []string `json:"scopes"`
		ExpiresDays  int      `json:"expiresDays"`
		AllowedCidrs []string `json:"allowedCidrs"`
	}
	if !readJSON(w, r, &b, 0) {
		return
	}
	ctx := r.Context()
	name := strings.TrimSpace(b.Name)
	if name == "" || len(name) > 100 {
		writeErr(w, http.StatusBadRequest, "give the token a name")
		return
	}
	if len(b.Scopes) == 0 {
		writeErr(w, http.StatusBadRequest, "choose at least one scope")
		return
	}
	owner, err := s.Store.Get(ctx, model.CollUsers, b.OwnerID)
	if err != nil || str(owner.Data["status"]) != "active" {
		writeErr(w, http.StatusBadRequest, "choose an active owner")
		return
	}
	ownerPerms, _ := s.permissionsFor(ctx, strSlice(owner.Data["roles"]))
	for _, sc := range b.Scopes {
		p := auth.Permission(sc)
		if p == auth.PermAll || !auth.ValidPermission(p) {
			writeErr(w, http.StatusBadRequest, "invalid scope "+sc+" (tokens cannot have every permission)")
			return
		}
		if !ownerPerms.Has(p) {
			writeErr(w, http.StatusBadRequest, "the owner does not hold "+sc)
			return
		}
	}
	for _, c := range b.AllowedCidrs {
		if _, _, err := net.ParseCIDR(c); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid network range "+c)
			return
		}
	}
	days := b.ExpiresDays
	if days <= 0 {
		days = 90
	}
	if days > s.maxTokenDays() {
		writeErr(w, http.StatusBadRequest, "tokens can last at most "+itoa(s.maxTokenDays())+" days")
		return
	}
	pre := s.newTokenPrefix()
	raw := pre + auth.RandomToken(32)
	data := map[string]any{
		"name": name, "prefix": raw[:len(pre)+7], "hash": tokenHash(raw), "scopes": b.Scopes, "ownerId": owner.ID,
		"expiresAt": time.Now().UTC().AddDate(0, 0, days).Unix(), "revoked": false, "allowedCidrs": b.AllowedCidrs,
	}
	d, err := s.Store.Create(ctx, model.CollTokens, "", data, principal(r).UserID)
	if err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "create", model.CollTokens, d.ID, name, nil, map[string]any{"scopes": b.Scopes, "owner": str(owner.Data["displayName"]), "expiresDays": days})
	v := tokenView(d, str(owner.Data["displayName"]))
	v["token"] = raw // shown once, never again
	writeJSON(w, http.StatusCreated, v)
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, err := s.Store.Get(ctx, model.CollTokens, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	d.Data["revoked"] = true
	if _, err := s.Store.Update(ctx, model.CollTokens, d.ID, d.Data, 0, principal(r).UserID); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "revoke", model.CollTokens, d.ID, str(d.Data["name"]), nil, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// Service accounts are users that cannot sign in interactively.
func (s *Server) createServiceAccount(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Roles       []string `json:"roles"`
	}
	if !readJSON(w, r, &b, 0) {
		return
	}
	name := strings.TrimSpace(b.Name)
	if name == "" || len(name) > 100 {
		writeErr(w, http.StatusBadRequest, "give the service account a name")
		return
	}
	if len(b.Roles) == 0 {
		b.Roles = []string{"collector"}
	}
	if err := s.validRoles(r.Context(), b.Roles); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	d, err := s.Store.Create(r.Context(), model.CollUsers, "", map[string]any{
		"email": "", "displayName": name, "description": b.Description, "roles": b.Roles,
		"status": "active", "authSource": "service",
	}, principal(r).UserID)
	if err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "create", model.CollUsers, d.ID, name, nil, map[string]any{"serviceAccount": true, "roles": b.Roles})
	writeJSON(w, http.StatusCreated, userView(d))
}

// revokeTokensFor revokes every token a user owns (when they are disabled or deleted).
func (s *Server) revokeTokensFor(ctx context.Context, userID string) {
	docs, _ := store.ListAll(ctx, s.Store, model.CollTokens, store.ListOptions{Filter: map[string]string{"ownerId": userID}})
	for _, d := range docs {
		if d.Data["revoked"] != true {
			d.Data["revoked"] = true
			_, _ = s.Store.Update(ctx, model.CollTokens, d.ID, d.Data, 0, "system")
		}
	}
}

func itoa(n int) string { return strconv.Itoa(n) }
