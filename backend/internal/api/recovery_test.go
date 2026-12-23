package api

import (
	"context"
	"errors"
	"regexp"
	"testing"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

func TestRecoverPassword(t *testing.T) {
	ts, srv := newServer(t)
	admin := setupAdmin(t, ts)
	admin.json("POST", "/api/service-accounts", map[string]any{"name": "robot"}, 201)
	ctx := context.Background()

	users, err := srv.ListUsers(ctx)
	if err != nil || len(users) != 1 || users[0].Email != "admin@example.org" || !users[0].Admin {
		t.Fatalf("users: %+v %v", users, err)
	}
	if _, err := srv.RecoverPassword(ctx, "nobody@example.org"); !errors.Is(err, ErrNoSuchUser) {
		t.Fatalf("unknown email: %v", err)
	}

	pw, err := srv.RecoverPassword(ctx, " Admin@Example.org ")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^([a-z2-9]{5}-){4}[a-z2-9]{5}$`).MatchString(pw) {
		t.Fatalf("password shape: %q", pw)
	}
	// The old session is gone, the old password fails and the new one works.
	admin.json("GET", "/api/auth/me", nil, 401)
	c := newClient(t, ts)
	c.json("POST", "/api/auth/login", map[string]any{"email": "admin@example.org", "password": "correct horse battery"}, 401)
	c.json("POST", "/api/auth/login", map[string]any{"email": "admin@example.org", "password": pw}, 200)

	audit, _ := store.ListAll(ctx, srv.Store, model.CollAudit, store.ListOptions{})
	found := false
	for _, a := range audit {
		if a.Data["action"] == "password_reset" && a.Data["docName"] == "admin@example.org" {
			found = true
		}
	}
	if !found {
		t.Fatal("no audit record for the reset")
	}
}
