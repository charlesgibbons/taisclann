package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Account recovery from the command line, for when nobody who can manage
// users is able to sign in. Running these needs a shell on the host and the
// database key, which already give full access to the data, so they add no
// new way in. Every reset is written to the audit log.

// UserSummary is one line of `taisclann users`.
type UserSummary struct {
	Email, Name, Status, Source string
	Admin                       bool
}

// ListUsers returns the people who can sign in (not service accounts).
func (s *Server) ListUsers(ctx context.Context) ([]UserSummary, error) {
	docs, err := store.ListAll(ctx, s.Store, model.CollUsers, store.ListOptions{Sort: "email"})
	if err != nil {
		return nil, err
	}
	var out []UserSummary
	for _, u := range docs {
		src := str(u.Data["authSource"])
		if src == "service" {
			continue
		}
		perms, err := s.permissionsFor(ctx, strSlice(u.Data["roles"]))
		if err != nil {
			return nil, err
		}
		out = append(out, UserSummary{
			Email: str(u.Data["email"]), Name: str(u.Data["displayName"]),
			Status: str(u.Data["status"]), Source: src, Admin: perms.Has(auth.PermAll),
		})
	}
	slices.SortFunc(out, func(a, b UserSummary) int { return strings.Compare(a.Email, b.Email) })
	return out, nil
}

// ErrNoSuchUser is returned when no person has the email address given.
var ErrNoSuchUser = errors.New("no user has that email address")

// RecoverPassword gives the person with this email a new random password,
// re-enables the account if it was disabled, signs them out everywhere and
// returns the password. They should change it after signing in.
func (s *Server) RecoverPassword(ctx context.Context, email string) (string, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	docs, err := store.ListAll(ctx, s.Store, model.CollUsers, store.ListOptions{})
	if err != nil {
		return "", err
	}
	for _, u := range docs {
		if strings.ToLower(str(u.Data["email"])) != email {
			continue
		}
		if str(u.Data["authSource"]) == "service" {
			return "", fmt.Errorf("%s is a service account: give it an API token instead", email)
		}
		pw := recoveryPassword()
		h, err := auth.HashPassword(pw)
		if err != nil {
			return "", err
		}
		wasDisabled := str(u.Data["status"]) != "active"
		u.Data["passwordHash"] = h
		u.Data["authSource"] = "local"
		u.Data["status"] = "active"
		if _, err := s.Store.Update(ctx, model.CollUsers, u.ID, u.Data, 0, ""); err != nil {
			return "", err
		}
		_ = s.Sessions.DeleteForUser(ctx, u.ID)
		rec := map[string]any{
			"at": time.Now().UTC().Format(time.RFC3339), "action": "password_reset",
			"collection": model.CollUsers, "docId": u.ID, "docName": email,
			"actorName": "Command line (taisclann reset-password)",
		}
		if wasDisabled {
			rec["reEnabled"] = true
		}
		if _, err := s.Store.Create(ctx, model.CollAudit, "", rec, ""); err != nil {
			slog.Error("writing audit record", "err", err)
		}
		return pw, nil
	}
	return "", ErrNoSuchUser
}

// recoveryPassword is five groups of five unambiguous characters: about 120
// bits, easy to read off a terminal and type.
func recoveryPassword() string {
	const alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	raw := auth.RandomToken(40)
	var b strings.Builder
	n := 0
	for i := 0; n < 25; i++ {
		if i == len(raw) {
			raw, i = auth.RandomToken(40), 0
		}
		c := raw[i]
		if strings.IndexByte(alphabet, c) < 0 {
			continue
		}
		if n > 0 && n%5 == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(c)
		n++
	}
	return b.String()
}
