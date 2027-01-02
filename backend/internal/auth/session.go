package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Session is a signed-in browser session.
//
// The browser holds a random 256-bit token in an HttpOnly, SameSite=Strict
// cookie. The server stores only the SHA-256 of the token, so a copy of the
// database cannot be used to hijack sessions. Each session also carries a
// CSRF token that state-changing requests must echo in a header.
type Session struct {
	ID        string
	UserID    string
	CSRF      string
	ExpiresAt time.Time
	LastSeen  time.Time
	AuthVia   string
	// MFA is how the second factor was given ("totp", "passkey",
	// "recovery"), "setup" while an administrator must still set one up,
	// or empty.
	MFA string
}

type Sessions struct {
	Store store.Store
	TTL   time.Duration
	Idle  time.Duration
}

var ErrNoSession = errors.New("not signed in")

func hashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// Create starts a session and returns the token to put in the cookie.
func (s *Sessions) Create(ctx context.Context, userID, ip, userAgent, via string) (string, Session, error) {
	return s.CreateWithMFA(ctx, userID, ip, userAgent, via, "")
}

// CreateWithMFA starts a session recording how the second factor was given.
func (s *Sessions) CreateWithMFA(ctx context.Context, userID, ip, userAgent, via, mfa string) (string, Session, error) {
	token := RandomToken(32)
	now := time.Now().UTC()
	sess := Session{ID: hashToken(token), UserID: userID, CSRF: RandomToken(24),
		ExpiresAt: now.Add(s.TTL), LastSeen: now, AuthVia: via, MFA: mfa}
	if len(userAgent) > 200 {
		userAgent = userAgent[:200]
	}
	_, err := s.Store.Create(ctx, model.CollSessions, sess.ID, map[string]any{
		"userId": userID, "csrf": sess.CSRF, "expiresAt": sess.ExpiresAt.Unix(),
		"lastSeen": now.Unix(), "ip": ip, "userAgent": userAgent, "authVia": via, "mfa": mfa,
	}, userID)
	return token, sess, err
}

func unix(v any) time.Time {
	f, _ := v.(float64)
	return time.Unix(int64(f), 0).UTC()
}

// Lookup validates a token and refreshes the idle timer.
func (s *Sessions) Lookup(ctx context.Context, token string) (Session, error) {
	if token == "" || len(token) > 100 {
		return Session{}, ErrNoSession
	}
	id := hashToken(token)
	doc, err := s.Store.Get(ctx, model.CollSessions, id)
	if err != nil {
		return Session{}, ErrNoSession
	}
	now := time.Now().UTC()
	sess := Session{ID: id, UserID: str(doc.Data["userId"]), CSRF: str(doc.Data["csrf"]),
		ExpiresAt: unix(doc.Data["expiresAt"]), LastSeen: unix(doc.Data["lastSeen"]), AuthVia: str(doc.Data["authVia"]), MFA: str(doc.Data["mfa"])}
	if now.After(sess.ExpiresAt) || now.Sub(sess.LastSeen) > s.Idle {
		_ = s.Store.Delete(ctx, model.CollSessions, id)
		return Session{}, ErrNoSession
	}
	// Refresh at most once a minute to avoid a write on every request, and
	// more often when the idle limit is short, so an active session never
	// lapses between refreshes (found by the test harness with a 30s limit).
	if now.Sub(sess.LastSeen) > min(time.Minute, s.Idle/4) {
		doc.Data["lastSeen"] = now.Unix()
		_, _ = s.Store.Update(ctx, model.CollSessions, id, doc.Data, 0, sess.UserID)
		sess.LastSeen = now
	}
	return sess, nil
}

// SetMFA records a second factor on a session (after an administrator who
// had to set one up has done so).
func (s *Sessions) SetMFA(ctx context.Context, id, mfa string) error {
	doc, err := s.Store.Get(ctx, model.CollSessions, id)
	if err != nil {
		return err
	}
	doc.Data["mfa"] = mfa
	_, err = s.Store.Update(ctx, model.CollSessions, id, doc.Data, 0, str(doc.Data["userId"]))
	return err
}

// Delete ends one session.
func (s *Sessions) Delete(ctx context.Context, id string) error {
	return s.Store.Delete(ctx, model.CollSessions, id)
}

// DeleteForUser ends every session belonging to userID (used when a user is
// disabled, deleted or has their password changed).
func (s *Sessions) DeleteForUser(ctx context.Context, userID string) error {
	docs, err := store.ListAll(ctx, s.Store, model.CollSessions, store.ListOptions{Filter: map[string]string{"userId": userID}})
	if err != nil {
		return err
	}
	for _, d := range docs {
		_ = s.Store.Delete(ctx, model.CollSessions, d.ID)
	}
	return nil
}

// Purge deletes expired sessions and stale OIDC login states.
func (s *Sessions) Purge(ctx context.Context) {
	now := time.Now().UTC()
	for _, coll := range []string{model.CollSessions, model.CollOIDCState} {
		docs, err := store.ListAll(ctx, s.Store, coll, store.ListOptions{})
		if err != nil {
			continue
		}
		for _, d := range docs {
			expired := now.After(unix(d.Data["expiresAt"]))
			if coll == model.CollSessions && now.Sub(unix(d.Data["lastSeen"])) > s.Idle {
				expired = true
			}
			if expired {
				_ = s.Store.Delete(ctx, coll, d.ID)
			}
		}
	}
}

func str(v any) string {
	s, _ := v.(string)
	return s
}
