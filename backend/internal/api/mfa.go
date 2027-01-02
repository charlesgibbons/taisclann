package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"rsc.io/qr"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Two-step sign-in for accounts that sign in with a password: an
// authenticator app (TOTP), passkeys or security keys (WebAuthn), and
// one-use recovery codes. Accounts that use single sign-on get this from
// their identity provider instead.
//
// User record fields:
//
//	mfaTotpSecret, mfaTotpLast     the app's secret (field-encrypted) and the last step used
//	mfaTotpPending, mfaTotpPendingAt  a secret being set up, until confirmed
//	mfaRecovery                    hashes of unused recovery codes
//	passkeys                       [{id, name, credential, createdAt, lastUsedAt}]
//	webauthnId                     the account's random WebAuthn user handle

const (
	mfaChallengeTTL = 5 * time.Minute
	mfaMaxTries     = 5
	recoveryCodes   = 10
)

// userSensitive are user record fields kept encrypted with the field key.
var userSensitive = map[string]bool{"mfaTotpSecret": true, "mfaTotpPending": true}

type mfaChallenge struct {
	userID, email, via string
	expires            time.Time
	tries              int
	passkey            *webauthn.SessionData
}

type passkeyReg struct {
	session *webauthn.SessionData
	expires time.Time
}

type mfaState struct {
	mu         sync.Mutex
	challenges map[string]*mfaChallenge
	regs       map[string]passkeyReg
}

func (m *mfaState) sweep(now time.Time) {
	for k, c := range m.challenges {
		if now.After(c.expires) {
			delete(m.challenges, k)
		}
	}
	for k, r := range m.regs {
		if now.After(r.expires) {
			delete(m.regs, k)
		}
	}
}

// mfaMethods lists the second factors a user has set up.
func mfaMethods(u store.Doc) []string {
	var out []string
	if str(u.Data["mfaTotpSecret"]) != "" {
		out = append(out, "totp")
	}
	if len(toAnySlice(u.Data["passkeys"])) > 0 {
		out = append(out, "passkey")
	}
	if len(out) > 0 && len(strSlice(u.Data["mfaRecovery"])) > 0 {
		out = append(out, "recovery")
	}
	return out
}

func hasMFA(u store.Doc) bool {
	return str(u.Data["mfaTotpSecret"]) != "" || len(toAnySlice(u.Data["passkeys"])) > 0
}

// mfaRequiredFor reports whether the sign-in policy makes this user set up
// a second factor: the emergency administrator when passwords are off, and
// every administrator when the policy asks for it.
func (s *Server) mfaRequiredFor(ctx context.Context, u store.Doc) bool {
	pol := s.policy(ctx)
	// The emergency administrator, the one password left when passwords
	// are off, always needs a second step.
	if pol.SSOOnly && u.ID == pol.EmergencyUserID {
		return true
	}
	if !pol.MFAForAdmins {
		return false
	}
	perms, _ := s.permissionsFor(ctx, strSlice(u.Data["roles"]))
	return perms.Has(auth.PermAll)
}

// beginMFA is called by login once the password is right: with a second
// factor set up, it answers with a challenge instead of a session.
func (s *Server) beginMFA(w http.ResponseWriter, r *http.Request, u store.Doc, via string) bool {
	methods := mfaMethods(u)
	if len(methods) == 0 {
		return false
	}
	token := auth.RandomToken(24)
	now := time.Now()
	s.mfa.mu.Lock()
	if s.mfa.challenges == nil {
		s.mfa.challenges = map[string]*mfaChallenge{}
	}
	s.mfa.sweep(now)
	s.mfa.challenges[token] = &mfaChallenge{userID: u.ID, email: str(u.Data["email"]), via: via, expires: now.Add(mfaChallengeTTL)}
	s.mfa.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"mfaRequired": true, "challenge": token, "methods": methods})
	return true
}

func (s *Server) challenge(token string) (*mfaChallenge, bool) {
	s.mfa.mu.Lock()
	defer s.mfa.mu.Unlock()
	c, ok := s.mfa.challenges[token]
	if !ok || time.Now().After(c.expires) {
		delete(s.mfa.challenges, token)
		return nil, false
	}
	return c, true
}

func (s *Server) dropChallenge(token string) {
	s.mfa.mu.Lock()
	delete(s.mfa.challenges, token)
	s.mfa.mu.Unlock()
}

// webAuthn is the WebAuthn relying party for this server's public address.
func (s *Server) webAuthn() (*webauthn.WebAuthn, error) {
	u, err := url.Parse(s.Cfg.PublicURL)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("passkeys need TAISCLANN_PUBLIC_URL to be set")
	}
	return webauthn.New(&webauthn.Config{
		RPID: u.Hostname(), RPDisplayName: "Taisclann",
		RPOrigins: []string{u.Scheme + "://" + u.Host},
	})
}

type waUser struct {
	id            []byte
	name, display string
	creds         []webauthn.Credential
}

func (u waUser) WebAuthnID() []byte                         { return u.id }
func (u waUser) WebAuthnName() string                       { return u.name }
func (u waUser) WebAuthnDisplayName() string                { return u.display }
func (u waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// waUserFor builds the WebAuthn view of a user, giving them a user handle
// if they have none yet (the caller saves the record).
func waUserFor(u store.Doc) waUser {
	id, _ := base64.RawURLEncoding.DecodeString(str(u.Data["webauthnId"]))
	if len(id) == 0 {
		id = make([]byte, 32)
		_, _ = rand.Read(id)
		u.Data["webauthnId"] = base64.RawURLEncoding.EncodeToString(id)
	}
	wu := waUser{id: id, name: str(u.Data["email"]), display: str(u.Data["displayName"])}
	if wu.display == "" {
		wu.display = wu.name
	}
	for _, p := range toAnySlice(u.Data["passkeys"]) {
		m, _ := p.(map[string]any)
		var c webauthn.Credential
		if json.Unmarshal([]byte(str(m["credential"])), &c) == nil {
			wu.creds = append(wu.creds, c)
		}
	}
	return wu
}

// finishLoginMFA checks the second factor and starts the session.
func (s *Server) finishLoginMFA(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge    string          `json:"challenge"`
		Code         string          `json:"code"`
		RecoveryCode string          `json:"recoveryCode"`
		Passkey      json.RawMessage `json:"passkey"`
	}
	if !readJSON(w, r, &req, 64<<10) {
		return
	}
	c, ok := s.challenge(req.Challenge)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "the sign-in has expired: enter your email and password again")
		return
	}
	if s.limiter.Blocked("mfa:"+c.userID, 10) {
		writeErr(w, http.StatusTooManyRequests, "too many attempts; wait a few minutes and try again")
		return
	}
	ctx := r.Context()
	u, err := s.Store.Get(ctx, model.CollUsers, c.userID)
	if err != nil || str(u.Data["status"]) != "active" {
		s.dropChallenge(req.Challenge)
		writeErr(w, http.StatusUnauthorized, "the sign-in has expired: enter your email and password again")
		return
	}
	method, ok := "", false
	switch {
	case strings.TrimSpace(req.Code) != "":
		method = "totp"
		if step, good := auth.CheckTOTP(str(u.Data["mfaTotpSecret"]), req.Code, time.Now(), int64(numOf(u.Data["mfaTotpLast"]))); good && str(u.Data["mfaTotpSecret"]) != "" {
			u.Data["mfaTotpLast"] = step
			ok = true
		}
	case strings.TrimSpace(req.RecoveryCode) != "":
		method = "recovery"
		h := auth.HashRecoveryCode(req.RecoveryCode)
		left := strSlice(u.Data["mfaRecovery"])
		if i := slices.Index(left, h); i >= 0 {
			u.Data["mfaRecovery"] = toAnySlice(slices.Delete(left, i, i+1))
			ok = true
		}
	case len(req.Passkey) > 0:
		method = "passkey"
		ok = s.checkPasskey(ctx, u, c, req.Passkey)
	default:
		writeErr(w, http.StatusBadRequest, "enter the code from your authenticator app, a recovery code, or use a passkey")
		return
	}
	if !ok {
		s.limiter.Fail("mfa:" + c.userID)
		s.mfa.mu.Lock()
		c.tries++
		if c.tries >= mfaMaxTries {
			delete(s.mfa.challenges, req.Challenge)
		}
		s.mfa.mu.Unlock()
		s.audit(r, "login_failed", model.CollUsers, u.ID, c.email, nil, map[string]any{"via": c.via, "reason": "second_factor", "method": method})
		msg := map[string]string{"totp": "that code is not right, or has already been used: wait for the next one",
			"recovery": "that recovery code is not right, or has already been used", "passkey": "the passkey was not accepted"}[method]
		writeErr(w, http.StatusUnauthorized, msg)
		return
	}
	s.dropChallenge(req.Challenge)
	if _, err := s.Store.Update(ctx, model.CollUsers, u.ID, u.Data, 0, u.ID); err != nil {
		storeErr(w, err)
		return
	}
	s.limiter.Reset("mfa:" + c.userID)
	s.limiter.Reset("acct:" + c.email)
	r = r.WithContext(context.WithValue(ctx, ctxKey{}, &Principal{UserID: u.ID, Name: str(u.Data["displayName"])}))
	s.audit(r, "login", model.CollUsers, u.ID, c.email, nil, map[string]any{"via": c.via, "mfa": method})
	if method == "recovery" {
		slog.Warn("signed in with a recovery code", "email", c.email, "left", len(strSlice(u.Data["mfaRecovery"])))
	}
	s.startSessionMFA(w, r, u.ID, c.via, method)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "recoveryCodesLeft": len(strSlice(u.Data["mfaRecovery"]))})
}

// passkeyOptions gives the browser what it needs to ask for a passkey
// during sign-in.
func (s *Server) passkeyOptions(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Challenge string `json:"challenge"`
	}
	if !readJSON(w, r, &req, 4<<10) {
		return
	}
	c, ok := s.challenge(req.Challenge)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "the sign-in has expired: enter your email and password again")
		return
	}
	u, err := s.Store.Get(r.Context(), model.CollUsers, c.userID)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "the sign-in has expired")
		return
	}
	wu := waUserFor(u)
	if len(wu.creds) == 0 {
		writeErr(w, http.StatusBadRequest, "this account has no passkeys")
		return
	}
	wa, err := s.webAuthn()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	opts, sess, err := wa.BeginLogin(wu)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not start the passkey check")
		return
	}
	s.mfa.mu.Lock()
	c.passkey = sess
	s.mfa.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"options": opts})
}

func (s *Server) checkPasskey(ctx context.Context, u store.Doc, c *mfaChallenge, body json.RawMessage) bool {
	s.mfa.mu.Lock()
	sess := c.passkey
	c.passkey = nil // one attempt per set of options
	s.mfa.mu.Unlock()
	if sess == nil {
		return false
	}
	wa, err := s.webAuthn()
	if err != nil {
		return false
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		return false
	}
	cred, err := wa.ValidateLogin(waUserFor(u), *sess, parsed)
	if err != nil {
		return false
	}
	if cred.Authenticator.CloneWarning {
		slog.Warn("a passkey's signature counter went backwards: it may have been copied", "email", str(u.Data["email"]))
		return false
	}
	id := base64.RawURLEncoding.EncodeToString(cred.ID)
	for _, p := range toAnySlice(u.Data["passkeys"]) {
		m, _ := p.(map[string]any)
		if str(m["id"]) == id {
			b, _ := json.Marshal(cred)
			m["credential"] = string(b)
			m["lastUsedAt"] = time.Now().UTC().Format(time.RFC3339)
		}
	}
	return true
}

func (s *Server) startSessionMFA(w http.ResponseWriter, r *http.Request, userID, via, mfa string) {
	token, _, err := s.Sessions.CreateWithMFA(r.Context(), userID, s.clientIP(r), r.UserAgent(), via, mfa)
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

// --- Setting up second factors (the signed-in user's own account) ---

// ownLocalUser loads the signed-in user for a change to their second
// factors, refusing API tokens and single sign-on accounts.
func (s *Server) ownLocalUser(w http.ResponseWriter, r *http.Request) (store.Doc, bool) {
	p := principal(r)
	if p.TokenID != "" || p.CollectorID != "" || p.ProbeID != "" {
		writeErr(w, http.StatusForbidden, "two-step sign-in is set up by the person, not with an API token")
		return store.Doc{}, false
	}
	u, err := s.Store.Get(r.Context(), model.CollUsers, p.UserID)
	if err != nil {
		storeErr(w, err)
		return store.Doc{}, false
	}
	if str(u.Data["passwordHash"]) == "" {
		writeErr(w, http.StatusBadRequest, "this account signs in through single sign-on: your identity provider handles two-step sign-in")
		return store.Doc{}, false
	}
	return u, true
}

// checkOwnPassword asks for the password again before a factor is removed
// or recovery codes are replaced.
func (s *Server) checkOwnPassword(w http.ResponseWriter, u store.Doc, password string) bool {
	if s.limiter.Blocked("pw:"+u.ID, 10) {
		writeErr(w, http.StatusTooManyRequests, "too many attempts; wait a few minutes")
		return false
	}
	if !auth.CheckPassword(password, str(u.Data["passwordHash"])) {
		s.limiter.Fail("pw:" + u.ID)
		writeErr(w, http.StatusUnauthorized, "your password is not right")
		return false
	}
	return true
}

func mfaStatus(u store.Doc, required bool) map[string]any {
	keys := []map[string]any{}
	for _, p := range toAnySlice(u.Data["passkeys"]) {
		m, _ := p.(map[string]any)
		keys = append(keys, map[string]any{"id": m["id"], "name": m["name"], "createdAt": m["createdAt"], "lastUsedAt": m["lastUsedAt"]})
	}
	return map[string]any{
		"available": str(u.Data["passwordHash"]) != "",
		"totp":      str(u.Data["mfaTotpSecret"]) != "", "passkeys": keys,
		"recoveryCodesLeft": len(strSlice(u.Data["mfaRecovery"])), "required": required,
	}
}

func (s *Server) getMFA(w http.ResponseWriter, r *http.Request) {
	u, err := s.Store.Get(r.Context(), model.CollUsers, principal(r).UserID)
	if err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, mfaStatus(u, s.mfaRequiredFor(r.Context(), u)))
}

func (s *Server) startTOTP(w http.ResponseWriter, r *http.Request) {
	u, ok := s.ownLocalUser(w, r)
	if !ok {
		return
	}
	secret := auth.NewTOTPSecret()
	issuer := "Taisclann"
	if org := s.setting(r.Context(), "organisationName"); org != "" {
		issuer = "Taisclann (" + org + ")"
	}
	uri := auth.TOTPURI(secret, issuer, str(u.Data["email"]))
	u.Data["mfaTotpPending"] = secret
	u.Data["mfaTotpPendingAt"] = time.Now().UTC().Format(time.RFC3339)
	if _, err := s.Store.Update(r.Context(), model.CollUsers, u.ID, u.Data, 0, u.ID); err != nil {
		storeErr(w, err)
		return
	}
	out := map[string]any{"secret": secret, "uri": uri}
	if code, err := qr.Encode(uri, qr.M); err == nil {
		out["qr"] = "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG())
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) confirmTOTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if !readJSON(w, r, &req, 4<<10) {
		return
	}
	u, ok := s.ownLocalUser(w, r)
	if !ok {
		return
	}
	secret := str(u.Data["mfaTotpPending"])
	at, _ := time.Parse(time.RFC3339, str(u.Data["mfaTotpPendingAt"]))
	if secret == "" || time.Since(at) > 30*time.Minute {
		writeErr(w, http.StatusBadRequest, "start setting up the authenticator app again")
		return
	}
	if s.limiter.Blocked("mfa-setup:"+u.ID, 10) {
		writeErr(w, http.StatusTooManyRequests, "too many attempts; wait a few minutes")
		return
	}
	step, good := auth.CheckTOTP(secret, req.Code, time.Now(), 0)
	if !good {
		s.limiter.Fail("mfa-setup:" + u.ID)
		writeErr(w, http.StatusBadRequest, "that code is not right: check the time on your phone, and enter the code the app shows now")
		return
	}
	u.Data["mfaTotpSecret"] = secret
	u.Data["mfaTotpLast"] = step
	delete(u.Data, "mfaTotpPending")
	delete(u.Data, "mfaTotpPendingAt")
	s.addedFactor(w, r, u, "totp")
}

// addedFactor saves a user after a factor was added, gives them recovery
// codes with their first factor, and lifts a setup-only session.
func (s *Server) addedFactor(w http.ResponseWriter, r *http.Request, u store.Doc, method string) {
	var codes []string
	if len(strSlice(u.Data["mfaRecovery"])) == 0 {
		var hashes []string
		codes, hashes = auth.NewRecoveryCodes(recoveryCodes)
		u.Data["mfaRecovery"] = toAnySlice(hashes)
	}
	if _, err := s.Store.Update(r.Context(), model.CollUsers, u.ID, u.Data, 0, u.ID); err != nil {
		storeErr(w, err)
		return
	}
	p := principal(r)
	if p.Session.MFA == "setup" || p.Session.MFA == "" {
		_ = s.Sessions.SetMFA(r.Context(), p.Session.ID, method)
	}
	s.audit(r, "mfa_added", model.CollUsers, u.ID, str(u.Data["email"]), nil, map[string]any{"method": method})
	out := mfaStatus(u, s.mfaRequiredFor(r.Context(), u))
	if codes != nil {
		out["recoveryCodes"] = codes
	}
	writeJSON(w, http.StatusOK, out)
}

// removeFactor handles removing the authenticator app or a passkey, and
// replacing recovery codes, each after the password is entered again.
func (s *Server) removeTOTP(w http.ResponseWriter, r *http.Request) {
	s.changeFactors(w, r, func(u store.Doc) (string, error) {
		if str(u.Data["mfaTotpSecret"]) == "" {
			return "", errors.New("no authenticator app is set up")
		}
		delete(u.Data, "mfaTotpSecret")
		delete(u.Data, "mfaTotpLast")
		return "totp", nil
	})
}

func (s *Server) removePasskey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.changeFactors(w, r, func(u store.Doc) (string, error) {
		keys := toAnySlice(u.Data["passkeys"])
		n := len(keys)
		keys = slices.DeleteFunc(keys, func(p any) bool { m, _ := p.(map[string]any); return str(m["id"]) == id })
		if len(keys) == n {
			return "", errors.New("no such passkey")
		}
		u.Data["passkeys"] = keys
		return "passkey", nil
	})
}

func (s *Server) changeFactors(w http.ResponseWriter, r *http.Request, change func(store.Doc) (string, error)) {
	var req struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, &req, 4<<10) {
		return
	}
	u, ok := s.ownLocalUser(w, r)
	if !ok || !s.checkOwnPassword(w, u, req.Password) {
		return
	}
	method, err := change(u)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if !hasMFA(u) {
		if s.mfaRequiredFor(r.Context(), u) {
			writeErr(w, http.StatusConflict, "administrators must keep two-step sign-in: add another passkey or the authenticator app first")
			return
		}
		delete(u.Data, "mfaRecovery")
	}
	if _, err := s.Store.Update(r.Context(), model.CollUsers, u.ID, u.Data, 0, u.ID); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "mfa_removed", model.CollUsers, u.ID, str(u.Data["email"]), nil, map[string]any{"method": method})
	writeJSON(w, http.StatusOK, mfaStatus(u, s.mfaRequiredFor(r.Context(), u)))
}

func (s *Server) newRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, &req, 4<<10) {
		return
	}
	u, ok := s.ownLocalUser(w, r)
	if !ok || !s.checkOwnPassword(w, u, req.Password) {
		return
	}
	if !hasMFA(u) {
		writeErr(w, http.StatusBadRequest, "set up an authenticator app or a passkey first")
		return
	}
	codes, hashes := auth.NewRecoveryCodes(recoveryCodes)
	u.Data["mfaRecovery"] = toAnySlice(hashes)
	if _, err := s.Store.Update(r.Context(), model.CollUsers, u.ID, u.Data, 0, u.ID); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "mfa_recovery_codes", model.CollUsers, u.ID, str(u.Data["email"]), nil, nil)
	out := mfaStatus(u, s.mfaRequiredFor(r.Context(), u))
	out["recoveryCodes"] = codes
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) startPasskey(w http.ResponseWriter, r *http.Request) {
	u, ok := s.ownLocalUser(w, r)
	if !ok {
		return
	}
	wa, err := s.webAuthn()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	hadID := str(u.Data["webauthnId"]) != ""
	wu := waUserFor(u)
	if !hadID {
		if _, err := s.Store.Update(r.Context(), model.CollUsers, u.ID, u.Data, 0, u.ID); err != nil {
			storeErr(w, err)
			return
		}
	}
	var exclude []protocol.CredentialDescriptor
	for _, c := range wu.creds {
		exclude = append(exclude, c.Descriptor())
	}
	opts, sess, err := wa.BeginRegistration(wu, webauthn.WithExclusions(exclude),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementPreferred))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "could not start adding a passkey")
		return
	}
	s.mfa.mu.Lock()
	if s.mfa.regs == nil {
		s.mfa.regs = map[string]passkeyReg{}
	}
	s.mfa.sweep(time.Now())
	s.mfa.regs[u.ID] = passkeyReg{session: sess, expires: time.Now().Add(mfaChallengeTTL)}
	s.mfa.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"options": opts})
}

func (s *Server) finishPasskey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name       string          `json:"name"`
		Credential json.RawMessage `json:"credential"`
	}
	if !readJSON(w, r, &req, 64<<10) {
		return
	}
	u, ok := s.ownLocalUser(w, r)
	if !ok {
		return
	}
	s.mfa.mu.Lock()
	reg, found := s.mfa.regs[u.ID]
	delete(s.mfa.regs, u.ID)
	s.mfa.mu.Unlock()
	if !found || time.Now().After(reg.expires) {
		writeErr(w, http.StatusBadRequest, "start adding the passkey again")
		return
	}
	wa, err := s.webAuthn()
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(req.Credential)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "the passkey's answer could not be read")
		return
	}
	cred, err := wa.CreateCredential(waUserFor(u), *reg.session, parsed)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "the passkey was not accepted: "+err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Passkey"
	}
	if len(name) > 60 {
		name = name[:60]
	}
	b, _ := json.Marshal(cred)
	now := time.Now().UTC().Format(time.RFC3339)
	u.Data["passkeys"] = append(toAnySlice(u.Data["passkeys"]), map[string]any{
		"id": base64.RawURLEncoding.EncodeToString(cred.ID), "name": name, "credential": string(b), "createdAt": now,
	})
	s.addedFactor(w, r, u, "passkey")
}

// resetUserMFA lets an administrator clear someone's second factors (a
// lost phone), signing them out. They set up again at the next sign-in.
func (s *Server) resetUserMFA(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u, err := s.Store.Get(ctx, model.CollUsers, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	if u.ID == principal(r).UserID {
		writeErr(w, http.StatusBadRequest, "change your own two-step sign-in on your account page")
		return
	}
	for _, k := range []string{"mfaTotpSecret", "mfaTotpLast", "mfaTotpPending", "mfaTotpPendingAt", "mfaRecovery", "passkeys"} {
		delete(u.Data, k)
	}
	if _, err := s.Store.Update(ctx, model.CollUsers, u.ID, u.Data, 0, principal(r).UserID); err != nil {
		storeErr(w, err)
		return
	}
	_ = s.Sessions.DeleteForUser(ctx, u.ID)
	s.audit(r, "mfa_reset", model.CollUsers, u.ID, str(u.Data["email"]), nil, nil)
	writeJSON(w, http.StatusOK, userView(u))
}

// ResetMFA clears a user's second factors from the command line, for when
// no administrator can sign in.
func ResetMFA(ctx context.Context, st store.Store, email string) error {
	u, err := store.FindOne(ctx, st, model.CollUsers, "email", strings.ToLower(strings.TrimSpace(email)))
	if err != nil {
		return errors.New("no account with that email")
	}
	for _, k := range []string{"mfaTotpSecret", "mfaTotpLast", "mfaTotpPending", "mfaTotpPendingAt", "mfaRecovery", "passkeys"} {
		delete(u.Data, k)
	}
	if _, err := st.Update(ctx, model.CollUsers, u.ID, u.Data, 0, "cli"); err != nil {
		return err
	}
	return (&auth.Sessions{Store: st}).DeleteForUser(ctx, u.ID)
}

func mfaRoutes(s *Server, mux *http.ServeMux) {
	mux.HandleFunc("POST /api/auth/login/mfa", s.finishLoginMFA)
	mux.HandleFunc("POST /api/auth/login/passkey", s.passkeyOptions)
	mux.HandleFunc("GET /api/auth/mfa", signedIn(s.getMFA))
	mux.HandleFunc("POST /api/auth/mfa/totp", signedIn(s.startTOTP))
	mux.HandleFunc("POST /api/auth/mfa/totp/confirm", signedIn(s.confirmTOTP))
	mux.HandleFunc("POST /api/auth/mfa/totp/remove", signedIn(s.removeTOTP))
	mux.HandleFunc("POST /api/auth/mfa/passkeys", signedIn(s.startPasskey))
	mux.HandleFunc("POST /api/auth/mfa/passkeys/finish", signedIn(s.finishPasskey))
	mux.HandleFunc("POST /api/auth/mfa/passkeys/{id}/remove", signedIn(s.removePasskey))
	mux.HandleFunc("POST /api/auth/mfa/recovery-codes", signedIn(s.newRecoveryCodes))
	mux.HandleFunc("POST /api/users/{id}/mfa/reset", need(auth.PermUsers, s.resetUserMFA))
}
