package api

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/analysis"
	"github.com/charlesgibbons/taisclann/backend/internal/intel"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Webhooks: Taisclann calls an address when something happens, so workflow
// tools (n8n, Power Automate), chat, ticketing and security tools can react
// at once. Each delivery is signed with the webhook's own secret, retried
// with backoff when the receiver fails, and kept in a delivery log.

// EventTypes lists every event a webhook can subscribe to, with what it means.
var EventTypes = []map[string]string{
	{"type": "finding.opened", "group": "Findings", "help": "A new finding, with what depends on the record"},
	{"type": "finding.resolved", "group": "Findings", "help": "A finding no longer applies"},
	{"type": "finding.changed", "group": "Findings", "help": "A finding's severity changed"},
	{"type": "record.created", "group": "Register", "help": "A fact sheet was added"},
	{"type": "record.updated", "group": "Register", "help": "A fact sheet changed, with what depends on it"},
	{"type": "record.deleted", "group": "Register", "help": "A fact sheet was deleted"},
	{"type": "review.waiting", "group": "Register", "help": "Discovery found new items or changes to review"},
	{"type": "lifecycle.changed", "group": "Register", "help": "A lifecycle phase began, such as phase out or end of life"},
	{"type": "pack.installed", "group": "Register", "help": "A starter pack was installed"},
	{"type": "pack.removed", "group": "Register", "help": "A starter pack was removed"},
	{"type": "security.signin_failures", "group": "Security", "help": "Five or more failed sign-ins to one account within ten minutes"},
	{"type": "security.emergency_signin", "group": "Security", "help": "The emergency administrator signed in with a password"},
	{"type": "security.roles_changed", "group": "Security", "help": "A user's roles changed, or a role's permissions"},
	{"type": "security.token_created", "group": "Security", "help": "An API token was created"},
	{"type": "security.token_revoked", "group": "Security", "help": "An API token was revoked"},
	{"type": "security.webhook_changed", "group": "Security", "help": "A webhook was added, changed or deleted"},
	{"type": "webhook.test", "group": "Webhooks", "help": "Sent by the Send test button"},
}

var severityRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3}

// retryAfter is the wait before each retry; after the last the delivery fails.
var retryAfter = []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute, 2 * time.Hour, 6 * time.Hour}

type webhookState struct {
	once   sync.Once
	kick   chan struct{}
	client *http.Client
	mu     sync.Mutex
	fails  map[string][]time.Time // account -> recent failed sign-ins
	warned map[string]time.Time
}

func randomToken(prefix string, n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return prefix + base64.RawURLEncoding.EncodeToString(b)
}

// blockedIP refuses addresses a webhook must never reach: link-local (cloud
// metadata services live there), multicast and unspecified.
func blockedIP(ip net.IP) bool {
	return ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast()
}

func (s *Server) hooks() *webhookState {
	s.webhook.once.Do(func() {
		s.webhook.kick = make(chan struct{}, 1)
		s.webhook.fails = map[string][]time.Time{}
		s.webhook.warned = map[string]time.Time{}
		dialer := &net.Dialer{Timeout: 10 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if ip := net.ParseIP(host); ip != nil && blockedIP(ip) {
				return fmt.Errorf("webhooks may not reach %s", host)
			}
			return nil
		}}
		tr := &http.Transport{DialContext: dialer.DialContext, TLSHandshakeTimeout: 10 * time.Second, MaxIdleConns: 10, IdleConnTimeout: 60 * time.Second,
			Proxy: http.ProxyFromEnvironment}
		s.webhook.client = &http.Client{Transport: tr, Timeout: 15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	})
	return &s.webhook
}

// checkWebhookURL accepts https://, and http:// only where allowed.
func (s *Server) checkWebhookURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil {
		return errors.New("give a full address such as https://n8n.example.org/webhook/taisclann, with no user name or password in it")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !s.Cfg.WebhookAllowHTTP {
			return errors.New("webhooks need https:// (plain http:// is allowed only when TAISCLANN_WEBHOOK_ALLOW_HTTP is set, for test systems)")
		}
	default:
		return errors.New("webhooks need an https:// address")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && blockedIP(ip) {
		return errors.New("that address is link-local, where cloud metadata services live: webhooks may not use it")
	}
	return nil
}

type webhookBody struct {
	Name        string   `json:"name"`
	URL         string   `json:"url"`
	Enabled     *bool    `json:"enabled"`
	Events      []string `json:"events"`
	MinSeverity string   `json:"minSeverity"`
	Branch      string   `json:"branch"`
	Detail      string   `json:"detail"`
	Format      string   `json:"format"`
}

func (s *Server) webhookData(ctx context.Context, b webhookBody, cur map[string]any) (map[string]any, error) {
	if strings.TrimSpace(b.Name) == "" {
		return nil, errors.New("give the webhook a name")
	}
	if err := s.checkWebhookURL(b.URL); err != nil {
		return nil, err
	}
	if len(b.Events) == 0 {
		return nil, errors.New("choose at least one event")
	}
	known := map[string]bool{"*": true}
	groups := map[string]bool{}
	for _, e := range EventTypes {
		known[e["type"]] = true
		groups[strings.SplitN(e["type"], ".", 2)[0]+".*"] = true
	}
	for _, e := range b.Events {
		if !known[e] && !groups[e] {
			return nil, fmt.Errorf("unknown event %q", e)
		}
	}
	if b.MinSeverity == "" {
		b.MinSeverity = "info"
	}
	if _, ok := severityRank[b.MinSeverity]; !ok {
		return nil, errors.New("minimum severity is info, low, medium or high")
	}
	if b.Detail == "" {
		b.Detail = "full"
	}
	if b.Detail != "full" && b.Detail != "minimal" {
		return nil, errors.New("detail is full or minimal")
	}
	if b.Format == "" {
		b.Format = "taisclann"
	}
	if b.Format != "taisclann" && b.Format != "cloudevents" {
		return nil, errors.New("format is taisclann or cloudevents")
	}
	if b.Branch != "" {
		if _, err := s.Store.Get(ctx, "organisation", b.Branch); err != nil {
			return nil, errors.New("the branch must be an organisation in the register")
		}
	}
	d := map[string]any{}
	for k, v := range cur {
		d[k] = v
	}
	enabled := true
	if b.Enabled != nil {
		enabled = *b.Enabled
	} else if v, ok := cur["enabled"].(bool); ok {
		enabled = v
	}
	d["name"], d["url"], d["enabled"], d["events"] = strings.TrimSpace(b.Name), strings.TrimSpace(b.URL), enabled, b.Events
	d["minSeverity"], d["branch"], d["detail"], d["format"] = b.MinSeverity, b.Branch, b.Detail, b.Format
	return d, nil
}

func webhookView(d store.Doc) map[string]any {
	secret := str(d.Data["secret"])
	hint := ""
	if len(secret) > 10 {
		hint = secret[:10] + "…"
	}
	return map[string]any{"id": d.ID, "name": d.Data["name"], "url": d.Data["url"], "enabled": d.Data["enabled"], "events": d.Data["events"],
		"minSeverity": d.Data["minSeverity"], "branch": d.Data["branch"], "detail": d.Data["detail"], "format": d.Data["format"],
		"secretHint": hint, "createdAt": d.CreatedAt, "lastDelivery": d.Data["lastDelivery"], "lastStatus": d.Data["lastStatus"]}
}

func (s *Server) listWebhooks(w http.ResponseWriter, r *http.Request) {
	docs, err := store.ListAll(r.Context(), s.Store, model.CollWebhooks, store.ListOptions{})
	if err != nil {
		storeErr(w, err)
		return
	}
	out := make([]map[string]any, 0, len(docs))
	for _, d := range docs {
		out = append(out, webhookView(d))
	}
	writeJSON(w, http.StatusOK, map[string]any{"webhooks": out, "events": EventTypes, "allowHttp": s.Cfg.WebhookAllowHTTP})
}

func (s *Server) createWebhook(w http.ResponseWriter, r *http.Request) {
	var b webhookBody
	if !readJSON(w, r, &b, 0) {
		return
	}
	data, err := s.webhookData(r.Context(), b, nil)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	secret := randomToken("whsec_", 32)
	data["secret"] = secret
	d, err := s.Store.Create(r.Context(), model.CollWebhooks, "", data, principal(r).UserID)
	if err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "create", model.CollWebhooks, d.ID, str(data["name"]), nil, map[string]any{"url": data["url"], "events": data["events"]})
	v := webhookView(d)
	v["secret"] = secret // shown once
	writeJSON(w, http.StatusCreated, v)
}

func (s *Server) updateWebhook(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cur, err := s.Store.Get(r.Context(), model.CollWebhooks, id)
	if err != nil {
		storeErr(w, err)
		return
	}
	var b webhookBody
	if !readJSON(w, r, &b, 0) {
		return
	}
	data, err := s.webhookData(r.Context(), b, cur.Data)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var newSecret string
	if r.URL.Query().Get("rotateSecret") == "true" {
		newSecret = randomToken("whsec_", 32)
		data["secret"] = newSecret
	}
	d, err := s.Store.Update(r.Context(), model.CollWebhooks, id, data, 0, principal(r).UserID)
	if err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "update", model.CollWebhooks, id, str(data["name"]), changedFields(cur.Data, data), map[string]any{"url": data["url"]})
	v := webhookView(d)
	if newSecret != "" {
		v["secret"] = newSecret
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) deleteWebhook(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	d, err := s.Store.Get(r.Context(), model.CollWebhooks, id)
	if err != nil {
		storeErr(w, err)
		return
	}
	if err := s.Store.Delete(r.Context(), model.CollWebhooks, id); err != nil {
		storeErr(w, err)
		return
	}
	pending, _ := store.ListAll(r.Context(), s.Store, model.CollDeliveries, store.ListOptions{Filter: map[string]string{"webhookId": id}})
	for _, p := range pending {
		_ = s.Store.Delete(r.Context(), model.CollDeliveries, p.ID)
	}
	s.audit(r, "delete", model.CollWebhooks, id, str(d.Data["name"]), nil, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// GET /api/webhooks/{id}/deliveries: the latest 100, newest first.
func (s *Server) listDeliveries(w http.ResponseWriter, r *http.Request) {
	docs, err := store.ListAll(r.Context(), s.Store, model.CollDeliveries, store.ListOptions{Filter: map[string]string{"webhookId": r.PathValue("id")}})
	if err != nil {
		storeErr(w, err)
		return
	}
	slices.SortFunc(docs, func(a, b store.Doc) int { return strings.Compare(str(b.Data["createdAt"]), str(a.Data["createdAt"])) })
	if len(docs) > 100 {
		docs = docs[:100]
	}
	out := make([]map[string]any, 0, len(docs))
	for _, d := range docs {
		v := map[string]any{"id": d.ID}
		for _, k := range []string{"event", "eventId", "status", "attempts", "lastCode", "lastError", "createdAt", "deliveredAt", "nextAt", "payload"} {
			v[k] = d.Data[k]
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /api/webhooks/{id}/deliveries/{delivery}/resend
func (s *Server) resendDelivery(w http.ResponseWriter, r *http.Request) {
	d, err := s.Store.Get(r.Context(), model.CollDeliveries, r.PathValue("delivery"))
	if err != nil || str(d.Data["webhookId"]) != r.PathValue("id") {
		writeErr(w, http.StatusNotFound, "no such delivery")
		return
	}
	d.Data["status"], d.Data["attempts"], d.Data["nextAt"], d.Data["lastError"] = "pending", 0.0, time.Now().UTC().Format(time.RFC3339), ""
	if _, err := s.Store.Update(r.Context(), model.CollDeliveries, d.ID, d.Data, 0, principal(r).UserID); err != nil {
		storeErr(w, err)
		return
	}
	s.kickWebhooks()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// POST /api/webhooks/{id}/test sends a test event at once and reports the answer.
func (s *Server) testWebhook(w http.ResponseWriter, r *http.Request) {
	hook, err := s.Store.Get(r.Context(), model.CollWebhooks, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	ev := s.newEvent("webhook.test", map[string]any{"message": "A test from Taisclann's webhook settings", "webhook": str(hook.Data["name"])})
	payload := s.payloadFor(hook, ev)
	code, errText := s.deliver(r.Context(), hook, ev, payload, "test")
	s.recordDelivery(r.Context(), hook, ev, payload, code, errText)
	writeJSON(w, http.StatusOK, map[string]any{"ok": errText == "", "status": code, "error": errText})
}

// event is one thing that happened.
type event struct {
	ID   string         `json:"id"`
	Type string         `json:"type"`
	Time string         `json:"time"`
	Data map[string]any `json:"data"`
}

func (s *Server) newEvent(typ string, data map[string]any) event {
	return event{ID: randomToken("evt_", 12), Type: typ, Time: time.Now().UTC().Format(time.RFC3339), Data: data}
}

func eventMatches(patterns []string, typ string) bool {
	for _, p := range patterns {
		if p == "*" || p == typ || (strings.HasSuffix(p, ".*") && strings.HasPrefix(typ, strings.TrimSuffix(p, "*"))) {
			return true
		}
	}
	return false
}

// emit sends an event to every webhook that wants it. build makes the
// event's data, and is called only when some webhook wants the event, as
// working out impact reads the whole graph. severity is "" for events that
// have none.
func (s *Server) emit(ctx context.Context, typ, severity string, build func() map[string]any) {
	if !s.ModuleOn("webhooks") {
		return
	}
	hooks, err := store.ListAll(ctx, s.Store, model.CollWebhooks, store.ListOptions{})
	if err != nil || len(hooks) == 0 {
		return
	}
	var want []store.Doc
	for _, h := range hooks {
		if b, _ := h.Data["enabled"].(bool); !b {
			continue
		}
		if !eventMatches(strSlice(h.Data["events"]), typ) {
			continue
		}
		if severity != "" && severityRank[severity] < severityRank[str(h.Data["minSeverity"])] {
			continue
		}
		want = append(want, h)
	}
	if len(want) == 0 {
		return
	}
	ev := s.newEvent(typ, build())
	for _, h := range want {
		if br := str(h.Data["branch"]); br != "" && !eventInBranch(ev, br) {
			continue
		}
		payload := s.payloadFor(h, ev)
		now := time.Now().UTC().Format(time.RFC3339)
		_, err := s.Store.Create(ctx, model.CollDeliveries, "", map[string]any{"webhookId": h.ID, "event": typ, "eventId": ev.ID,
			"status": "pending", "attempts": 0.0, "nextAt": now, "createdAt": now, "payload": payload}, "system")
		if err != nil {
			slog.Error("queueing a webhook delivery", "err", err)
		}
	}
	s.kickWebhooks()
}

// eventInBranch reports whether an event's impact reaches the organisation.
func eventInBranch(ev event, branch string) bool {
	im, ok := ev.Data["impact"].(Impact)
	if !ok {
		return false
	}
	for _, o := range im.Organisations {
		if o.ID == branch {
			return true
		}
	}
	return im.Record.Type == "organisation" && im.Record.ID == branch
}

func (s *Server) link(typ, id string) string {
	return strings.TrimRight(s.Cfg.PublicURL, "/") + "/fs/" + typ + "/" + id
}

// payloadFor shapes an event for one webhook: its format and detail.
func (s *Server) payloadFor(h store.Doc, ev event) map[string]any {
	data := ev.Data
	if str(h.Data["detail"]) == "minimal" {
		min := map[string]any{}
		for _, k := range []string{"record", "link", "finding", "source", "count", "pack"} {
			if v, ok := data[k]; ok {
				min[k] = v
			}
		}
		if f, ok := min["finding"].(map[string]any); ok {
			min["finding"] = map[string]any{"id": f["id"], "rule": f["rule"], "severity": f["severity"]}
		}
		if rec, ok := min["record"].(map[string]any); ok {
			min["record"] = map[string]any{"type": rec["type"], "id": rec["id"]}
		}
		data = min
	}
	var out map[string]any
	_ = remarshal(map[string]any{"data": data}, &out) // plain JSON values, so it stores and signs the same
	var p map[string]any
	if str(h.Data["format"]) == "cloudevents" {
		p = map[string]any{"specversion": "1.0", "id": ev.ID, "source": strings.TrimRight(s.Cfg.PublicURL, "/"),
			"type": "org.taisclann." + ev.Type, "time": ev.Time, "datacontenttype": "application/json", "data": out["data"]}
		if s.Cfg.TenantID != "" {
			p["tenant"] = s.Cfg.TenantID // a CloudEvents extension attribute
		}
		return p
	}
	p = map[string]any{"id": ev.ID, "type": ev.Type, "time": ev.Time, "source": strings.TrimRight(s.Cfg.PublicURL, "/"), "data": out["data"]}
	if s.Cfg.TenantID != "" {
		p["tenant"] = s.Cfg.TenantID
	}
	return p
}

// Sign returns the Taisclann-Signature header for a body: the time, and an
// HMAC-SHA256 of "time.body" with the webhook's secret, as hex.
func Sign(secret string, at time.Time, body []byte) string {
	ts := strconv.FormatInt(at.Unix(), 10)
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(ts + "."))
	m.Write(body)
	return "t=" + ts + ",v1=" + hex.EncodeToString(m.Sum(nil))
}

// deliver posts one payload and returns the status code and any error text.
func (s *Server) deliver(ctx context.Context, hook store.Doc, ev event, payload map[string]any, deliveryID string) (int, string) {
	if err := s.checkWebhookURL(str(hook.Data["url"])); err != nil {
		return 0, err.Error()
	}
	body, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, str(hook.Data["url"]), bytes.NewReader(body))
	if err != nil {
		return 0, err.Error()
	}
	ct := "application/json"
	if str(hook.Data["format"]) == "cloudevents" {
		ct = "application/cloudevents+json"
	}
	req.Header.Set("Content-Type", ct)
	req.Header.Set("User-Agent", "Taisclann-Webhooks/"+Version)
	req.Header.Set("Taisclann-Event", ev.Type)
	req.Header.Set("Taisclann-Delivery", deliveryID)
	req.Header.Set("Taisclann-Signature", Sign(str(hook.Data["secret"]), time.Now(), body))
	resp, err := s.hooks().client.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.StatusCode, fmt.Sprintf("the receiver answered %d", resp.StatusCode)
	}
	return resp.StatusCode, ""
}

// eventFrom rebuilds an event from a stored payload, in either format.
func eventFrom(p map[string]any) event {
	typ := strings.TrimPrefix(str(p["type"]), "org.taisclann.")
	data, _ := p["data"].(map[string]any)
	return event{ID: str(p["id"]), Type: typ, Time: str(p["time"]), Data: data}
}

func (s *Server) recordDelivery(ctx context.Context, hook store.Doc, ev event, payload map[string]any, code int, errText string) {
	now := time.Now().UTC().Format(time.RFC3339)
	status := "delivered"
	if errText != "" {
		status = "failed"
	}
	_, _ = s.Store.Create(ctx, model.CollDeliveries, "", map[string]any{"webhookId": hook.ID, "event": ev.Type, "eventId": ev.ID,
		"status": status, "attempts": 1.0, "lastCode": float64(code), "lastError": errText, "createdAt": now, "deliveredAt": now, "payload": payload}, "system")
	s.noteLastDelivery(ctx, hook.ID, status, now)
}

func (s *Server) noteLastDelivery(ctx context.Context, hookID, status, at string) {
	h, err := s.Store.Get(ctx, model.CollWebhooks, hookID)
	if err != nil {
		return
	}
	h.Data["lastDelivery"], h.Data["lastStatus"] = at, status
	_, _ = s.Store.Update(ctx, model.CollWebhooks, hookID, h.Data, 0, "system")
}

func (s *Server) kickWebhooks() {
	select {
	case s.hooks().kick <- struct{}{}:
	default:
	}
}

// DeliverDue sends every pending delivery whose time has come. The
// background loop calls it; tests call it directly.
func (s *Server) DeliverDue(ctx context.Context) {
	docs, err := store.ListAll(ctx, s.Store, model.CollDeliveries, store.ListOptions{Filter: map[string]string{"status": "pending"}})
	if err != nil {
		return
	}
	now := time.Now().UTC()
	for _, d := range docs {
		if at, err := time.Parse(time.RFC3339, str(d.Data["nextAt"])); err == nil && at.After(now) {
			continue
		}
		hook, err := s.Store.Get(ctx, model.CollWebhooks, str(d.Data["webhookId"]))
		if err != nil {
			_ = s.Store.Delete(ctx, model.CollDeliveries, d.ID)
			continue
		}
		payload, _ := d.Data["payload"].(map[string]any)
		code, errText := s.deliver(ctx, hook, eventFrom(payload), payload, d.ID)
		attempts := int(numOf(d.Data["attempts"])) + 1
		d.Data["attempts"], d.Data["lastCode"], d.Data["lastError"] = float64(attempts), float64(code), errText
		at := time.Now().UTC().Format(time.RFC3339)
		switch {
		case errText == "":
			d.Data["status"], d.Data["deliveredAt"] = "delivered", at
		case attempts > len(retryAfter):
			d.Data["status"] = "failed"
		default:
			d.Data["nextAt"] = time.Now().UTC().Add(retryAfter[attempts-1]).Format(time.RFC3339)
		}
		_, _ = s.Store.Update(ctx, model.CollDeliveries, d.ID, d.Data, 0, "system")
		s.noteLastDelivery(ctx, hook.ID, str(d.Data["status"]), at)
	}
}

// pruneDeliveries keeps a fortnight of finished deliveries.
func (s *Server) pruneDeliveries(ctx context.Context) {
	docs, err := store.ListAll(ctx, s.Store, model.CollDeliveries, store.ListOptions{})
	if err != nil {
		return
	}
	cut := time.Now().UTC().Add(-14 * 24 * time.Hour).Format(time.RFC3339)
	for _, d := range docs {
		if str(d.Data["status"]) != "pending" && str(d.Data["createdAt"]) < cut {
			_ = s.Store.Delete(ctx, model.CollDeliveries, d.ID)
		}
	}
}

// RunWebhooks delivers events, and watches findings for changes, while the
// server runs.
func (s *Server) RunWebhooks(ctx context.Context) {
	if !s.ModuleOn("webhooks") {
		return
	}
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	lastFindings, lastPrune := time.Time{}, time.Time{}
	for {
		s.DeliverDue(ctx)
		if time.Since(lastFindings) > 15*time.Minute {
			s.CheckFindings(ctx)
			lastFindings = time.Now()
		}
		if time.Since(lastPrune) > time.Hour {
			s.pruneDeliveries(ctx)
			lastPrune = time.Now()
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-s.hooks().kick:
		}
	}
}

// CheckFindings compares the findings with the last check and emits
// finding.opened, finding.resolved and finding.changed. The first check
// after any webhook exists only records where things stand, so a new
// webhook isn't flooded with every finding the estate already has.
func (s *Server) CheckFindings(ctx context.Context) {
	hooks, err := store.ListAll(ctx, s.Store, model.CollWebhooks, store.ListOptions{})
	if err != nil || len(hooks) == 0 {
		return
	}
	snap, err := intel.LoadEnabled(ctx, s.Store)
	if err != nil {
		return
	}
	found, err := analysis.Hygiene{Intel: snap}.Run(ctx, s.Store)
	if err != nil {
		return
	}
	now := map[string]analysis.Finding{}
	for _, f := range found {
		now[f.ID] = f
	}
	state, err := s.Store.Get(ctx, model.CollEventState, "findings")
	baseline := errors.Is(err, store.ErrNotFound)
	before := map[string]any{}
	if err == nil {
		before, _ = state.Data["findings"].(map[string]any)
	}
	stored := map[string]any{}
	for id, f := range now {
		stored[id] = map[string]any{"severity": string(f.Severity), "title": f.Title, "rule": f.Rule, "type": f.Type, "docId": f.DocID, "docName": f.DocName}
	}
	if baseline {
		_, _ = s.Store.Create(ctx, model.CollEventState, "findings", map[string]any{"findings": stored}, "system")
		return
	}
	var graph *intentGraph
	impactFor := func(f analysis.Finding) any {
		if graph == nil {
			if graph, err = s.loadIntentGraph(ctx); err != nil {
				return nil
			}
		}
		if im, ok := graph.impactOf(f.Type, f.DocID, 8); ok {
			return im
		}
		return nil
	}
	findingData := func(f analysis.Finding, extra map[string]any) map[string]any {
		d := map[string]any{"finding": map[string]any{"id": f.ID, "rule": f.Rule, "severity": string(f.Severity), "title": f.Title, "detail": f.Detail},
			"record": map[string]any{"type": f.Type, "id": f.DocID, "name": f.DocName}}
		if _, err := s.Store.Get(ctx, model.CollFactSheetTypes, f.Type); err == nil {
			d["link"] = s.link(f.Type, f.DocID)
			if im := impactFor(f); im != nil {
				d["impact"] = im
			}
		}
		for k, v := range extra {
			d[k] = v
		}
		return d
	}
	for id, f := range now {
		prev, seen := before[id].(map[string]any)
		switch {
		case !seen:
			s.emit(ctx, "finding.opened", string(f.Severity), func() map[string]any { return findingData(f, nil) })
		case str(prev["severity"]) != string(f.Severity):
			s.emit(ctx, "finding.changed", string(f.Severity), func() map[string]any {
				return findingData(f, map[string]any{"previousSeverity": str(prev["severity"])})
			})
		}
	}
	for id, v := range before {
		if _, still := now[id]; still {
			continue
		}
		p, _ := v.(map[string]any)
		f := analysis.Finding{ID: id, Rule: str(p["rule"]), Severity: analysis.Severity(str(p["severity"])), Title: str(p["title"]),
			Type: str(p["type"]), DocID: str(p["docId"]), DocName: str(p["docName"])}
		s.emit(ctx, "finding.resolved", string(f.Severity), func() map[string]any { return findingData(f, nil) })
	}
	state.Data["findings"] = stored
	_, _ = s.Store.Update(ctx, model.CollEventState, "findings", state.Data, 0, "system")
}

// eventFromAudit turns audited actions into events.
func (s *Server) eventFromAudit(ctx context.Context, data map[string]any) {
	action, coll, id, name := str(data["action"]), str(data["collection"]), str(data["docId"]), str(data["docName"])
	actor := str(data["actorName"])
	switch coll {
	case model.CollUsers:
		switch {
		case action == "login" && str(data["via"]) == "emergency":
			s.emit(ctx, "security.emergency_signin", "high", func() map[string]any {
				return map[string]any{"account": name, "ip": data["ip"]}
			})
		case action == "login_failed":
			if s.signinBurst(name) {
				s.emit(ctx, "security.signin_failures", "medium", func() map[string]any {
					return map[string]any{"account": name, "ip": data["ip"], "window": "10 minutes", "count": 5}
				})
			}
		case (action == "create" || action == "update") && slices.Contains(strSlice(data["fields"]), "roles"):
			s.emit(ctx, "security.roles_changed", "medium", func() map[string]any {
				return map[string]any{"user": name, "roles": data["roles"], "by": actor}
			})
		}
	case model.CollRoles:
		s.emit(ctx, "security.roles_changed", "medium", func() map[string]any {
			return map[string]any{"role": name, "action": action, "permissions": data["permissions"], "by": actor}
		})
	case model.CollTokens:
		typ := map[string]string{"create": "security.token_created", "revoke": "security.token_revoked"}[action]
		if typ != "" {
			s.emit(ctx, typ, "low", func() map[string]any { return map[string]any{"token": name, "by": actor} })
		}
	case model.CollWebhooks:
		s.emit(ctx, "security.webhook_changed", "low", func() map[string]any {
			return map[string]any{"webhook": name, "action": action, "url": data["url"], "by": actor}
		})
	case model.CollPacks:
		typ := map[string]string{"install": "pack.installed", "remove": "pack.removed"}[action]
		if typ != "" {
			s.emit(ctx, typ, "", func() map[string]any {
				return map[string]any{"pack": map[string]any{"key": id, "name": name}, "records": data["records"], "by": actor}
			})
		}
	default:
		if strings.HasPrefix(coll, "_") || (action != "create" && action != "update" && action != "delete") {
			return
		}
		if _, err := s.Store.Get(ctx, model.CollFactSheetTypes, coll); err != nil {
			return
		}
		s.emit(ctx, "record."+map[string]string{"create": "created", "update": "updated", "delete": "deleted"}[action], "", func() map[string]any {
			d := map[string]any{"record": map[string]any{"type": coll, "id": id, "name": name}, "fields": data["fields"], "by": actor}
			if action != "delete" {
				d["link"] = s.link(coll, id)
				if g, err := s.loadIntentGraph(ctx); err == nil {
					if im, ok := g.impactOf(coll, id, 8); ok {
						d["impact"] = im
					}
				}
			}
			return d
		})
	}
}

// signinBurst counts failed sign-ins to an account and reports the fifth
// within ten minutes, once a window.
func (s *Server) signinBurst(account string) bool {
	h := s.hooks()
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now()
	var keep []time.Time
	for _, t := range h.fails[account] {
		if now.Sub(t) < 10*time.Minute {
			keep = append(keep, t)
		}
	}
	keep = append(keep, now)
	h.fails[account] = keep
	if len(keep) >= 5 && now.Sub(h.warned[account]) > 10*time.Minute {
		h.warned[account] = now
		return true
	}
	return false
}

// webhookRoutes are the routes of this component (see modules.go).
func (s *Server) webhookRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/webhooks", need(auth.PermSettings, s.listWebhooks))
	mux.HandleFunc("POST /api/webhooks", need(auth.PermSettings, s.createWebhook))
	mux.HandleFunc("PUT /api/webhooks/{id}", need(auth.PermSettings, s.updateWebhook))
	mux.HandleFunc("DELETE /api/webhooks/{id}", need(auth.PermSettings, s.deleteWebhook))
	mux.HandleFunc("POST /api/webhooks/{id}/test", need(auth.PermSettings, s.testWebhook))
	mux.HandleFunc("GET /api/webhooks/{id}/deliveries", need(auth.PermSettings, s.listDeliveries))
	mux.HandleFunc("POST /api/webhooks/{id}/deliveries/{delivery}/resend", need(auth.PermSettings, s.resendDelivery))
}
