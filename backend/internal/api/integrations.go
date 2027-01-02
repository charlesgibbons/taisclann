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
	"net"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Webhooks: Taisclann calls an address when something happens, so workflow
// tools (n8n, Power Automate), chat, ticketing and security tools can react
// at once. Each delivery is signed with the webhook's own secret, retried
// with backoff when the receiver fails, and kept in a delivery log.

// retryAfter is the wait before each retry; after the last the delivery fails.
var retryAfter = []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute, 2 * time.Hour, 6 * time.Hour}

type webhookState struct {
	once   sync.Once
	kick   chan struct{}
	client *http.Client
	mu     sync.Mutex
	fails  map[string][]time.Time // account -> recent failed sign-ins
	warned map[string]time.Time
	tokens map[string]cachedToken // OAuth tokens for integrations
	// findingsDue asks the loop to look at findings now (an alert came in).
	findingsDue atomic.Bool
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
		s.webhook.tokens = map[string]cachedToken{}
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
	Name string `json:"name"`
	// Kind is webhook (the default), teams, slack, pagerduty, splunk,
	// sentinel, servicenow or jira (senders.go).
	Kind        string            `json:"kind"`
	Settings    map[string]any    `json:"settings"`
	Secrets     map[string]string `json:"secrets"` // write-only; empty keeps what is kept
	URL         string            `json:"url"`
	Enabled     *bool             `json:"enabled"`
	Events      []string          `json:"events"`
	MinSeverity string            `json:"minSeverity"`
	Branch      string            `json:"branch"`
	Detail      string            `json:"detail"`
	Format      string            `json:"format"`
}

func (s *Server) webhookData(ctx context.Context, b webhookBody, cur map[string]any) (map[string]any, error) {
	if strings.TrimSpace(b.Name) == "" {
		return nil, errors.New("give it a name")
	}
	if b.Kind == "" {
		b.Kind = str(cur["kind"])
	}
	kind, ok := kindByName(b.Kind)
	if !ok {
		return nil, fmt.Errorf("unknown kind %q", b.Kind)
	}
	if cur != nil && str(cur["kind"]) != "" && str(cur["kind"]) != kind.Name {
		return nil, errors.New("the kind cannot be changed: add a new integration instead")
	}
	if kind.FixedURL != "" {
		b.URL = kind.FixedURL
	}
	if err := s.checkWebhookURL(b.URL); err != nil {
		return nil, err
	}
	settings, secrets := map[string]any{}, map[string]any{}
	if old, ok := cur["secrets"].(map[string]any); ok {
		for k, v := range old {
			secrets[k] = v
		}
	}
	for _, f := range kind.Fields {
		if f.Type == "secret" {
			if v := strings.TrimSpace(b.Secrets[f.Key]); v != "" {
				secrets[f.Key] = v
			}
			continue
		}
		v := strings.TrimSpace(str(b.Settings[f.Key]))
		if f.Type == "select" && v != "" && !slices.Contains(f.Options, v) {
			return nil, fmt.Errorf("%s is one of %s", f.Label, strings.Join(f.Options, ", "))
		}
		if v != "" {
			settings[f.Key] = v
		}
	}
	for _, f := range kind.Fields {
		shown := f.ShowIf == ""
		if !shown {
			k, want, _ := strings.Cut(f.ShowIf, "=")
			got := str(settings[k])
			if got == "" {
				for _, g := range kind.Fields {
					if g.Key == k {
						got = g.Default
					}
				}
			}
			shown = slices.Contains(strings.Split(want, "|"), got)
		}
		if !shown {
			continue
		}
		have := str(settings[f.Key]) != "" || (f.Type == "secret" && str(secrets[f.Key]) != "")
		if f.Required && !have {
			return nil, fmt.Errorf("give the %s", lowerFirst(f.Label))
		}
	}
	for _, e := range b.Events {
		if e != "*" && !kind.takes(strings.TrimSuffix(e, "*")) && !kind.takes(e) {
			return nil, fmt.Errorf("%s does not take %s events", kind.Label, e)
		}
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
	d["kind"], d["settings"], d["secrets"] = kind.Name, settings, secrets
	return d, nil
}

func webhookView(d store.Doc) map[string]any {
	secret := str(d.Data["secret"])
	hint := ""
	if len(secret) > 10 {
		hint = secret[:10] + "…"
	}
	set := []string{}
	if sec, ok := d.Data["secrets"].(map[string]any); ok {
		for k := range sec {
			set = append(set, k)
		}
	}
	sort.Strings(set)
	kind := str(d.Data["kind"])
	if kind == "" {
		kind = "webhook"
	}
	return map[string]any{"id": d.ID, "name": d.Data["name"], "kind": kind, "settings": d.Data["settings"], "secretsSet": set,
		"url": d.Data["url"], "enabled": d.Data["enabled"], "events": d.Data["events"],
		"minSeverity": d.Data["minSeverity"], "branch": d.Data["branch"], "detail": d.Data["detail"], "format": d.Data["format"],
		"secretHint": hint, "createdAt": d.CreatedAt, "lastDelivery": d.Data["lastDelivery"], "lastStatus": d.Data["lastStatus"],
		"lastPull": d.Data["lastPull"], "source": syncSource(d)}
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
	writeJSON(w, http.StatusOK, map[string]any{"webhooks": out, "events": EventTypes, "kinds": integrationKinds, "allowHttp": s.Cfg.WebhookAllowHTTP})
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
	secret := ""
	if data["kind"] == "webhook" {
		secret = randomToken("whsec_", 32)
		data["secret"] = secret
	}
	d, err := s.Store.Create(r.Context(), model.CollWebhooks, "", data, principal(r).UserID)
	if err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "create", model.CollWebhooks, d.ID, str(data["name"]), nil, map[string]any{"url": data["url"], "events": data["events"]})
	v := webhookView(d)
	if secret != "" {
		v["secret"] = secret // shown once
	}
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
	if r.URL.Query().Get("rotateSecret") == "true" && data["kind"] == "webhook" {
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
	if k, _ := kindByName(str(hook.Data["kind"])); k.sender != nil {
		if t, ok := k.sender.(tester); ok {
			msg, err := t.test(r.Context(), s, hook)
			if err != nil {
				writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
			return
		}
	}
	ev := s.newEvent("webhook.test", map[string]any{"message": "A test from Taisclann's integration settings", "webhook": str(hook.Data["name"])})
	payload := s.payloadFor(hook, ev)
	res := s.deliver(r.Context(), hook, ev, payload, "test")
	s.recordDelivery(r.Context(), hook, ev, payload, res.Code, res.Err)
	writeJSON(w, http.StatusOK, map[string]any{"ok": res.Err == "", "status": res.Code, "error": res.Err})
}

// payloadFor shapes an event for one webhook: its format and detail.
func (s *Server) payloadFor(h store.Doc, ev event) map[string]any {
	data := ev.Data
	webhook := str(h.Data["kind"]) == "" || str(h.Data["kind"]) == "webhook"
	if webhook && str(h.Data["detail"]) == "minimal" {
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
	if webhook && str(h.Data["format"]) == "cloudevents" {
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

type deliveryKey struct{}

// deliver sends one event through its integration's kind.
func (s *Server) deliver(ctx context.Context, hook store.Doc, ev event, payload map[string]any, deliveryID string) sendResult {
	k, ok := kindByName(str(hook.Data["kind"]))
	if !ok {
		return sendResult{Err: "unknown kind of integration"}
	}
	if err := s.checkWebhookURL(str(hook.Data["url"])); err != nil {
		return sendResult{Err: err.Error()}
	}
	return k.sender.send(context.WithValue(ctx, deliveryKey{}, deliveryID), s, hook, ev, payload)
}

// deliverWebhook posts one payload as a signed webhook and returns the
// status code and any error text.
func (s *Server) deliverWebhook(ctx context.Context, hook store.Doc, ev event, payload map[string]any) (int, string) {
	deliveryID, _ := ctx.Value(deliveryKey{}).(string)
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
		res := s.deliver(ctx, hook, eventFrom(payload), payload, d.ID)
		code, errText := res.Code, res.Err
		attempts := int(numOf(d.Data["attempts"])) + 1
		d.Data["attempts"], d.Data["lastCode"], d.Data["lastError"] = float64(attempts), float64(code), errText
		at := time.Now().UTC().Format(time.RFC3339)
		switch {
		case res.Skipped != "":
			d.Data["status"], d.Data["lastError"] = "skipped", res.Skipped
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
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	on := s.ModuleOn("webhooks")
	lastFindings, lastPrune, lastTickets := time.Time{}, time.Time{}, time.Time{}
	for {
		if on {
			s.DeliverDue(ctx)
		}
		// Findings are watched whether or not anything is subscribed: the
		// event log keeps their history.
		if time.Since(lastFindings) > 15*time.Minute || s.hooks().findingsDue.Swap(false) {
			s.CheckFindings(ctx)
			lastFindings = time.Now()
		}
		if on && time.Since(lastTickets) > 5*time.Minute {
			s.SyncTickets(ctx)
			s.SyncCMDB(ctx)
			lastTickets = time.Now()
		}
		if time.Since(lastPrune) > time.Hour {
			s.pruneDeliveries(ctx)
			s.pruneEvents(ctx)
			s.pruneAlerts(ctx)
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

// webhookRoutes are the routes of this component (see modules.go).
func (s *Server) webhookRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/webhooks", need(auth.PermSettings, s.listWebhooks))
	mux.HandleFunc("POST /api/webhooks", need(auth.PermSettings, s.createWebhook))
	mux.HandleFunc("PUT /api/webhooks/{id}", need(auth.PermSettings, s.updateWebhook))
	mux.HandleFunc("DELETE /api/webhooks/{id}", need(auth.PermSettings, s.deleteWebhook))
	mux.HandleFunc("POST /api/webhooks/{id}/test", need(auth.PermSettings, s.testWebhook))
	mux.HandleFunc("POST /api/webhooks/{id}/pull", need(auth.PermSettings, s.pullNow))
	mux.HandleFunc("GET /api/webhooks/{id}/deliveries", need(auth.PermSettings, s.listDeliveries))
	mux.HandleFunc("POST /api/webhooks/{id}/deliveries/{delivery}/resend", need(auth.PermSettings, s.resendDelivery))
	s.alertRoutes(mux)
}

// lowerFirst lowers a label's first letter unless it starts an acronym
// ("HEC token" stays as it is).
func lowerFirst(s string) string {
	if len(s) > 1 && s[1] >= 'A' && s[1] <= 'Z' {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}
