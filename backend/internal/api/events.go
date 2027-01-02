package api

// Events: what happens in Taisclann, as one stream. Findings opening and
// closing, records changing, discovery waiting, lifecycles, packs and
// security events are emitted here; integrations.go delivers them to
// webhooks, chat, incident and ticket systems and SIEMs, and history.go keeps
// them for each record's history.

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/analysis"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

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
	{"type": "security.backup_failed", "group": "Security", "help": "A scheduled backup failed or did not open with the backup key"},
	{"type": "security.webhook_changed", "group": "Security", "help": "A webhook was added, changed or deleted"},
	{"type": "alert.received", "group": "Findings", "help": "Another system sent an alert about a record (it becomes a finding)"},
	{"type": "ticket.closed_unresolved", "group": "Findings", "help": "A ticket was closed in ServiceNow or Jira, but its finding remains"},
	{"type": "webhook.test", "group": "Webhooks", "help": "Sent by the Send test button"},
}

var severityRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3}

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
	var data map[string]any
	built := func() map[string]any {
		if data == nil {
			data = build()
		}
		return data
	}
	var ev *event
	if isLogged(typ) {
		e := s.newEvent(typ, built())
		ev = &e
		s.logEvent(ctx, e, severity)
	}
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
		if k, ok := kindByName(str(h.Data["kind"])); !ok || !k.takes(typ) {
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
	if ev == nil {
		e := s.newEvent(typ, built())
		ev = &e
	}
	for _, h := range want {
		if br := str(h.Data["branch"]); br != "" && !eventInBranch(*ev, br) {
			continue
		}
		payload := s.payloadFor(h, *ev)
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

// CheckFindings compares the findings with the last check and emits
// finding.opened, finding.resolved and finding.changed. The first check
// after any webhook exists only records where things stand, so a new
// webhook isn't flooded with every finding the estate already has.
func (s *Server) CheckFindings(ctx context.Context) {
	found, err := s.findingsFor(ctx)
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
	// What opened carries the changes of the last three days to its record
	// and what the record needs, and how often it has opened in 30 days.
	opened := func(f analysis.Finding) map[string]any {
		extra := map[string]any{"timesOpened": float64(s.timesOpened(ctx, f.ID))}
		if graph == nil {
			graph, _ = s.loadIntentGraph(ctx)
		}
		if rc := s.recentChanges(ctx, graph, f.Type, f.DocID); len(rc) > 0 {
			extra["recentChanges"] = rc
		}
		return findingData(f, extra)
	}
	for id, f := range now {
		prev, seen := before[id].(map[string]any)
		switch {
		case !seen:
			s.emit(ctx, "finding.opened", string(f.Severity), func() map[string]any { return opened(f) })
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
