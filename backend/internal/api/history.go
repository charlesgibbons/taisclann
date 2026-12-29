package api

import (
	"context"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// History: events over time, kept whether or not anything is subscribed to
// them, so Taisclann can correlate as well as describe.
//
//   - Findings opening, closing and changing, alerts, tickets, lifecycle
//     phases and discovery are kept in _event for 180 days (record changes
//     are already in the audit log).
//   - A fact sheet's History tab shows both, newest first.
//   - A finding that opens carries the changes made in the last three days to
//     its record and to what the record needs (a likely cause), and how often
//     it has opened in the last 30 days (a finding that keeps coming back).

// logged are the events kept in the event log.
var logged = []string{"finding.", "alert.", "ticket.", "lifecycle.", "review."}

func isLogged(typ string) bool {
	for _, p := range logged {
		if strings.HasPrefix(typ, p) {
			return true
		}
	}
	return false
}

// logEvent keeps an event in the log, compactly: enough for a timeline.
func (s *Server) logEvent(ctx context.Context, ev event, severity string) {
	data := ev.Data
	rec, f := m(anyJSON(data["record"])), m(anyJSON(data["finding"]))
	entry := map[string]any{"type": ev.Type, "at": ev.Time, "severity": severity}
	if rec != nil {
		entry["recordType"], entry["recordId"], entry["recordName"] = str(rec["type"]), str(rec["id"]), str(rec["name"])
	}
	if f != nil {
		entry["findingId"], entry["rule"], entry["title"] = str(f["id"]), str(f["rule"]), str(f["title"])
		if severity == "" {
			entry["severity"] = str(f["severity"])
		}
	}
	if t := m(anyJSON(data["ticket"])); t != nil {
		entry["ticket"] = t
	}
	for _, k := range []string{"count", "sourceName", "phase", "previousSeverity"} {
		if v, ok := data[k]; ok {
			entry[k] = v
		}
	}
	if a := m(anyJSON(data["alert"])); a != nil {
		entry["alert"] = map[string]any{"source": a["sourceName"], "title": a["title"]}
	}
	if _, err := s.Store.Create(ctx, model.CollEvents, "", entry, "system"); err != nil {
		slog.Error("keeping an event", "err", err)
	}
}

// anyJSON gives plain JSON values for typed ones (an Impact, say).
func anyJSON(v any) any {
	if v == nil {
		return nil
	}
	if _, ok := v.(map[string]any); ok {
		return v
	}
	var out any
	_ = remarshal(v, &out)
	return out
}

// pruneEvents keeps 180 days of the event log.
func (s *Server) pruneEvents(ctx context.Context) {
	docs, err := store.ListAll(ctx, s.Store, model.CollEvents, store.ListOptions{})
	if err != nil {
		return
	}
	cut := time.Now().UTC().Add(-180 * 24 * time.Hour).Format(time.RFC3339)
	for _, d := range docs {
		if str(d.Data["at"]) < cut {
			_ = s.Store.Delete(ctx, model.CollEvents, d.ID)
		}
	}
}

// recentChanges are the changes in the last three days to a record and to
// what it needs, from the audit log: the first place to look for a cause.
func (s *Server) recentChanges(ctx context.Context, g *intentGraph, typ, id string) []map[string]any {
	since := time.Now().UTC().Add(-72 * time.Hour).Format(time.RFC3339)
	keys := []string{nodeKey(typ, id)}
	if g != nil {
		order, _, _ := walk(g.down, nodeKey(typ, id), 3)
		keys = append(keys, order...)
	}
	seen := map[string]bool{}
	var out []map[string]any
	for _, k := range keys {
		if seen[k] {
			continue
		}
		seen[k] = true
		t, i, _ := strings.Cut(k, "|")
		docs, _, err := s.Store.List(ctx, model.CollAudit, store.ListOptions{Filter: map[string]string{"collection": t, "docId": i}, Limit: 20})
		if err != nil {
			continue
		}
		for _, d := range docs {
			if a := str(d.Data["at"]); a >= since && (d.Data["action"] == "update" || d.Data["action"] == "create") {
				out = append(out, map[string]any{"type": t, "id": i, "name": str(d.Data["docName"]), "at": a, "by": str(d.Data["actorName"]),
					"action": d.Data["action"], "fields": d.Data["fields"]})
			}
		}
		if len(out) >= 20 {
			break
		}
	}
	sort.Slice(out, func(a, b int) bool { return str(out[a]["at"]) > str(out[b]["at"]) })
	return out
}

// timesOpened counts how often a finding opened in the last 30 days,
// counting this time.
func (s *Server) timesOpened(ctx context.Context, findingID string) int {
	docs, err := store.ListAll(ctx, s.Store, model.CollEvents, store.ListOptions{Filter: map[string]string{"findingId": findingID, "type": "finding.opened"}})
	if err != nil {
		return 1
	}
	since := time.Now().UTC().Add(-30 * 24 * time.Hour).Format(time.RFC3339)
	n := 1
	for _, d := range docs {
		if str(d.Data["at"]) >= since {
			n++
		}
	}
	return n
}

// findingHistory: how often each finding opened in 30 days, for the
// Findings page.
func (s *Server) findingHistory(ctx context.Context) map[string]int {
	docs, err := store.ListAll(ctx, s.Store, model.CollEvents, store.ListOptions{Filter: map[string]string{"type": "finding.opened"}})
	out := map[string]int{}
	if err != nil {
		return out
	}
	since := time.Now().UTC().Add(-30 * 24 * time.Hour).Format(time.RFC3339)
	for _, d := range docs {
		if str(d.Data["at"]) >= since {
			out[str(d.Data["findingId"])]++
		}
	}
	return out
}

// GET /api/fs/{type}/{id}/history: changes from the audit log and events
// from the event log, newest first.
func (s *Server) factSheetHistory(w http.ResponseWriter, r *http.Request) {
	typ, ok := s.knownType(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	docs, _, err := s.Store.List(r.Context(), model.CollAudit, store.ListOptions{Filter: map[string]string{"collection": typ, "docId": id}, Limit: 200})
	if err != nil {
		storeErr(w, err)
		return
	}
	out := make([]map[string]any, 0, len(docs))
	for _, d := range docs {
		delete(d.Data, "ip") // only auditors see addresses
		d.Data["kind"] = "change"
		out = append(out, d.Data)
	}
	p := principal(r)
	evs, _, err := s.Store.List(r.Context(), model.CollEvents, store.ListOptions{Filter: map[string]string{"recordType": typ, "recordId": id}, Limit: 200})
	if err == nil {
		for _, e := range evs {
			if (strings.HasPrefix(str(e.Data["type"]), "finding.") || strings.HasPrefix(str(e.Data["type"]), "alert.") || strings.HasPrefix(str(e.Data["type"]), "ticket.")) &&
				!p.Perms.Has("findings:read") {
				continue
			}
			e.Data["kind"] = "event"
			out = append(out, e.Data)
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return str(out[a]["at"]) > str(out[b]["at"]) })
	if len(out) > 300 {
		out = out[:300]
	}
	writeJSON(w, http.StatusOK, out)
}
