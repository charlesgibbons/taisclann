package api

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Tickets for findings, in ServiceNow or Jira, kept in step both ways:
//
//   - a finding opens: a ticket is raised, with what depends on the record;
//   - its severity changes: a note is added;
//   - it is resolved in Taisclann: the ticket is resolved;
//   - the ticket is closed while the finding remains: Taisclann shows it on
//     the finding and emits ticket.closed_unresolved, so it is not lost.
//
// Each link between a finding and a ticket is kept in _ticket.

func ticketID(integration, finding string) string {
	h := sha256.Sum256([]byte(integration + "\x00" + finding))
	return "tk-" + hex.EncodeToString(h[:12])
}

func (s *Server) ticketFor(ctx context.Context, integration, finding string) (store.Doc, bool) {
	d, err := s.Store.Get(ctx, model.CollTickets, ticketID(integration, finding))
	return d, err == nil
}

func (s *Server) saveTicket(ctx context.Context, d store.Doc, isNew bool) {
	var err error
	if isNew {
		_, err = s.Store.Create(ctx, model.CollTickets, d.ID, d.Data, "system")
	} else {
		_, err = s.Store.Update(ctx, model.CollTickets, d.ID, d.Data, 0, "system")
	}
	if err != nil {
		fmt.Println("saving a ticket link:", err)
	}
}

func ticketText(w eventWords) string {
	var b strings.Builder
	if w.Summary != "" {
		b.WriteString(w.Summary + "\n\n")
	}
	for _, f := range w.Facts {
		b.WriteString(f[0] + ": " + f[1] + "\n")
	}
	if w.Link != "" {
		b.WriteString("\nIn Taisclann: " + w.Link + "\n")
	}
	b.WriteString("\nRaised by Taisclann. It resolves this ticket when the finding no longer applies.")
	return b.String()
}

// ticketWork decides what an event means for a ticket system.
type ticketWork struct {
	open, note, resolve bool
	link                store.Doc
	exists              bool
	findingID           string
}

func (s *Server) ticketWorkFor(ctx context.Context, d store.Doc, ev event, data map[string]any) (ticketWork, string) {
	f := m(data["finding"])
	t := ticketWork{findingID: str(f["id"])}
	if t.findingID == "" {
		return t, "not a finding"
	}
	t.link, t.exists = s.ticketFor(ctx, d.ID, t.findingID)
	state := str(t.link.Data["state"])
	switch ev.Type {
	case "finding.opened":
		t.open = !t.exists || state != "open"
	case "finding.changed":
		t.note, t.open = t.exists && state == "open", !t.exists || state != "open"
	case "finding.resolved":
		t.resolve = t.exists && state == "open"
		if !t.resolve {
			return t, "no open ticket for this finding"
		}
	default:
		return t, "tickets are for findings"
	}
	return t, ""
}

func (s *Server) newTicketLink(d store.Doc, data map[string]any, system, id, number, link string) store.Doc {
	f, rec := m(data["finding"]), m(data["record"])
	now := time.Now().UTC().Format(time.RFC3339)
	return store.Doc{ID: ticketID(d.ID, str(f["id"])), Data: map[string]any{
		"integration": d.ID, "integrationName": str(d.Data["name"]), "system": system, "findingId": str(f["id"]), "rule": str(f["rule"]),
		"title": str(f["title"]), "record": rec, "ticketId": id, "number": number, "url": link, "state": "open", "openedAt": now}}
}

// ---- ServiceNow ---------------------------------------------------------------

type serviceNowSender struct{}

func (serviceNowSender) headers(ctx context.Context, s *Server, d store.Doc) (map[string]string, error) {
	if setting(d, "auth") == "oauth2" {
		tok, err := s.oauthToken(ctx, strings.TrimRight(str(d.Data["url"]), "/")+"/oauth_token.do", setting(d, "clientId"), secret(d, "clientSecret"), "")
		if err != nil {
			return nil, fmt.Errorf("signing in to ServiceNow: %w", err)
		}
		return map[string]string{"Authorization": "Bearer " + tok}, nil
	}
	if setting(d, "username") == "" || secret(d, "password") == "" {
		return nil, errors.New("give the ServiceNow user name and password")
	}
	return map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(setting(d, "username")+":"+secret(d, "password")))}, nil
}

func snURL(d store.Doc, rest string) string {
	return strings.TrimRight(str(d.Data["url"]), "/") + "/api/now/table/" + url.PathEscape(setting(d, "table")) + rest
}

func level(sev string, stake float64) (urgency, impact string) {
	urgency = map[string]string{"high": "1", "medium": "2"}[sev]
	if urgency == "" {
		urgency = "3"
	}
	switch {
	case stake >= 7:
		impact = "1"
	case stake >= 4:
		impact = "2"
	default:
		impact = "3"
	}
	return
}

func (sn serviceNowSender) send(ctx context.Context, s *Server, d store.Doc, ev event, payload map[string]any) sendResult {
	data := m(payload["data"])
	work, skip := s.ticketWorkFor(ctx, d, ev, data)
	if skip != "" {
		return sendResult{Skipped: skip}
	}
	h, err := sn.headers(ctx, s, d)
	if err != nil {
		return sendResult{Err: err.Error()}
	}
	w := wordsFor(ev, data)
	switch {
	case work.open:
		stake, _ := m(data["impact"])["stake"].(float64)
		urg, imp := level(w.Severity, stake)
		title := "[Taisclann] " + strings.TrimPrefix(strings.TrimPrefix(w.Title, "Finding: "), "Changed: ")
		if len(title) > 160 {
			title = title[:159] + "…"
		}
		body := map[string]any{"short_description": title, "description": ticketText(w), "urgency": urg, "impact": imp,
			"correlation_id": "taisclann:" + work.findingID, "correlation_display": "Taisclann"}
		if g := setting(d, "assignmentGroup"); g != "" {
			body["assignment_group"] = g
		}
		if c := setting(d, "callerId"); c != "" {
			body["caller_id"] = c
		}
		var out struct {
			Result struct {
				SysID  string `json:"sys_id"`
				Number string `json:"number"`
			} `json:"result"`
		}
		code, err := s.post(ctx, http.MethodPost, snURL(d, ""), h, body, &out)
		if err != nil {
			return result(code, err)
		}
		link := strings.TrimRight(str(d.Data["url"]), "/") + "/nav_to.do?uri=" + url.QueryEscape(setting(d, "table")+".do?sys_id="+out.Result.SysID)
		s.saveTicket(ctx, s.newTicketLink(d, data, "servicenow", out.Result.SysID, out.Result.Number, link), !work.exists)
		s.noteTicketEvent(ctx, "ticket.created", data, out.Result.Number, link)
		return sendResult{Code: code}
	case work.note:
		code, err := s.post(ctx, http.MethodPatch, snURL(d, "/"+url.PathEscape(str(work.link.Data["ticketId"]))), h,
			map[string]any{"work_notes": w.Title + "\n" + w.Summary}, nil)
		return result(code, err)
	case work.resolve:
		code, err := s.post(ctx, http.MethodPatch, snURL(d, "/"+url.PathEscape(str(work.link.Data["ticketId"]))), h, map[string]any{
			"state": setting(d, "resolveState"), "close_code": setting(d, "closeCode"),
			"close_notes": "Resolved by Taisclann: the finding no longer applies.", "work_notes": "Resolved by Taisclann: the finding no longer applies."}, nil)
		if err == nil {
			work.link.Data["state"], work.link.Data["resolvedAt"] = "resolved", time.Now().UTC().Format(time.RFC3339)
			s.saveTicket(ctx, work.link, false)
		}
		return result(code, err)
	}
	return sendResult{Skipped: "nothing to do"}
}

func (sn serviceNowSender) test(ctx context.Context, s *Server, d store.Doc) (string, error) {
	h, err := sn.headers(ctx, s, d)
	if err != nil {
		return "", err
	}
	if _, err := s.post(ctx, http.MethodGet, snURL(d, "?sysparm_limit=1&sysparm_fields=sys_id"), h, nil, nil); err != nil {
		return "", err
	}
	return "Signed in and read the " + setting(d, "table") + " table. No ticket was raised.", nil
}

// closed reports whether a ticket was closed in ServiceNow.
func (sn serviceNowSender) closed(ctx context.Context, s *Server, d store.Doc, link store.Doc) (bool, string, error) {
	h, err := sn.headers(ctx, s, d)
	if err != nil {
		return false, "", err
	}
	var out struct {
		Result map[string]any `json:"result"`
	}
	if _, err := s.post(ctx, http.MethodGet, snURL(d, "/"+url.PathEscape(str(link.Data["ticketId"]))+"?sysparm_fields=state,active&sysparm_display_value=all"), h, nil, &out); err != nil {
		return false, "", err
	}
	active := str(m(out.Result["active"])["value"])
	state := str(m(out.Result["state"])["display_value"])
	return active == "false", state, nil
}

// ---- Jira ------------------------------------------------------------------------

type jiraSender struct{}

func (jiraSender) headers(d store.Doc) (map[string]string, error) {
	if setting(d, "auth") == "token" {
		if secret(d, "pat") == "" {
			return nil, errors.New("give the personal access token")
		}
		return map[string]string{"Authorization": "Bearer " + secret(d, "pat")}, nil
	}
	if setting(d, "email") == "" || secret(d, "apiToken") == "" {
		return nil, errors.New("give the account's email and API token")
	}
	return map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(setting(d, "email")+":"+secret(d, "apiToken")))}, nil
}

func jiraURL(d store.Doc, rest string) string {
	return strings.TrimRight(str(d.Data["url"]), "/") + "/rest/api/2" + rest
}

func (j jiraSender) send(ctx context.Context, s *Server, d store.Doc, ev event, payload map[string]any) sendResult {
	data := m(payload["data"])
	work, skip := s.ticketWorkFor(ctx, d, ev, data)
	if skip != "" {
		return sendResult{Skipped: skip}
	}
	h, err := j.headers(d)
	if err != nil {
		return sendResult{Err: err.Error()}
	}
	w := wordsFor(ev, data)
	key := str(work.link.Data["number"])
	switch {
	case work.open:
		f := m(data["finding"])
		summary := "[Taisclann] " + strings.TrimPrefix(strings.TrimPrefix(w.Title, "Finding: "), "Changed: ")
		if len(summary) > 250 {
			summary = summary[:249] + "…"
		}
		labels := []string{"taisclann"}
		if r := str(f["rule"]); r != "" {
			labels = append(labels, "taisclann-"+strings.ReplaceAll(r, " ", "-"))
		}
		var out struct{ ID, Key string }
		code, err := s.post(ctx, http.MethodPost, jiraURL(d, "/issue"), h, map[string]any{"fields": map[string]any{
			"project": map[string]any{"key": setting(d, "project")}, "issuetype": map[string]any{"name": setting(d, "issueType")},
			"summary": summary, "description": ticketText(w), "labels": labels}}, &out)
		if err != nil {
			return result(code, err)
		}
		link := strings.TrimRight(str(d.Data["url"]), "/") + "/browse/" + out.Key
		s.saveTicket(ctx, s.newTicketLink(d, data, "jira", out.ID, out.Key, link), !work.exists)
		s.noteTicketEvent(ctx, "ticket.created", data, out.Key, link)
		return sendResult{Code: code}
	case work.note:
		return result(s.post(ctx, http.MethodPost, jiraURL(d, "/issue/"+url.PathEscape(key)+"/comment"), h, map[string]any{"body": w.Title + "\n" + w.Summary}, nil))
	case work.resolve:
		var tr struct {
			Transitions []struct {
				ID string `json:"id"`
				To struct {
					StatusCategory struct {
						Key string `json:"key"`
					} `json:"statusCategory"`
				} `json:"to"`
			} `json:"transitions"`
		}
		if code, err := s.post(ctx, http.MethodGet, jiraURL(d, "/issue/"+url.PathEscape(key)+"/transitions"), h, nil, &tr); err != nil {
			return result(code, err)
		}
		_, _ = s.post(ctx, http.MethodPost, jiraURL(d, "/issue/"+url.PathEscape(key)+"/comment"), h,
			map[string]any{"body": "Resolved by Taisclann: the finding no longer applies."}, nil)
		for _, t := range tr.Transitions {
			if t.To.StatusCategory.Key == "done" {
				code, err := s.post(ctx, http.MethodPost, jiraURL(d, "/issue/"+url.PathEscape(key)+"/transitions"), h,
					map[string]any{"transition": map[string]any{"id": t.ID}}, nil)
				if err == nil {
					work.link.Data["state"], work.link.Data["resolvedAt"] = "resolved", time.Now().UTC().Format(time.RFC3339)
					s.saveTicket(ctx, work.link, false)
				}
				return result(code, err)
			}
		}
		return sendResult{Err: "the issue has no transition to a done status from where it is: commented instead"}
	}
	return sendResult{Skipped: "nothing to do"}
}

func (j jiraSender) test(ctx context.Context, s *Server, d store.Doc) (string, error) {
	h, err := j.headers(d)
	if err != nil {
		return "", err
	}
	var p struct{ Key, Name string }
	if _, err := s.post(ctx, http.MethodGet, jiraURL(d, "/project/"+url.PathEscape(setting(d, "project"))), h, nil, &p); err != nil {
		return "", err
	}
	return "Signed in and found project " + p.Key + " (" + p.Name + "). No issue was raised.", nil
}

func (j jiraSender) closed(ctx context.Context, s *Server, d store.Doc, link store.Doc) (bool, string, error) {
	h, err := j.headers(d)
	if err != nil {
		return false, "", err
	}
	var out struct {
		Fields struct {
			Status struct {
				Name           string `json:"name"`
				StatusCategory struct {
					Key string `json:"key"`
				} `json:"statusCategory"`
			} `json:"status"`
		} `json:"fields"`
	}
	if _, err := s.post(ctx, http.MethodGet, jiraURL(d, "/issue/"+url.PathEscape(str(link.Data["number"]))+"?fields=status"), h, nil, &out); err != nil {
		return false, "", err
	}
	return out.Fields.Status.StatusCategory.Key == "done", out.Fields.Status.Name, nil
}

type closedChecker interface {
	closed(ctx context.Context, s *Server, d store.Doc, link store.Doc) (bool, string, error)
}

// SyncTickets reads back open tickets: one closed in its system while its
// finding remains is marked, and ticket.closed_unresolved emitted.
func (s *Server) SyncTickets(ctx context.Context) {
	links, err := store.ListAll(ctx, s.Store, model.CollTickets, store.ListOptions{Filter: map[string]string{"state": "open"}})
	if err != nil || len(links) == 0 {
		return
	}
	open := s.openFindingIDs(ctx)
	for _, l := range links {
		d, err := s.Store.Get(ctx, model.CollWebhooks, str(l.Data["integration"]))
		if err != nil {
			continue
		}
		k, _ := kindByName(str(d.Data["kind"]))
		cc, ok := k.sender.(closedChecker)
		if !ok {
			continue
		}
		closed, status, err := cc.closed(ctx, s, d, l)
		if err != nil {
			l.Data["syncError"] = err.Error()
			s.saveTicket(ctx, l, false)
			continue
		}
		l.Data["status"], l.Data["syncedAt"] = status, time.Now().UTC().Format(time.RFC3339)
		delete(l.Data, "syncError")
		if closed {
			if slices.Contains(open, str(l.Data["findingId"])) {
				l.Data["state"], l.Data["closedUnresolvedAt"] = "closed_unresolved", time.Now().UTC().Format(time.RFC3339)
				data := map[string]any{"finding": map[string]any{"id": l.Data["findingId"], "rule": l.Data["rule"], "title": l.Data["title"], "severity": "medium"},
					"record": l.Data["record"], "ticket": map[string]any{"system": l.Data["system"], "number": l.Data["number"], "url": l.Data["url"], "status": status}}
				if rec := m(l.Data["record"]); rec != nil {
					data["link"] = s.link(str(rec["type"]), str(rec["id"]))
				}
				s.emit(ctx, "ticket.closed_unresolved", "medium", func() map[string]any { return data })
			} else {
				l.Data["state"] = "resolved"
			}
		}
		s.saveTicket(ctx, l, false)
	}
}

// openFindingIDs are the findings open at the last check.
func (s *Server) openFindingIDs(ctx context.Context) []string {
	st, err := s.Store.Get(ctx, model.CollEventState, "findings")
	if err != nil {
		return nil
	}
	var out []string
	for id := range m(st.Data["findings"]) {
		out = append(out, id)
	}
	return out
}

func (s *Server) noteTicketEvent(ctx context.Context, typ string, data map[string]any, number, link string) {
	d := map[string]any{"finding": data["finding"], "record": data["record"], "ticket": map[string]any{"number": number, "url": link}, "link": data["link"]}
	s.logEvent(ctx, s.newEvent(typ, d), "")
}

// ticketsByFinding lists ticket links for the Findings page.
func (s *Server) ticketsByFinding(ctx context.Context) map[string][]map[string]any {
	links, err := store.ListAll(ctx, s.Store, model.CollTickets, store.ListOptions{})
	out := map[string][]map[string]any{}
	if err != nil {
		return out
	}
	for _, l := range links {
		out[str(l.Data["findingId"])] = append(out[str(l.Data["findingId"])], map[string]any{"system": l.Data["system"], "number": l.Data["number"],
			"url": l.Data["url"], "state": l.Data["state"], "status": l.Data["status"]})
	}
	return out
}
