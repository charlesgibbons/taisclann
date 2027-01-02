package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Kinds of integration. Each takes the same events through the same queue,
// filters and retries (integrations.go); a sender turns an event into what
// its system expects.

// kindField is a setting of an integration, as the web app shows it.
type kindField struct {
	Key      string   `json:"key"`
	Label    string   `json:"label"`
	Type     string   `json:"type"` // text, url, secret, select, textarea
	Required bool     `json:"required,omitempty"`
	Default  string   `json:"default,omitempty"`
	Options  []string `json:"options,omitempty"`
	Help     string   `json:"help,omitempty"`
	ShowIf   string   `json:"showIf,omitempty"`
}

// sendResult is what a sender did with one event.
type sendResult struct {
	Code int
	Err  string
	// Skipped says why an event was not sent (not one this system takes).
	Skipped string
}

type sender interface {
	// send delivers one event.
	send(ctx context.Context, s *Server, d store.Doc, ev event, payload map[string]any) sendResult
}

// tester checks an integration's settings without sending an event (ticket
// systems, where a test would raise a ticket).
type tester interface {
	test(ctx context.Context, s *Server, d store.Doc) (string, error)
}

type integrationKind struct {
	Name  string `json:"name"`
	Label string `json:"label"`
	Group string `json:"group"`
	Help  string `json:"help"`
	// URLLabel names the address; empty when there is a fixed one.
	URLLabel string      `json:"urlLabel,omitempty"`
	URLHelp  string      `json:"urlHelp,omitempty"`
	FixedURL string      `json:"fixedUrl,omitempty"`
	Fields   []kindField `json:"fields"`
	// Events limits the events this kind takes (prefixes); empty for all.
	Events []string `json:"events,omitempty"`
	// Tickets: the kind raises and closes tickets for findings.
	Tickets bool `json:"tickets,omitempty"`
	// Sync: a CMDB kept in step both ways (cmdbsync.go).
	Sync   bool   `json:"sync,omitempty"`
	sender sender `json:"-"`
}

var integrationKinds = []integrationKind{
	{Name: "webhook", Label: "Webhook", Group: "Any system", URLLabel: "Address",
		Help: "Taisclann's own JSON or CloudEvents, signed with a secret. For n8n, Power Automate, Zapier or your own code.", sender: webhookSender{}},
	{Name: "teams", Label: "Microsoft Teams", Group: "Chat", URLLabel: "Workflow address",
		URLHelp: "In Teams: the channel's Workflows > \"Post to a channel when a webhook request is received\", then copy its address",
		Help:    "A card in a channel, with what depends on the record and a link to it.", sender: teamsSender{}},
	{Name: "slack", Label: "Slack", Group: "Chat", URLLabel: "Incoming webhook address", URLHelp: "From a Slack app's Incoming Webhooks, for one channel",
		Help: "A message in a channel, with what depends on the record and a link to it.", sender: slackSender{}},
	{Name: "pagerduty", Label: "PagerDuty", Group: "Incidents", FixedURL: "https://events.pagerduty.com/v2/enqueue",
		Help:   "Raises an alert when a finding opens and resolves it when the finding closes (Events API v2). Security events raise alerts too.",
		Events: []string{"finding.", "security.", "alert.", "ticket.", "webhook.test"},
		Fields: []kindField{{Key: "routingKey", Label: "Integration key (routing key)", Type: "secret", Required: true, Help: "From the service's Events API v2 integration"},
			{Key: "region", Label: "Region", Type: "select", Options: []string{"us", "eu"}, Default: "us"}},
		sender: pagerDutySender{}},
	{Name: "splunk", Label: "Splunk (HTTP Event Collector)", Group: "SIEM", URLLabel: "HEC address", URLHelp: "Such as https://splunk.example.org:8088",
		Help: "Every event, as JSON with sourcetype taisclann:event. Pair it with the asset lookup export and alerts from Splunk.",
		Fields: []kindField{{Key: "token", Label: "HEC token", Type: "secret", Required: true},
			{Key: "index", Label: "Index (if not the token's default)", Type: "text"},
			{Key: "sourcetype", Label: "Source type", Type: "text", Default: "taisclann:event"}},
		sender: splunkSender{}},
	{Name: "sentinel", Label: "Microsoft Sentinel (Logs Ingestion API)", Group: "SIEM", URLLabel: "Data collection endpoint",
		URLHelp: "Such as https://taisclann-abcd.uksouth-1.ingest.monitor.azure.com",
		Help:    "Every event, into a custom table of a Log Analytics workspace through a data collection rule (docs/INTEGRATIONS.md has the table).",
		Fields: []kindField{{Key: "tenantId", Label: "Directory (tenant) ID", Type: "text", Required: true},
			{Key: "clientId", Label: "Application (client) ID", Type: "text", Required: true},
			{Key: "clientSecret", Label: "Client secret", Type: "secret", Required: true, Help: "The app needs Monitoring Metrics Publisher on the data collection rule"},
			{Key: "dcrId", Label: "Data collection rule immutable ID", Type: "text", Required: true, Help: "dcr-…"},
			{Key: "stream", Label: "Stream", Type: "text", Default: "Custom-TaisclannEvents_CL"}},
		sender: sentinelSender{}},
	{Name: "servicenow", Label: "ServiceNow tickets", Group: "Tickets", URLLabel: "Instance address", URLHelp: "Such as https://example.service-now.com",
		Help:    "Raises a ticket when a finding opens, notes changes on it, and resolves it when the finding closes. Tickets closed in ServiceNow while the finding remains are shown in Taisclann.",
		Events:  []string{"finding."},
		Tickets: true,
		Fields: []kindField{{Key: "auth", Label: "Sign-in", Type: "select", Options: []string{"basic", "oauth2"}, Default: "basic"},
			{Key: "username", Label: "User name", Type: "text", ShowIf: "auth=basic", Help: "A service account with the itil role (or rights to the table)"},
			{Key: "password", Label: "Password", Type: "secret", ShowIf: "auth=basic"},
			{Key: "clientId", Label: "Client ID", Type: "text", ShowIf: "auth=oauth2", Help: "An OAuth inbound integration with the client credentials grant"},
			{Key: "clientSecret", Label: "Client secret", Type: "secret", ShowIf: "auth=oauth2"},
			{Key: "table", Label: "Table", Type: "text", Default: "incident"},
			{Key: "assignmentGroup", Label: "Assignment group (name or sys_id)", Type: "text"},
			{Key: "callerId", Label: "Caller (user name or sys_id)", Type: "text"},
			{Key: "resolveState", Label: "State when resolved", Type: "text", Default: "6"},
			{Key: "closeCode", Label: "Resolution code", Type: "text", Default: "Solved (Permanently)"}},
		sender: serviceNowSender{}},
	{Name: "jira", Label: "Jira tickets", Group: "Tickets", URLLabel: "Site address", URLHelp: "Such as https://example.atlassian.net, or your Jira Data Center address",
		Help:    "Raises an issue when a finding opens, comments on changes, and moves it to done when the finding closes. Issues done in Jira while the finding remains are shown in Taisclann.",
		Events:  []string{"finding."},
		Tickets: true,
		Fields: []kindField{{Key: "auth", Label: "Sign-in", Type: "select", Options: []string{"cloud", "token"}, Default: "cloud", Help: "cloud: an account's email and API token. token: a Data Center personal access token"},
			{Key: "email", Label: "Account email", Type: "text", ShowIf: "auth=cloud"},
			{Key: "apiToken", Label: "API token", Type: "secret", ShowIf: "auth=cloud"},
			{Key: "pat", Label: "Personal access token", Type: "secret", ShowIf: "auth=token"},
			{Key: "project", Label: "Project key", Type: "text", Required: true, Help: "Such as OPS"},
			{Key: "issueType", Label: "Issue type", Type: "text", Default: "Task"}},
		sender: jiraSender{}},
	{Name: "servicenow-cmdb", Label: "ServiceNow CMDB (two-way)", Group: "CMDB", URLLabel: "Instance address", URLHelp: "Such as https://example.service-now.com",
		Help:   "Writes changes people make to fact sheets of one type to a CMDB table, and reads the table back into discovery every few hours. Changes discovery makes are not sent back, so nothing loops.",
		Events: []string{"record.created", "record.updated", "webhook.test"}, Sync: true,
		Fields: []kindField{{Key: "auth", Label: "Sign-in", Type: "select", Options: []string{"basic", "oauth2"}, Default: "basic"},
			{Key: "username", Label: "User name", Type: "text", ShowIf: "auth=basic", Help: "A service account that can read and write the table (itil, or a role on it)"},
			{Key: "password", Label: "Password", Type: "secret", ShowIf: "auth=basic"},
			{Key: "clientId", Label: "Client ID", Type: "text", ShowIf: "auth=oauth2", Help: "An OAuth inbound integration with the client credentials grant"},
			{Key: "clientSecret", Label: "Client secret", Type: "secret", ShowIf: "auth=oauth2"},
			{Key: "factSheetType", Label: "Fact sheet type", Type: "text", Default: "application"},
			{Key: "table", Label: "CMDB table", Type: "text", Default: "cmdb_ci_appl"},
			{Key: "filter", Label: "Only records matching (encoded query)", Type: "text", Help: "Such as operational_status=1"},
			{Key: "fieldMap", Label: "Field map", Type: "textarea", Default: "name <-> name\ndescription <-> short_description\nversion <-> version",
				Help: "One line per field: Taisclann field, then <-> (both ways), -> (out only) or <- (in only), then the table's field. Sensitive fields are never sent."},
			{Key: "create", Label: "Create CIs for new fact sheets", Type: "select", Options: []string{"no", "yes"}, Default: "no"},
			{Key: "pullEveryHours", Label: "Read the table every (hours; 0 for never)", Type: "select", Options: []string{"1", "6", "24", "0"}, Default: "6"}},
		sender: cmdbSender{}},
	{Name: "jira-assets", Label: "Jira Service Management Assets (two-way)", Group: "CMDB", URLLabel: "Site address", URLHelp: "Such as https://example.atlassian.net, or your Jira Data Center address",
		Help:   "Writes changes people make to fact sheets of one type to an Assets object type, and reads the objects back into discovery every few hours. Changes discovery makes are not sent back, so nothing loops.",
		Events: []string{"record.created", "record.updated", "webhook.test"}, Sync: true,
		Fields: []kindField{{Key: "auth", Label: "Sign-in", Type: "select", Options: []string{"cloud", "token"}, Default: "cloud", Help: "cloud: an account's email and API token. token: a Data Center personal access token"},
			{Key: "email", Label: "Account email", Type: "text", ShowIf: "auth=cloud"},
			{Key: "apiToken", Label: "API token", Type: "secret", ShowIf: "auth=cloud"},
			{Key: "pat", Label: "Personal access token", Type: "secret", ShowIf: "auth=token"},
			{Key: "workspaceId", Label: "Workspace ID (found for you if empty)", Type: "text", ShowIf: "auth=cloud"},
			{Key: "objectTypeId", Label: "Object type ID", Type: "text", Required: true, Help: "The number in the object type's address in Assets"},
			{Key: "factSheetType", Label: "Fact sheet type", Type: "text", Default: "application"},
			{Key: "filter", Label: "Only objects matching (AQL)", Type: "text", Help: "Such as Status = Live"},
			{Key: "fieldMap", Label: "Field map", Type: "textarea", Default: "name <-> Name\ndescription <-> Description",
				Help: "One line per field: Taisclann field, then <-> (both ways), -> (out only) or <- (in only), then the attribute's name. Sensitive fields are never sent."},
			{Key: "create", Label: "Create objects for new fact sheets", Type: "select", Options: []string{"no", "yes"}, Default: "no"},
			{Key: "pullEveryHours", Label: "Read the objects every (hours; 0 for never)", Type: "select", Options: []string{"1", "6", "24", "0"}, Default: "6"}},
		sender: cmdbSender{}},
}

func kindByName(name string) (integrationKind, bool) {
	if name == "" {
		name = "webhook"
	}
	for _, k := range integrationKinds {
		if k.Name == name {
			return k, true
		}
	}
	return integrationKind{}, false
}

func (k integrationKind) takes(typ string) bool {
	if len(k.Events) == 0 {
		return true
	}
	for _, p := range k.Events {
		if strings.HasPrefix(typ, p) || typ == p {
			return true
		}
	}
	return false
}

// setting reads a setting or its default.
func setting(d store.Doc, key string) string {
	if m, ok := d.Data["settings"].(map[string]any); ok {
		if v := strings.TrimSpace(str(m[key])); v != "" {
			return v
		}
	}
	k, _ := kindByName(str(d.Data["kind"]))
	for _, f := range k.Fields {
		if f.Key == key {
			return f.Default
		}
	}
	return ""
}

func secret(d store.Doc, key string) string {
	if m, ok := d.Data["secrets"].(map[string]any); ok {
		return str(m[key])
	}
	return ""
}

// post sends JSON and reads a JSON answer, through the integrations' client
// (no redirects, no link-local addresses).
func (s *Server) post(ctx context.Context, method, u string, headers map[string]string, body any, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		switch b := body.(type) {
		case []byte:
			rd = bytes.NewReader(b)
		case string:
			rd = strings.NewReader(b)
		default:
			j, _ := json.Marshal(body)
			rd = bytes.NewReader(j)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, err
	}
	if body != nil && headers["Content-Type"] == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Taisclann/"+Version)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := s.hooks().client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		msg := strings.TrimSpace(string(data))
		if len(msg) > 300 {
			msg = msg[:300] + "…"
		}
		return resp.StatusCode, fmt.Errorf("%s answered %d: %s", req.URL.Host, resp.StatusCode, msg)
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return resp.StatusCode, fmt.Errorf("%s gave an answer that is not JSON", req.URL.Host)
		}
	}
	return resp.StatusCode, nil
}

func result(code int, err error) sendResult {
	if err != nil {
		return sendResult{Code: code, Err: err.Error()}
	}
	return sendResult{Code: code}
}

// ---- what an event says, in words ---------------------------------------------

type eventWords struct {
	Title    string
	Summary  string
	Severity string // info, low, medium, high
	Facts    [][2]string
	Link     string
}

func m(v any) map[string]any { x, _ := v.(map[string]any); return x }

func names(v any, max int) string {
	list, _ := v.([]any)
	var out []string
	for _, x := range list {
		if n := str(m(x)["name"]); n != "" {
			out = append(out, n)
		}
	}
	more := ""
	if len(out) > max {
		more = fmt.Sprintf(" and %d more", len(out)-max)
		out = out[:max]
	}
	return strings.Join(out, ", ") + more
}

func wordsFor(ev event, data map[string]any) eventWords {
	rec, f, im := m(data["record"]), m(data["finding"]), m(data["impact"])
	w := eventWords{Link: str(data["link"]), Severity: str(f["severity"])}
	recName := str(rec["name"])
	switch {
	case strings.HasPrefix(ev.Type, "finding."):
		verb := map[string]string{"finding.opened": "Finding", "finding.resolved": "Resolved", "finding.changed": "Changed"}[ev.Type]
		w.Title = fmt.Sprintf("%s: %s on %s", verb, str(f["title"]), recName)
		w.Summary = str(f["detail"])
		if ev.Type == "finding.changed" {
			w.Summary = fmt.Sprintf("Severity is now %s (was %s). %s", str(f["severity"]), str(data["previousSeverity"]), w.Summary)
		}
		if ev.Type == "finding.resolved" {
			w.Summary = "This finding no longer applies."
		}
	case strings.HasPrefix(ev.Type, "record."):
		verb := strings.TrimPrefix(ev.Type, "record.")
		w.Title = fmt.Sprintf("%s %s %s", str(rec["type"]), recName, verb)
		if by := str(data["by"]); by != "" {
			w.Title += " by " + by
		}
		if fl, ok := data["fields"].([]any); ok && len(fl) > 0 {
			parts := make([]string, 0, len(fl))
			for _, x := range fl {
				parts = append(parts, str(x))
			}
			w.Summary = "Changed: " + strings.Join(parts, ", ")
		}
	case ev.Type == "review.waiting":
		w.Title = fmt.Sprintf("Discovery: %v to review from %s", data["count"], str(data["sourceName"]))
	case ev.Type == "lifecycle.changed":
		w.Title = fmt.Sprintf("%s is now in %s", recName, str(data["phase"]))
	case ev.Type == "ticket.closed_unresolved":
		w.Title = fmt.Sprintf("Ticket %s was closed, but %s remains on %s", str(m(data["ticket"])["number"]), str(f["title"]), recName)
		w.Severity = "medium"
	case strings.HasPrefix(ev.Type, "security."):
		w.Title = "Security: " + strings.ReplaceAll(strings.TrimPrefix(ev.Type, "security."), "_", " ")
		w.Severity = "high"
		for _, k := range []string{"account", "user", "role", "token", "webhook", "by", "ip"} {
			if v := str(data[k]); v != "" {
				w.Facts = append(w.Facts, [2]string{strings.ToUpper(k[:1]) + k[1:], v})
			}
		}
	case ev.Type == "webhook.test":
		w.Title, w.Summary, w.Severity = "Test from Taisclann", str(data["message"]), "info"
	default:
		w.Title = ev.Type
	}
	if w.Severity == "" {
		w.Severity = "info"
	}
	if recName != "" {
		w.Facts = append(w.Facts, [2]string{"Record", strings.TrimSpace(str(rec["type"]) + " " + recName)})
	}
	if f != nil {
		w.Facts = append(w.Facts, [2]string{"Severity", str(f["severity"])})
	}
	if im != nil {
		if c := str(im["highestCriticality"]); c != "" {
			w.Facts = append(w.Facts, [2]string{"Highest criticality", c})
		}
		if b, _ := im["specialCategoryData"].(bool); b {
			w.Facts = append(w.Facts, [2]string{"Special category data", "yes"})
		}
		if a := names(im["applications"], 5); a != "" {
			w.Facts = append(w.Facts, [2]string{"Applications", a})
		}
		if o := names(im["organisations"], 4); o != "" {
			w.Facts = append(w.Facts, [2]string{"Organisations", o})
		}
		if st, ok := im["stake"].(float64); ok {
			w.Facts = append(w.Facts, [2]string{"Stake", fmt.Sprintf("%d of 10", int(st))})
		}
	}
	if rc, ok := data["recentChanges"].([]any); ok && len(rc) > 0 {
		w.Facts = append(w.Facts, [2]string{"Changed in the last 3 days", fmt.Sprintf("%d (%s)", len(rc), names(rc, 3))})
	}
	if n, ok := data["timesOpened"].(float64); ok && n > 1 {
		w.Facts = append(w.Facts, [2]string{"Opened before", fmt.Sprintf("%d times in 30 days", int(n)-1)})
	}
	return w
}

// ---- webhook -------------------------------------------------------------------

type webhookSender struct{}

func (webhookSender) send(ctx context.Context, s *Server, d store.Doc, ev event, payload map[string]any) sendResult {
	code, errText := s.deliverWebhook(ctx, d, ev, payload)
	return sendResult{Code: code, Err: errText}
}

// ---- Microsoft Teams -------------------------------------------------------------

type teamsSender struct{}

var teamsColour = map[string]string{"high": "attention", "medium": "warning", "low": "accent", "info": "default"}

func (teamsSender) send(ctx context.Context, s *Server, d store.Doc, ev event, payload map[string]any) sendResult {
	w := wordsFor(ev, m(payload["data"]))
	facts := []any{}
	for _, f := range w.Facts {
		facts = append(facts, map[string]any{"title": f[0], "value": f[1]})
	}
	body := []any{
		map[string]any{"type": "TextBlock", "text": w.Title, "weight": "Bolder", "size": "Medium", "wrap": true, "color": teamsColour[w.Severity]},
	}
	if w.Summary != "" {
		body = append(body, map[string]any{"type": "TextBlock", "text": w.Summary, "wrap": true})
	}
	if len(facts) > 0 {
		body = append(body, map[string]any{"type": "FactSet", "facts": facts})
	}
	card := map[string]any{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": body}
	if w.Link != "" {
		card["actions"] = []any{map[string]any{"type": "Action.OpenUrl", "title": "Open in Taisclann", "url": w.Link}}
	}
	msg := map[string]any{"type": "message", "attachments": []any{map[string]any{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}}}
	return result(s.post(ctx, http.MethodPost, str(d.Data["url"]), nil, msg, nil))
}

// ---- Slack -------------------------------------------------------------------------

type slackSender struct{}

var slackMark = map[string]string{"high": ":red_circle:", "medium": ":large_orange_circle:", "low": ":large_blue_circle:", "info": ":white_circle:"}

func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func (slackSender) send(ctx context.Context, s *Server, d store.Doc, ev event, payload map[string]any) sendResult {
	w := wordsFor(ev, m(payload["data"]))
	blocks := []any{map[string]any{"type": "section", "text": map[string]any{"type": "mrkdwn", "text": slackMark[w.Severity] + " *" + slackEscape(w.Title) + "*"}}}
	if w.Summary != "" {
		blocks = append(blocks, map[string]any{"type": "section", "text": map[string]any{"type": "mrkdwn", "text": slackEscape(w.Summary)}})
	}
	if len(w.Facts) > 0 {
		fields := []any{}
		for i, f := range w.Facts {
			if i == 10 { // Slack allows ten fields
				break
			}
			fields = append(fields, map[string]any{"type": "mrkdwn", "text": "*" + slackEscape(f[0]) + "*\n" + slackEscape(f[1])})
		}
		blocks = append(blocks, map[string]any{"type": "section", "fields": fields})
	}
	if w.Link != "" {
		blocks = append(blocks, map[string]any{"type": "actions", "elements": []any{map[string]any{"type": "button",
			"text": map[string]any{"type": "plain_text", "text": "Open in Taisclann"}, "url": w.Link}}})
	}
	return result(s.post(ctx, http.MethodPost, str(d.Data["url"]), nil, map[string]any{"text": w.Title, "blocks": blocks}, nil))
}

// ---- PagerDuty -----------------------------------------------------------------------

type pagerDutySender struct{}

// pagerDutyEndpoint and entraLogin replace PagerDuty's and Microsoft Entra
// ID's addresses in tests.
var pagerDutyEndpoint, entraLogin string

func pagerDutyURL(d store.Doc) string {
	if pagerDutyEndpoint != "" {
		return pagerDutyEndpoint
	}
	if setting(d, "region") == "eu" {
		return "https://events.eu.pagerduty.com/v2/enqueue"
	}
	return "https://events.pagerduty.com/v2/enqueue"
}

func (pagerDutySender) send(ctx context.Context, s *Server, d store.Doc, ev event, payload map[string]any) sendResult {
	data := m(payload["data"])
	w := wordsFor(ev, data)
	f := m(data["finding"])
	action, dedup := "trigger", "taisclann:"+ev.ID
	if id := str(f["id"]); id != "" {
		dedup = "taisclann:finding:" + id
	}
	switch ev.Type {
	case "finding.resolved":
		action = "resolve"
	case "record.created", "record.updated", "record.deleted", "review.waiting", "pack.installed", "pack.removed", "lifecycle.changed":
		return sendResult{Skipped: "PagerDuty takes findings, alerts and security events only"}
	}
	sev := map[string]string{"high": "error", "medium": "warning", "low": "info", "info": "info"}[w.Severity]
	if st, ok := m(data["impact"])["stake"].(float64); ok && st >= 7 && w.Severity == "high" {
		sev = "critical"
	}
	details := map[string]any{}
	for _, fct := range w.Facts {
		details[fct[0]] = fct[1]
	}
	if w.Summary != "" {
		details["Detail"] = w.Summary
	}
	host := s.Cfg.PublicURL
	if u, err := url.Parse(host); err == nil && u.Host != "" {
		host = u.Host
	}
	body := map[string]any{"routing_key": secret(d, "routingKey"), "event_action": action, "dedup_key": dedup}
	if action == "trigger" {
		summary := w.Title
		if len(summary) > 1000 {
			summary = summary[:1000]
		}
		body["payload"] = map[string]any{"summary": summary, "severity": sev, "source": host, "component": str(m(data["record"])["name"]),
			"class": str(f["rule"]), "group": str(m(data["record"])["type"]), "custom_details": details}
		if w.Link != "" {
			body["links"] = []any{map[string]any{"href": w.Link, "text": "Open in Taisclann"}}
		}
	}
	return result(s.post(ctx, http.MethodPost, pagerDutyURL(d), nil, body, nil))
}

// ---- Splunk HTTP Event Collector -------------------------------------------------------

type splunkSender struct{}

func (splunkSender) send(ctx context.Context, s *Server, d store.Doc, ev event, payload map[string]any) sendResult {
	at, _ := time.Parse(time.RFC3339, ev.Time)
	if at.IsZero() {
		at = time.Now()
	}
	host := s.Cfg.PublicURL
	if u, err := url.Parse(host); err == nil && u.Host != "" {
		host = u.Host
	}
	body := map[string]any{"time": at.Unix(), "host": host, "source": "taisclann", "sourcetype": setting(d, "sourcetype"), "event": payload}
	if idx := setting(d, "index"); idx != "" {
		body["index"] = idx
	}
	u := strings.TrimRight(str(d.Data["url"]), "/")
	if !strings.Contains(u, "/services/collector") {
		u += "/services/collector/event"
	}
	return result(s.post(ctx, http.MethodPost, u, map[string]string{"Authorization": "Splunk " + secret(d, "token")}, body, nil))
}

// ---- Microsoft Sentinel (Azure Monitor Logs Ingestion API) ---------------------------------

type sentinelSender struct{}

func (sentinelSender) send(ctx context.Context, s *Server, d store.Doc, ev event, payload map[string]any) sendResult {
	login := "https://login.microsoftonline.com"
	if entraLogin != "" {
		login = entraLogin
	}
	tok, err := s.oauthToken(ctx, login+"/"+url.PathEscape(setting(d, "tenantId"))+"/oauth2/v2.0/token",
		setting(d, "clientId"), secret(d, "clientSecret"), "https://monitor.azure.com//.default")
	if err != nil {
		return sendResult{Err: "signing in to Microsoft Entra ID: " + err.Error()}
	}
	data := m(payload["data"])
	w := wordsFor(ev, data)
	rec, f, im := m(data["record"]), m(data["finding"]), m(data["impact"])
	raw, _ := json.Marshal(data)
	row := map[string]any{"TimeGenerated": ev.Time, "EventId": ev.ID, "EventType": ev.Type, "Severity": w.Severity, "Title": w.Title, "Summary": w.Summary,
		"RecordType": str(rec["type"]), "RecordId": str(rec["id"]), "RecordName": str(rec["name"]), "FindingRule": str(f["rule"]),
		"HighestCriticality": str(im["highestCriticality"]), "Organisations": names(im["organisations"], 20), "Applications": names(im["applications"], 20),
		"Link": w.Link, "Tenant": s.Cfg.TenantID, "Data": string(raw)}
	if st, ok := im["stake"].(float64); ok {
		row["Stake"] = st
	}
	u := strings.TrimRight(str(d.Data["url"]), "/") + "/dataCollectionRules/" + url.PathEscape(setting(d, "dcrId")) +
		"/streams/" + url.PathEscape(setting(d, "stream")) + "?api-version=2023-01-01"
	return result(s.post(ctx, http.MethodPost, u, map[string]string{"Authorization": "Bearer " + tok}, []any{row}, nil))
}

// oauthToken gets a client-credentials token, kept until shortly before it
// expires.
func (s *Server) oauthToken(ctx context.Context, tokenURL, clientID, clientSecret, scope string) (string, error) {
	if clientID == "" || clientSecret == "" {
		return "", errors.New("give the client ID and secret")
	}
	key := tokenURL + "|" + clientID + "|" + scope
	h := s.hooks()
	h.mu.Lock()
	if t, ok := h.tokens[key]; ok && time.Until(t.exp) > time.Minute {
		h.mu.Unlock()
		return t.token, nil
	}
	h.mu.Unlock()
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {clientSecret}}
	if scope != "" {
		form.Set("scope", scope)
	}
	var out struct {
		AccessToken string  `json:"access_token"`
		ExpiresIn   float64 `json:"expires_in"`
	}
	if _, err := s.post(ctx, http.MethodPost, tokenURL, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, form.Encode(), &out); err != nil {
		return "", err
	}
	if out.AccessToken == "" {
		return "", errors.New("no access token in the answer")
	}
	if out.ExpiresIn == 0 {
		out.ExpiresIn = 3000
	}
	h.mu.Lock()
	h.tokens[key] = cachedToken{token: out.AccessToken, exp: time.Now().Add(time.Duration(out.ExpiresIn) * time.Second)}
	h.mu.Unlock()
	return out.AccessToken, nil
}

type cachedToken struct {
	token string
	exp   time.Time
}
