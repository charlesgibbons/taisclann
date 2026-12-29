package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/analysis"
	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Alerts in: other systems (Splunk, Sentinel, PagerDuty, monitoring) tell
// Taisclann that something is wrong with a server or application. An alert
// is matched to its record by ID, name or IP address and becomes a finding
// there, with what depends on it, until it is resolved or expires.
//
//   - Alert sources (Administration → Integrations): each has its own secret
//     address, because Splunk's webhook alert action and Logic Apps cannot
//     add headers. POST /api/alert-in/{secret}.
//   - Or with an API token (ingest:write): POST /api/alerts.

const alertSourceKinds = "splunk generic"

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

type alertSourceBody struct {
	Name         string `json:"name"`
	Kind         string `json:"kind"`
	Severity     string `json:"severity"`
	ExpiresHours int    `json:"expiresHours"`
	MatchFields  string `json:"matchFields"`
	Enabled      *bool  `json:"enabled"`
}

func (b *alertSourceBody) check() error {
	if strings.TrimSpace(b.Name) == "" {
		return errors.New("give the alert source a name")
	}
	if b.Kind == "" {
		b.Kind = "generic"
	}
	if !strings.Contains(" "+alertSourceKinds+" ", " "+b.Kind+" ") {
		return errors.New("an alert source is splunk or generic")
	}
	if b.Severity == "" {
		b.Severity = "medium"
	}
	if _, ok := severityRank[b.Severity]; !ok {
		return errors.New("severity is info, low, medium or high")
	}
	if b.ExpiresHours <= 0 {
		b.ExpiresHours = 72
	}
	if b.ExpiresHours > 24*90 {
		return errors.New("alerts expire within 90 days")
	}
	if b.MatchFields == "" && b.Kind == "splunk" {
		b.MatchFields = "dest, dest_host, host, nt_host, dest_ip, dvc, src_host, ip"
	}
	return nil
}

func alertSourceView(d store.Doc, base string) map[string]any {
	return map[string]any{"id": d.ID, "name": d.Data["name"], "kind": d.Data["kind"], "severity": d.Data["severity"], "expiresHours": d.Data["expiresHours"],
		"matchFields": d.Data["matchFields"], "enabled": d.Data["enabled"], "hint": d.Data["hint"], "lastAt": d.Data["lastAt"], "received": d.Data["received"],
		"address": base + "/api/alert-in/" + str(d.Data["hint"]) + "…"}
}

func (s *Server) listAlertSources(w http.ResponseWriter, r *http.Request) {
	docs, err := store.ListAll(r.Context(), s.Store, model.CollAlertSources, store.ListOptions{})
	if err != nil {
		storeErr(w, err)
		return
	}
	out := []map[string]any{}
	for _, d := range docs {
		out = append(out, alertSourceView(d, strings.TrimRight(s.Cfg.PublicURL, "/")))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) saveAlertSource(w http.ResponseWriter, r *http.Request) {
	var b alertSourceBody
	if !readJSON(w, r, &b, 0) {
		return
	}
	if err := b.check(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	id := r.PathValue("id")
	data := map[string]any{}
	var cur store.Doc
	if id != "" {
		var err error
		if cur, err = s.Store.Get(r.Context(), model.CollAlertSources, id); err != nil {
			storeErr(w, err)
			return
		}
		data = cur.Data
	}
	enabled := true
	if b.Enabled != nil {
		enabled = *b.Enabled
	}
	data["name"], data["kind"], data["severity"], data["expiresHours"], data["matchFields"], data["enabled"] =
		strings.TrimSpace(b.Name), b.Kind, b.Severity, float64(b.ExpiresHours), b.MatchFields, enabled
	var tok string
	if id == "" || r.URL.Query().Get("rotate") == "true" {
		tok = randomToken("tca_", 32)
		data["tokenHash"], data["hint"] = hashToken(tok), tok[:10]
	}
	var d store.Doc
	var err error
	if id == "" {
		d, err = s.Store.Create(r.Context(), model.CollAlertSources, "", data, principal(r).UserID)
	} else {
		d, err = s.Store.Update(r.Context(), model.CollAlertSources, id, data, 0, principal(r).UserID)
	}
	if err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, map[bool]string{true: "create", false: "update"}[id == ""], model.CollAlertSources, d.ID, str(data["name"]), nil, nil)
	v := alertSourceView(d, strings.TrimRight(s.Cfg.PublicURL, "/"))
	if tok != "" {
		v["address"] = strings.TrimRight(s.Cfg.PublicURL, "/") + "/api/alert-in/" + tok // shown once
		v["secret"] = true
	}
	writeJSON(w, map[bool]int{true: http.StatusCreated, false: http.StatusOK}[id == ""], v)
}

func (s *Server) deleteAlertSource(w http.ResponseWriter, r *http.Request) {
	d, err := s.Store.Get(r.Context(), model.CollAlertSources, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	if err := s.Store.Delete(r.Context(), model.CollAlertSources, d.ID); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "delete", model.CollAlertSources, d.ID, str(d.Data["name"]), nil, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// incoming is one alert, whatever sent it.
type incoming struct {
	Key      string            `json:"key"`
	Title    string            `json:"title"`
	Detail   string            `json:"detail"`
	Severity string            `json:"severity"`
	Status   string            `json:"status"` // open or resolved
	Link     string            `json:"link"`
	Record   map[string]string `json:"record"` // type, id, name, ip
	Source   string            `json:"source"`
	Hours    int               `json:"expiresHours"`
	match    []string
}

var severityWords = map[string]string{"critical": "high", "high": "high", "error": "high", "major": "high", "medium": "medium", "warning": "medium",
	"minor": "low", "low": "low", "info": "info", "informational": "info", "notice": "info"}

// POST /api/alert-in/{secret}: from an alert source.
func (s *Server) alertIn(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("secret")
	sources, err := store.ListAll(r.Context(), s.Store, model.CollAlertSources, store.ListOptions{})
	if err != nil {
		storeErr(w, err)
		return
	}
	var src *store.Doc
	h := hashToken(tok)
	for i := range sources {
		if subtle.ConstantTimeCompare([]byte(str(sources[i].Data["tokenHash"])), []byte(h)) == 1 {
			src = &sources[i]
		}
	}
	if src == nil || src.Data["enabled"] == false {
		time.Sleep(200 * time.Millisecond)
		writeErr(w, http.StatusNotFound, "no such alert source")
		return
	}
	var raw map[string]any
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(&raw); err != nil {
		writeErr(w, http.StatusBadRequest, "send JSON")
		return
	}
	in := incoming{Severity: str(src.Data["severity"]), Hours: int(numOf(src.Data["expiresHours"]))}
	switch str(src.Data["kind"]) {
	case "splunk":
		res := m(raw["result"])
		name := str(raw["search_name"])
		for _, f := range strings.Split(str(src.Data["matchFields"]), ",") {
			if v := strings.TrimSpace(str(res[strings.TrimSpace(f)])); v != "" {
				in.match = append(in.match, v)
			}
		}
		// One alert per search and host, however the host is spelt (Splunk
		// gives a full name in one event and a short one in the next).
		first := ""
		if len(in.match) > 0 {
			first = strings.ToLower(in.match[0])
			if net.ParseIP(first) == nil {
				first, _, _ = strings.Cut(first, ".")
			}
		}
		in.Key, in.Title, in.Link = name+":"+first, name, str(raw["results_link"])
		if sv := severityWords[strings.ToLower(str(res["severity"])+str(res["urgency"]))]; sv != "" {
			in.Severity = sv
		}
		if st := strings.ToLower(str(res["status"])); st == "resolved" || st == "closed" {
			in.Status = "resolved"
		}
		keys := make([]string, 0, len(res))
		for k := range res {
			if !strings.HasPrefix(k, "_") || k == "_raw" {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		var parts []string
		for _, k := range keys {
			v := str(res[k])
			if len(v) > 200 {
				v = v[:200] + "…"
			}
			parts = append(parts, k+"="+v)
			if len(parts) == 12 {
				break
			}
		}
		in.Detail = strings.Join(parts, "; ")
	default:
		b, _ := json.Marshal(raw)
		if err := json.Unmarshal(b, &in); err != nil {
			writeErr(w, http.StatusBadRequest, "an alert is {key, title, detail, severity, status, record: {type, id, name, ip}, link}")
			return
		}
		if in.Hours == 0 {
			in.Hours = int(numOf(src.Data["expiresHours"]))
		}
		if in.Severity == "" {
			in.Severity = str(src.Data["severity"])
		}
	}
	res, err := s.takeAlert(r.Context(), *src, in)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	src.Data["lastAt"], src.Data["received"] = time.Now().UTC().Format(time.RFC3339), numOf(src.Data["received"])+1
	_, _ = s.Store.Update(r.Context(), model.CollAlertSources, src.ID, src.Data, 0, "system")
	writeJSON(w, http.StatusAccepted, res)
}

// POST /api/alerts: with an API token, from scripts and monitoring.
func (s *Server) alertAPI(w http.ResponseWriter, r *http.Request) {
	var in incoming
	if !readJSON(w, r, &in, 1<<20) {
		return
	}
	if in.Source == "" {
		in.Source = principal(r).Name
	}
	src := store.Doc{ID: "api-" + strings.ToLower(strings.Join(strings.Fields(in.Source), "-")), Data: map[string]any{"name": in.Source}}
	if in.Severity == "" {
		in.Severity = "medium"
	}
	if in.Hours == 0 {
		in.Hours = 72
	}
	res, err := s.takeAlert(r.Context(), src, in)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, res)
}

// takeAlert keeps an alert, matched to its record.
func (s *Server) takeAlert(ctx context.Context, src store.Doc, in incoming) (map[string]any, error) {
	in.Key, in.Title = strings.TrimSpace(in.Key), strings.TrimSpace(in.Title)
	resolving := strings.EqualFold(in.Status, "resolved") || strings.EqualFold(in.Status, "closed") || strings.EqualFold(in.Status, "ok")
	if in.Title == "" && (!resolving || in.Key == "") {
		return nil, errors.New("an alert needs a title (or, to resolve one, its key)")
	}
	if in.Key == "" {
		in.Key = in.Title
	}
	sev := severityWords[strings.ToLower(in.Severity)]
	if sev == "" {
		return nil, errors.New("severity is info, low, medium or high (or critical, warning and the like)")
	}
	if in.Hours <= 0 || in.Hours > 24*90 {
		in.Hours = 72
	}
	if in.Record != nil {
		for _, k := range []string{"id", "name", "ip"} {
			if v := strings.TrimSpace(in.Record[k]); v != "" {
				in.match = append(in.match, v)
			}
		}
	}
	g, err := s.loadIntentGraph(ctx)
	if err != nil {
		return nil, err
	}
	node := matchAlertRecord(g, in)
	id := "al-" + hashToken(src.ID + "\x00" + in.Key)[:24]
	now := time.Now().UTC()
	cur, err := s.Store.Get(ctx, model.CollAlerts, id)
	isNew := err != nil
	data := map[string]any{}
	if !isNew {
		data = cur.Data
	}
	if isNew && resolving && in.Title == "" {
		return map[string]any{"id": id, "status": "unknown", "matched": false}, nil // nothing to resolve
	}
	wasOpen := str(data["status"]) == "open"
	status := "open"
	if resolving {
		status = "resolved"
	}
	// A resolution may name only the alert's key: keep what it said before.
	keep := func(k, v string) string {
		if v == "" {
			return str(data[k])
		}
		return v
	}
	data["source"], data["sourceName"], data["key"], data["title"], data["detail"], data["severity"], data["status"], data["link"] =
		src.ID, str(src.Data["name"]), in.Key, keep("title", in.Title), keep("detail", in.Detail), sev, status, keep("link", in.Link)
	data["lastAt"], data["expiresAt"], data["count"] = now.Format(time.RFC3339), now.Add(time.Duration(in.Hours)*time.Hour).Format(time.RFC3339), numOf(data["count"])+1
	if isNew || !wasOpen {
		data["firstAt"] = now.Format(time.RFC3339)
	}
	data["matchedOn"] = strings.Join(in.match, ", ")
	if node != nil {
		data["record"] = map[string]any{"type": node.Type, "id": node.ID, "name": str(node.Data["name"])}
	} else {
		delete(data, "record")
	}
	if isNew {
		_, err = s.Store.Create(ctx, model.CollAlerts, id, data, "system")
	} else {
		_, err = s.Store.Update(ctx, model.CollAlerts, id, data, 0, "system")
	}
	if err != nil {
		return nil, err
	}
	if status == "open" && !wasOpen {
		ev := map[string]any{"alert": map[string]any{"id": id, "sourceName": data["sourceName"], "title": in.Title, "detail": in.Detail, "link": in.Link},
			"finding": map[string]any{"id": "alert:" + id, "rule": "external-alert", "severity": sev, "title": str(data["sourceName"]) + ": " + in.Title, "detail": in.Detail}}
		if node != nil {
			ev["record"] = data["record"]
			ev["link"] = s.link(node.Type, node.ID)
			if im, ok := g.impactOf(node.Type, node.ID, 8); ok {
				ev["impact"] = im
			}
		}
		s.emit(ctx, "alert.received", sev, func() map[string]any { return ev })
	}
	out := map[string]any{"id": id, "status": status, "matched": node != nil}
	if node != nil {
		out["record"] = data["record"]
		// The finding opens (or resolves) at the next turn of the loop,
		// not in 15 minutes.
		if (status == "open") != wasOpen {
			s.hooks().findingsDue.Store(true)
			s.kickWebhooks()
		}
	}
	return out, nil
}

// matchAlertRecord finds the record an alert is about: by ID, then by name
// (or its short host name), then by IP address.
func matchAlertRecord(g *intentGraph, in incoming) *gNode {
	if in.Record != nil && in.Record["type"] != "" && in.Record["id"] != "" {
		if n := g.nodes[nodeKey(in.Record["type"], in.Record["id"])]; n != nil {
			return n
		}
	}
	prefer := map[string]int{"server": 0, "network_device": 1, "database": 2, "application": 3, "saas": 4}
	var best *gNode
	bestRank := 99
	for _, v := range in.match {
		lv := strings.ToLower(strings.TrimSpace(v))
		short, _, _ := strings.Cut(lv, ".")
		for _, n := range g.nodes {
			name := strings.ToLower(str(n.Data["name"]))
			nshort, _, _ := strings.Cut(name, ".")
			ipHit := lv != "" && (lv == strings.ToLower(str(n.Data["ipAddress"])) || lv == strings.ToLower(str(n.Data["managementIp"])))
			if name == lv || (short != "" && nshort == short && !strings.Contains(short, ":")) || ipHit {
				rank, ok := prefer[n.Type]
				if !ok {
					rank = 10
				}
				if rank < bestRank {
					best, bestRank = n, rank
				}
			}
		}
		if best != nil {
			return best
		}
	}
	return best
}

// alertFindings are the open alerts matched to records, as findings.
func (s *Server) alertFindings(ctx context.Context) []analysis.Finding {
	docs, err := store.ListAll(ctx, s.Store, model.CollAlerts, store.ListOptions{Filter: map[string]string{"status": "open"}})
	if err != nil {
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339)
	var out []analysis.Finding
	for _, d := range docs {
		rec := m(d.Data["record"])
		if rec == nil || str(d.Data["expiresAt"]) < now {
			continue
		}
		detail := str(d.Data["detail"])
		if l := str(d.Data["link"]); l != "" {
			detail = strings.TrimSpace(detail + " " + l)
		}
		out = append(out, analysis.Finding{ID: "alert:" + d.ID, Rule: "external-alert", Severity: analysis.Severity(str(d.Data["severity"])),
			Title: str(d.Data["sourceName"]) + ": " + str(d.Data["title"]), Detail: detail, Type: str(rec["type"]), DocID: str(rec["id"]),
			DocName: str(rec["name"]), Analyser: "alerts"})
	}
	return out
}

// GET /api/alerts: recent alerts, matched or not.
func (s *Server) listAlerts(w http.ResponseWriter, r *http.Request) {
	docs, err := store.ListAll(r.Context(), s.Store, model.CollAlerts, store.ListOptions{})
	if err != nil {
		storeErr(w, err)
		return
	}
	sort.Slice(docs, func(i, j int) bool { return str(docs[i].Data["lastAt"]) > str(docs[j].Data["lastAt"]) })
	if len(docs) > 200 {
		docs = docs[:200]
	}
	out := []map[string]any{}
	for _, d := range docs {
		v := map[string]any{"id": d.ID}
		for k, x := range d.Data {
			v[k] = x
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /api/alerts/{id}/resolve
func (s *Server) resolveAlert(w http.ResponseWriter, r *http.Request) {
	d, err := s.Store.Get(r.Context(), model.CollAlerts, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	d.Data["status"], d.Data["resolvedBy"] = "resolved", principal(r).Name
	if _, err := s.Store.Update(r.Context(), model.CollAlerts, d.ID, d.Data, 0, principal(r).UserID); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "resolve", model.CollAlerts, d.ID, str(d.Data["title"]), nil, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// pruneAlerts drops alerts finished more than 30 days ago.
func (s *Server) pruneAlerts(ctx context.Context) {
	docs, err := store.ListAll(ctx, s.Store, model.CollAlerts, store.ListOptions{})
	if err != nil {
		return
	}
	cut := time.Now().UTC().Add(-30 * 24 * time.Hour).Format(time.RFC3339)
	for _, d := range docs {
		finished := str(d.Data["status"]) != "open" || str(d.Data["expiresAt"]) < time.Now().UTC().Format(time.RFC3339)
		if finished && str(d.Data["lastAt"]) < cut {
			_ = s.Store.Delete(ctx, model.CollAlerts, d.ID)
		}
	}
}

// ---- the Splunk asset lookup ------------------------------------------------------

// GET /api/export/splunk-assets.csv: servers, network devices and databases
// as a Splunk Enterprise Security asset lookup, with priority from the
// highest criticality of what depends on each one, so a notable event on a
// server behind a C1 service is ranked critical.
func (s *Server) splunkAssets(w http.ResponseWriter, r *http.Request) {
	g, err := s.loadIntentGraph(r.Context())
	if err != nil {
		storeErr(w, err)
		return
	}
	prio := map[string]string{"C1": "critical", "C2": "high", "C3": "medium", "C4": "low"}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="taisclann_assets.csv"`)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"ip", "mac", "nt_host", "dns", "owner", "priority", "lat", "long", "city", "country", "bunit", "category", "pci_domain",
		"is_expected", "should_timesync", "should_update", "requires_av"})
	keys := make([]string, 0, len(g.nodes))
	for k, n := range g.nodes {
		if n.Type == "server" || n.Type == "network_device" || n.Type == "database" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		n := g.nodes[k]
		name := str(n.Data["name"])
		ip := str(n.Data["ipAddress"])
		if ip == "" {
			ip = str(n.Data["managementIp"])
		}
		short, _, _ := strings.Cut(name, ".")
		dns := ""
		if strings.Contains(name, ".") {
			dns = name
		}
		p, bunit, expected := "unknown", "", "false"
		if im, ok := g.impactOf(n.Type, n.ID, 8); ok {
			if c := strings.ToUpper(im.Criticality); len(c) >= 2 {
				if v := prio[c[:2]]; v != "" {
					p = v
				}
			}
			if len(im.Organisations) > 0 {
				bunit = im.Organisations[0].Name
			}
			if p == "critical" || p == "high" {
				expected = "true"
			}
		}
		cats := []string{"taisclann", n.Type}
		if kind := str(n.Data["kind"]); kind != "" {
			cats = append(cats, strings.ToLower(strings.ReplaceAll(kind, " ", "_")))
		}
		_ = cw.Write([]string{ip, str(n.Data["macAddress"]), short, dns, str(n.Data["technicalOwner"]), p, "", "", str(n.Data["location"]), "",
			bunit, strings.Join(cats, "|"), "", expected, "true", "true", "false"})
	}
	cw.Flush()
}

// alertRoutes are part of the integrations module.
func (s *Server) alertRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/alert-sources", need(auth.PermSettings, s.listAlertSources))
	mux.HandleFunc("POST /api/alert-sources", need(auth.PermSettings, s.saveAlertSource))
	mux.HandleFunc("PUT /api/alert-sources/{id}", need(auth.PermSettings, s.saveAlertSource))
	mux.HandleFunc("DELETE /api/alert-sources/{id}", need(auth.PermSettings, s.deleteAlertSource))
	mux.HandleFunc("POST /api/alert-in/{secret}", s.alertIn)
	mux.HandleFunc("POST /api/alerts", need(auth.PermIngest, s.alertAPI))
	mux.HandleFunc("GET /api/alerts", need(auth.PermFindings, s.listAlerts))
	mux.HandleFunc("POST /api/alerts/{id}/resolve", need(auth.PermSettings, s.resolveAlert))
}
