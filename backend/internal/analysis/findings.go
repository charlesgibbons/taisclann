// Package analysis runs checks over the inventory and reports findings.
//
// The built-in Hygiene analyser checks the register itself (ownership,
// support dates, licence compliance, dangling DNS). Active security scanners
// (vulnerability, TLS, exposure) will implement the same Analyser interface;
// see docs/ROADMAP.md.
package analysis

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

type Severity string

const (
	High   Severity = "high"
	Medium Severity = "medium"
	Low    Severity = "low"
	Info   Severity = "info"
)

type Finding struct {
	ID       string   `json:"id"`
	Rule     string   `json:"rule"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
	Type     string   `json:"type"`
	DocID    string   `json:"docId"`
	DocName  string   `json:"docName"`
	Analyser string   `json:"analyser"`
}

// Analyser is implemented by anything that produces findings.
type Analyser interface {
	Name() string
	Run(ctx context.Context, s store.Store) ([]Finding, error)
}

// Hygiene checks the quality and risk signals in the register itself.
type Hygiene struct{ Now func() time.Time }

func (Hygiene) Name() string { return "hygiene" }

func str(v any) string { s, _ := v.(string); return s }

func num(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case string:
		var f float64
		_, err := fmt.Sscan(t, &f)
		return f, err == nil
	}
	return 0, false
}

func date(v any) (time.Time, bool) {
	s := str(v)
	if s == "" {
		return time.Time{}, false
	}
	t, err := time.Parse("2006-01-02", s)
	return t, err == nil
}

func (h Hygiene) Run(ctx context.Context, s store.Store) ([]Finding, error) {
	now := time.Now().UTC()
	if h.Now != nil {
		now = h.Now()
	}
	all := map[string][]store.Doc{}
	for _, t := range []string{"application", "server", "database", "network_device", "licence", "provider", "saas", "dns_record"} {
		docs, err := store.ListAll(ctx, s, t, store.ListOptions{})
		if err != nil {
			return nil, err
		}
		all[t] = docs
	}
	rels, err := store.ListAll(ctx, s, model.CollRelations, store.ListOptions{})
	if err != nil {
		return nil, err
	}
	related := map[string]bool{}
	hasOrg := map[string]bool{}
	for _, r := range rels {
		related[str(r.Data["from"])] = true
		related[str(r.Data["to"])] = true
		if t := str(r.Data["type"]); (t == "used_by" || t == "owned_by") && str(r.Data["toType"]) == "organisation" {
			hasOrg[str(r.Data["from"])] = true
		}
	}

	var out []Finding
	add := func(rule string, sev Severity, typ string, d store.Doc, title, detail string) {
		out = append(out, Finding{ID: rule + ":" + d.ID, Rule: rule, Severity: sev, Title: title, Detail: detail,
			Type: typ, DocID: d.ID, DocName: str(d.Data["name"]), Analyser: h.Name()})
	}
	critical := func(d store.Doc) bool { return strings.HasPrefix(str(d.Data["criticality"]), "C1") }
	important := func(d store.Doc) bool {
		c := str(d.Data["criticality"])
		return strings.HasPrefix(c, "C1") || strings.HasPrefix(c, "C2")
	}

	for _, d := range all["application"] {
		if critical(d) && (str(d.Data["businessOwner"]) == "" || str(d.Data["technicalOwner"]) == "") {
			add("app-critical-no-owner", High, "application", d, "Business-critical application without an owner",
				"C1 applications need both a business owner and a technical owner.")
		}
		if important(d) {
			if _, ok := num(d.Data["rtoHours"]); !ok {
				add("app-no-rto", Medium, "application", d, "No recovery time objective",
					"C1 and C2 applications should record an RTO and RPO and test them.")
			}
		}
		if str(d.Data["lifecycle"]) == "End of life" && important(d) {
			add("app-eol-critical", High, "application", d, "Important application at end of life",
				"An application marked End of life is still rated C1 or C2.")
		}
		if important(d) && !hasOrg[d.ID] {
			add("app-no-organisation", Low, "application", d, "No organisation recorded",
				"Record which business unit uses or owns this application, so impact and accountability are clear.")
		}
		if !related[d.ID] {
			add("app-no-relations", Info, "application", d, "No dependencies recorded",
				"Record what this application runs on and depends on so its impact can be assessed.")
		}
	}

	supportCheck := func(typ string) {
		for _, d := range all[typ] {
			if end, ok := date(d.Data["supportEnd"]); ok {
				switch {
				case end.Before(now):
					add(typ+"-out-of-support", High, typ, d, "Out of support",
						fmt.Sprintf("Support ended on %s.", end.Format("2 January 2006")))
				case end.Before(now.AddDate(0, 0, 90)):
					add(typ+"-support-ending", Medium, typ, d, "Support ends within 90 days",
						fmt.Sprintf("Support ends on %s.", end.Format("2 January 2006")))
				}
			}
		}
	}
	supportCheck("server")
	supportCheck("network_device")

	ips := map[string]bool{}
	for _, d := range all["server"] {
		if str(d.Data["patchStatus"]) == "Unsupported" {
			add("server-unsupported-os", High, "server", d, "Unsupported operating system",
				"The operating system no longer receives security updates.")
		}
		if ip := strings.TrimSpace(str(d.Data["ipAddress"])); ip != "" {
			ips[ip] = true
		}
	}
	for _, d := range all["network_device"] {
		if ip := strings.TrimSpace(str(d.Data["managementIp"])); ip != "" {
			ips[ip] = true
		}
	}

	for _, d := range all["database"] {
		cls := str(d.Data["dataClassification"])
		if str(d.Data["encryptedAtRest"]) == "No" && (cls == "Confidential" || cls == "Special category") {
			add("db-unencrypted-sensitive", High, "database", d, "Sensitive data not encrypted at rest",
				"The database holds "+strings.ToLower(cls)+" data and is recorded as unencrypted.")
		}
	}

	for _, d := range all["licence"] {
		ent, ok1 := num(d.Data["entitlement"])
		dep, ok2 := num(d.Data["deployed"])
		if ok1 && ok2 && dep > ent {
			add("licence-over-deployed", High, "licence", d, "Licence over-deployed",
				fmt.Sprintf("%.0f deployed against an entitlement of %.0f.", dep, ent))
		}
		if end, ok := date(d.Data["renewalDate"]); ok && end.After(now) && end.Before(now.AddDate(0, 0, 60)) {
			add("licence-renewal-due", Info, "licence", d, "Renewal due within 60 days",
				"Renewal date "+end.Format("2 January 2006")+".")
		}
	}

	for _, d := range all["provider"] {
		if end, ok := date(d.Data["contractEnd"]); ok && end.After(now) && end.Before(now.AddDate(0, 0, 90)) {
			add("contract-ending", Medium, "provider", d, "Contract ends within 90 days",
				"Contract end "+end.Format("2 January 2006")+". Check notice periods and the exit plan.")
		}
	}

	for _, d := range all["saas"] {
		if str(d.Data["sanctioned"]) == "No" {
			add("saas-unsanctioned", Medium, "saas", d, "Unsanctioned SaaS in use",
				"Shadow IT: review the data held and either approve or retire it.")
		}
		if str(d.Data["ssoIntegrated"]) == "No" {
			add("saas-no-sso", Low, "saas", d, "SaaS not behind single sign-on",
				"Accounts are not removed automatically when people leave.")
		}
	}

	for _, d := range all["dns_record"] {
		rt := str(d.Data["recordType"])
		val := strings.TrimSpace(str(d.Data["value"]))
		if (rt == "A" || rt == "AAAA") && val != "" && !ips[val] {
			sev := Low
			if str(d.Data["visibility"]) == "Public" {
				sev = Medium
			}
			add("dns-unknown-target", sev, "dns_record", d, "DNS record points at an unknown address",
				"No server or network device in the register has "+val+". A public record pointing at a released address can be taken over.")
		}
	}

	if recs, err := store.ListAll(ctx, s, model.CollDiscovered, store.ListOptions{Filter: map[string]string{"status": "approved"}}); err == nil {
		for _, r := range recs {
			since, err := time.Parse(time.RFC3339, str(r.Data["missingSince"]))
			if err != nil || now.Sub(since) < 30*24*time.Hour {
				continue
			}
			typ := str(r.Data["type"])
			out = append(out, Finding{ID: "discovery-missing:" + r.ID, Rule: "discovery-missing", Severity: Medium,
				Title:  "No longer seen by discovery",
				Detail: fmt.Sprintf("%s has not reported this since %s. It may have been decommissioned: confirm and update its lifecycle.", str(r.Data["source"]), since.Format("2 January 2006")),
				Type:   typ, DocID: str(r.Data["factSheetId"]), DocName: str(r.Data["name"]), Analyser: h.Name()})
		}
	}

	// Discovery health: failed or suspect runs, missed schedules, offline collectors.
	if srcs, err := store.ListAll(ctx, s, model.CollSources, store.ListOptions{}); err == nil {
		active := map[string]int{} // collector -> enabled connections
		for _, d := range srcs {
			if d.Data["deleted"] == true || d.Data["enabled"] == false {
				continue
			}
			name := str(d.Data["displayName"])
			if name == "" {
				name = d.ID
			}
			if c := str(d.Data["collectorId"]); c != "" {
				active[c]++
			}
			f := Finding{Type: "connection", DocID: d.ID, DocName: name, Analyser: h.Name()}
			switch str(d.Data["lastRunStatus"]) {
			case "failed":
				f.ID, f.Rule, f.Severity, f.Title = "discovery-run-failed:"+d.ID, "discovery-run-failed", High, "Discovery run failed"
				f.Detail = "The last run of " + name + " failed: " + str(d.Data["lastError"])
				out = append(out, f)
			case "suspect":
				f.ID, f.Rule, f.Severity, f.Title = "discovery-run-suspect:"+d.ID, "discovery-run-suspect", Medium, "Discovery run saw far fewer items than before"
				f.Detail = name + " reported far fewer items than its previous run, so nothing was marked as no longer seen. Check the source's permissions and the connection's last run."
				out = append(out, f)
			}
			if sched, err := time.ParseDuration(str(d.Data["schedule"])); err == nil && sched > 0 && str(d.Data["managed"]) == "agent" {
				last, err := time.Parse(time.RFC3339, str(d.Data["lastRunAt"]))
				if err != nil {
					last, _ = time.Parse(time.RFC3339, str(d.Data["createdAt"]))
				}
				if !last.IsZero() && now.Sub(last) > 2*sched+time.Hour {
					f.ID, f.Rule, f.Severity, f.Title = "discovery-overdue:"+d.ID, "discovery-overdue", Medium, "Discovery has missed its schedule"
					f.Detail = fmt.Sprintf("%s should run every %s but last ran %s. Check its collector.", name, sched, last.Format("2 January 2006 15:04"))
					out = append(out, f)
				}
			}
		}
		if colls, err := store.ListAll(ctx, s, model.CollCollectors, store.ListOptions{}); err == nil {
			for _, c := range colls {
				seen, err := time.Parse(time.RFC3339, str(c.Data["lastSeen"]))
				if active[c.ID] == 0 || str(c.Data["status"]) == "disabled" || err != nil || now.Sub(seen) < time.Hour {
					continue
				}
				out = append(out, Finding{ID: "collector-offline:" + c.ID, Rule: "collector-offline", Severity: High,
					Title:  "Collector offline",
					Detail: fmt.Sprintf("%s has not checked in since %s, so %d connection(s) are not running.", str(c.Data["name"]), seen.Format("2 January 2006 15:04"), active[c.ID]),
					Type:   "collector", DocID: c.ID, DocName: str(c.Data["name"]), Analyser: h.Name()})
			}
		}
	}

	order := map[Severity]int{High: 0, Medium: 1, Low: 2, Info: 3}
	slices.SortStableFunc(out, func(a, b Finding) int { return order[a.Severity] - order[b.Severity] })
	return out, nil
}
