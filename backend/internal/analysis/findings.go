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
	"sort"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/intel"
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

// Hygiene checks the quality and risk signals in the register itself, and,
// where Intel is given, against outside security data (end-of-life dates,
// exploited and published vulnerabilities).
type Hygiene struct {
	Now   func() time.Time
	Intel *intel.Snapshot
}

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

// live reports whether a record is in use: its lifecycle is Active or Phase
// out, or its Active date has passed and no end of life has.
func live(d store.Doc, now time.Time) bool {
	switch str(d.Data["lifecycle"]) {
	case "Active", "Phase out":
		return true
	case "Plan", "Phase in", "End of life":
		return false
	}
	if end, ok := date(d.Data["lifecycleEndOfLife"]); ok && !end.After(now) {
		return false
	}
	a, ok := date(d.Data["lifecycleActive"])
	return ok && !a.After(now)
}

func (h Hygiene) Run(ctx context.Context, s store.Store) ([]Finding, error) {
	now := time.Now().UTC()
	if h.Now != nil {
		now = h.Now()
	}
	all := map[string][]store.Doc{}
	for _, t := range []string{"application", "server", "database", "network_device", "licence", "provider", "saas", "dns_record", "cluster"} {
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
		if strings.HasPrefix(str(d.Data["criticality"]), "C2") && (str(d.Data["businessOwner"]) == "" || str(d.Data["technicalOwner"]) == "") {
			var missing []string
			if str(d.Data["businessOwner"]) == "" {
				missing = append(missing, "business owner")
			}
			if str(d.Data["technicalOwner"]) == "" {
				missing = append(missing, "technical owner")
			}
			add("app-important-no-owner", Medium, "application", d, "Important application without an owner",
				"This C2 application has no "+strings.Join(missing, " and no ")+", so no one answers for it.")
		}
		// A clinical system in use needs an approved clinical safety case
		// (DCB0129 and DCB0160 in the NHS). The field exists where a pack or
		// an administrator adds it.
		if cs, ok := d.Data["clinicalSafetyCase"]; ok && live(d, now) {
			switch str(cs) {
			case "Not started", "":
				add("app-clinical-safety-case", High, "application", d, "Clinical system live without a clinical safety case",
					"This system is in use but its clinical safety case has not been started. DCB0160 requires one before a clinical system goes live.")
			case "In progress":
				add("app-clinical-safety-case", Medium, "application", d, "Clinical safety case not yet approved",
					"This system is in use while its clinical safety case is still in progress.")
			}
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

	h.security(all, now, add)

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

type addFunc func(rule string, sev Severity, typ string, d store.Doc, title, detail string)

// Patch age thresholds for servers, in days.
const (
	patchAgeMedium = 60
	patchAgeHigh   = 120
)

// security raises findings from the security facts that discovery collects
// and, where the feeds are on, from outside security data.
func (h Hygiene) security(all map[string][]store.Doc, now time.Time, add addFunc) {
	day := func(t time.Time) string { return t.Format("2 January 2006") }

	for _, d := range all["server"] {
		if n, ok := num(d.Data["missingUpdates"]); ok && n > 0 {
			cves, _ := num(d.Data["missingUpdateCves"])
			sev := Medium
			if n >= 10 || cves >= 20 {
				sev = High
			}
			detail := fmt.Sprintf("%.0f security updates are missing", n)
			if cves > 0 {
				detail += fmt.Sprintf(", which between them fix %.0f vulnerabilities", cves)
			}
			from := "Defender for Endpoint"
			if m := str(d.Data["updateManager"]); m != "" {
				from = "the probe, from " + updateTool(m)
			}
			add("server-missing-updates", sev, "server", d, "Security updates missing", detail+" ("+from+").")
		}
		if str(d.Data["rebootRequired"]) == "Yes" {
			add("server-restart-needed", Low, "server", d, "Restart needed to finish updating",
				"Updates are installed but the old code stays in use until the server restarts. Plan a restart.")
		}
		if exposed, high := exposedServices(d); len(exposed) > 0 {
			sev := Medium
			if high || str(d.Data["publicIp"]) != "" {
				sev = High
			}
			add("server-exposed-service", sev, "server", d, "Sensitive service listening on every network",
				fmt.Sprintf("%s. Check a firewall limits who can connect, or bind %s to the addresses that need it.",
					strings.Join(exposed, "; "), map[bool]string{true: "them", false: "it"}[len(exposed) > 1]))
		}
		if t, ok := date(d.Data["lastPatched"]); ok {
			age := int(now.Sub(t).Hours() / 24)
			switch {
			case age > patchAgeHigh:
				add("server-patch-age", High, "server", d, fmt.Sprintf("Not patched for over %d days", patchAgeHigh),
					fmt.Sprintf("Last patched on %s, %d days ago.", day(t), age))
			case age > patchAgeMedium:
				add("server-patch-age", Medium, "server", d, fmt.Sprintf("Not patched for over %d days", patchAgeMedium),
					fmt.Sprintf("Last patched on %s, %d days ago.", day(t), age))
			}
		}
	}
	for _, d := range all["database"] {
		if str(d.Data["publiclyAccessible"]) == "Yes" {
			add("db-public", High, "database", d, "Database reachable from the internet",
				"Its cloud settings allow connections from public addresses. Make it private unless that is intended, and if so restrict who can connect.")
		}
	}
	for _, t := range []string{"application", "saas"} {
		for _, d := range all[t] {
			if str(d.Data["publicExploit"]) == "Yes" {
				detail := "Defender for Endpoint reports a publicly available exploit for this software"
				if n, ok := num(d.Data["exposedDevices"]); ok && n > 0 {
					detail += fmt.Sprintf(", on %.0f exposed devices", n)
				}
				add("software-public-exploit", High, t, d, "Software with a public exploit", detail+". Update or remove it.")
			}
		}
	}

	snap := h.Intel
	if snap == nil {
		return
	}
	types := []string{"server", "database", "application", "saas", "network_device", "cluster"}

	// Known exploited vulnerabilities: from the CVE IDs that discovery or
	// people recorded, and those the NVD lists for the item's CPE.
	if len(snap.KEV) > 0 {
		for _, t := range types {
			for _, d := range all[t] {
				ids := intel.CVEsIn(d.Data["cves"])
				if m, ok := cpeMatch(t, d); ok {
					for _, c := range snap.NVD[m] {
						ids = append(ids, c.ID)
					}
				}
				if t == "server" {
					for _, sw := range intel.ParseSoftware(d.Data["software"]) {
						if m, ok := intel.SoftwareMatch(sw); ok {
							for _, c := range snap.NVD[m] {
								ids = append(ids, c.ID)
							}
						}
					}
				}
				var hits []string
				seen := map[string]bool{}
				ransomware, due := false, ""
				for _, id := range ids {
					e, ok := snap.KEV[id]
					if !ok || seen[id] {
						continue
					}
					seen[id] = true
					hits = append(hits, id)
					ransomware = ransomware || e.Ransomware
					if due == "" || e.DueDate < due {
						due = e.DueDate
					}
				}
				if len(hits) == 0 {
					continue
				}
				sort.Strings(hits)
				list := hits
				if len(list) > 5 {
					list = append(list[:5:5], fmt.Sprintf("and %d more", len(hits)-5))
				}
				detail := fmt.Sprintf("%d of its vulnerabilities are on CISA's Known Exploited Vulnerabilities list: %s.", len(hits), strings.Join(list, ", "))
				if ransomware {
					detail += " At least one is known to be used in ransomware campaigns."
				}
				if due != "" {
					detail += " CISA's earliest remediation date for US federal agencies is " + due + "."
				}
				add("known-exploited-vulnerability", High, t, d, "Vulnerability being exploited in the wild", detail)
			}
		}
	}

	// End of life, from endoflife.date, where the register has no date of
	// its own (its own date gives the out-of-support finding instead).
	if len(snap.EOL) > 0 {
		for _, t := range []string{"server", "database", "application", "cluster"} {
			for _, d := range all[t] {
				if str(d.Data["supportEnd"]) != "" || str(d.Data["lifecycleEndOfLife"]) != "" {
					continue
				}
				p, ok := intel.Match(t, d.Data)
				if !ok {
					continue
				}
				c, ok := snap.Lookup(p)
				if !ok {
					continue
				}
				name := p.Display()
				if end, ok := c.EndOfLife(); ok {
					switch {
					case !end.After(now):
						add("eol-ended", High, t, d, name+" is past its end of life",
							fmt.Sprintf("%s stopped getting security updates on %s (endoflife.date). Upgrade or replace it, or record extended support.", name, day(end)))
					case end.Before(now.AddDate(0, 0, 180)):
						add("eol-soon", Medium, t, d, name+" reaches end of life within six months",
							fmt.Sprintf("%s stops getting security updates on %s (endoflife.date). Plan the upgrade.", name, day(end)))
					}
				} else if c.Ended {
					add("eol-ended", High, t, d, name+" is past its end of life",
						name+" no longer gets security updates (endoflife.date). Upgrade or replace it.")
				}
			}
		}
	}

	// Published vulnerabilities for products with a CPE name, from the NVD.
	if len(snap.NVD) > 0 {
		for _, t := range []string{"application", "saas", "database"} {
			for _, d := range all[t] {
				m, ok := cpeMatch(t, d)
				if !ok {
					continue
				}
				cves := snap.NVD[m]
				if len(cves) == 0 {
					continue
				}
				top := cves[0] // sorted by score
				sev := Low
				switch {
				case top.Score >= 9:
					sev = High
				case top.Score >= 7:
					sev = Medium
				}
				add("published-vulnerabilities", sev, t, d, fmt.Sprintf("%d published vulnerabilities in this version", len(cves)),
					fmt.Sprintf("The NVD lists %d vulnerabilities affecting %s. The most severe is %s (CVSS %.1f). Check the supplier's advice and update.", len(cves), m, top.ID, top.Score))
			}
		}
	}

	// Software the probe found installed on servers (not the Linux
	// distribution's own packages, which its security updates cover).
	for _, d := range all["server"] {
		sws := intel.ParseSoftware(d.Data["software"])
		if len(sws) == 0 {
			continue
		}
		var ended, soon []string
		type vuln struct {
			name  string
			count int
			top   intel.CVE
		}
		var vulns []vuln
		seenP, seenM := map[string]bool{}, map[string]bool{}
		for _, sw := range sws {
			if len(snap.EOL) > 0 {
				if p, ok := intel.SoftwareProduct(sw); ok && !seenP[p.Slug+p.Cycle] {
					seenP[p.Slug+p.Cycle] = true
					if c, ok := snap.Lookup(p); ok {
						end, hasDate := c.EndOfLife()
						switch {
						case hasDate && !end.After(now), !hasDate && c.Ended:
							ended = append(ended, p.Display())
						case hasDate && end.Before(now.AddDate(0, 0, 180)):
							soon = append(soon, fmt.Sprintf("%s (%s)", p.Display(), day(end)))
						}
					}
				}
			}
			if m, ok := intel.SoftwareMatch(sw); ok && !seenM[m] {
				seenM[m] = true
				if cves := snap.NVD[m]; len(cves) > 0 {
					vulns = append(vulns, vuln{sw.Name + " " + sw.Version, len(cves), cves[0]})
				}
			}
		}
		if len(ended) > 0 {
			add("software-eol-ended", High, "server", d, "Installed software past its end of life",
				fmt.Sprintf("No longer getting security updates (endoflife.date): %s. Upgrade or remove it.", strings.Join(ended, ", ")))
		}
		if len(soon) > 0 {
			add("software-eol-soon", Medium, "server", d, "Installed software reaching end of life within six months",
				fmt.Sprintf("Security updates stop soon (endoflife.date): %s. Plan the upgrade.", strings.Join(soon, ", ")))
		}
		if len(vulns) > 0 {
			sort.Slice(vulns, func(a, b int) bool { return vulns[a].top.Score > vulns[b].top.Score })
			sev := Low
			switch {
			case vulns[0].top.Score >= 9:
				sev = High
			case vulns[0].top.Score >= 7:
				sev = Medium
			}
			var parts []string
			for i, v := range vulns {
				if i == 5 {
					parts = append(parts, fmt.Sprintf("and %d more", len(vulns)-5))
					break
				}
				parts = append(parts, fmt.Sprintf("%s: %d, worst %s (CVSS %.1f)", v.name, v.count, v.top.ID, v.top.Score))
			}
			add("software-published-vulnerabilities", sev, "server", d, fmt.Sprintf("%d installed programs with published vulnerabilities", len(vulns)),
				"The NVD lists vulnerabilities in these versions. "+strings.Join(parts, "; ")+". Update them.")
		}
	}
}

func updateTool(m string) string {
	switch m {
	case "windows-update":
		return "Windows Update"
	case "softwareupdate":
		return "macOS Software Update"
	}
	return m
}

// Services that should not be reachable from every network. The "high"
// ones answer without a password by default, or give control of the host.
var riskyPorts = map[int]struct {
	name string
	high bool
}{
	21: {"FTP", false}, 23: {"Telnet", true}, 135: {"Windows RPC", false}, 139: {"NetBIOS", false}, 445: {"SMB file sharing", false},
	1433: {"SQL Server", false}, 1521: {"Oracle Database", false}, 2375: {"Docker API without TLS", true}, 2379: {"etcd", true},
	3306: {"MySQL or MariaDB", false}, 3389: {"Remote Desktop", false}, 5432: {"PostgreSQL", false}, 5900: {"VNC", true},
	5984: {"CouchDB", true}, 6379: {"Redis", true}, 9200: {"Elasticsearch", true}, 11211: {"Memcached", true},
	27017: {"MongoDB", true}, 10250: {"Kubernetes kubelet", true}, 8086: {"InfluxDB", false}, 5672: {"RabbitMQ", false},
	9092: {"Kafka", false},
}

// exposedServices reads the probe's listening ports and names the risky
// ones bound to every interface or a routable address.
func exposedServices(d store.Doc) ([]string, bool) {
	text := str(d.Data["listeningPorts"])
	if text == "" {
		return nil, false
	}
	seen := map[int]bool{}
	var out []string
	high := false
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		var port int
		if _, err := fmt.Sscanf(f[0], "%d/tcp", &port); err != nil {
			continue
		}
		addr := strings.Trim(f[1], "[]")
		if strings.HasPrefix(addr, "127.") || addr == "::1" || seen[port] {
			continue
		}
		r, ok := riskyPorts[port]
		if !ok {
			continue
		}
		seen[port] = true
		high = high || r.high
		where := "on every interface"
		if addr != "0.0.0.0" && addr != "::" && addr != "*" {
			where = "on " + addr
		}
		proc := ""
		if len(f) > 2 {
			proc = " (" + strings.Join(f[2:], " ") + ")"
		}
		out = append(out, fmt.Sprintf("%s listens on port %d %s%s", r.name, port, where, proc))
	}
	sort.Strings(out)
	return out, high
}

// cpeMatch is the CPE an item is looked up by in the NVD.
func cpeMatch(typ string, d store.Doc) (string, bool) {
	cpe := str(d.Data["cpe"])
	if cpe == "" {
		return "", false
	}
	v := str(d.Data["version"])
	if typ == "database" {
		v = str(d.Data["engineVersion"])
	}
	return intel.MatchString(cpe, v)
}

// IntelNeeds lists the endoflife.date products and NVD CPE match strings
// the register needs, for a refresh.
func IntelNeeds(ctx context.Context, s store.Store) (products, cpes []string, err error) {
	ps, cs := map[string]bool{}, map[string]bool{}
	for _, t := range []string{"server", "database", "application", "saas", "cluster"} {
		docs, err := store.ListAll(ctx, s, t, store.ListOptions{})
		if err != nil {
			return nil, nil, err
		}
		for _, d := range docs {
			if p, ok := intel.Match(t, d.Data); ok {
				ps[p.Slug] = true
			}
			if m, ok := cpeMatch(t, d); ok {
				cs[m] = true
			}
			if t == "server" {
				for _, sw := range intel.ParseSoftware(d.Data["software"]) {
					if p, ok := intel.SoftwareProduct(sw); ok {
						ps[p.Slug] = true
					}
					if m, ok := intel.SoftwareMatch(sw); ok {
						cs[m] = true
					}
				}
			}
		}
	}
	for p := range ps {
		products = append(products, p)
	}
	for c := range cs {
		cpes = append(cpes, c)
	}
	sort.Strings(products)
	sort.Strings(cpes)
	return products, cpes, nil
}
