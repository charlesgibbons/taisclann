package adapters

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// Microsoft Defender for Endpoint, and Microsoft 365's usage reports. Both
// sign in with an Entra ID app registration, like the Entra ID adapter.

func init() {
	adapter.Register(defenderAdapter{})
	adapter.Register(m365Adapter{})
}

func entraFields() []adapter.Field {
	return []adapter.Field{
		{Key: "tenantId", Label: "Tenant ID", Type: "text", Required: true, Group: "Connection", Placeholder: "00000000-0000-0000-0000-000000000000"},
		{Key: "clientId", Label: "Client (application) ID", Type: "text", Required: true, Group: "Connection",
			Help: "An app registration; the Entra ID connection's can be used, with the permissions below added"},
		{Key: "clientSecret", Label: "Client secret", Type: "secret", Required: true, Group: "Connection", Help: "The secret's value, not its ID"},
		{Key: "authorityUrl", Label: "Sign-in endpoint", Type: "url", Default: "https://login.microsoftonline.com", Group: "Advanced", Help: "Change only for national clouds"},
	}
}

func entraGraph(ctx context.Context, cfg adapter.Config, apiURL, scope string) (*graph, error) {
	opt := EntraOptions{TenantID: cfg.String("tenantId"), ClientID: cfg.String("clientId"), ClientSecret: cfg.Secret("clientSecret"),
		AuthorityURL: cfg.StringOr("authorityUrl", "https://login.microsoftonline.com"), GraphURL: apiURL, Scope: scope, HTTP: client(3 * time.Minute)}
	if opt.TenantID == "" || opt.ClientID == "" || opt.ClientSecret == "" {
		return nil, errors.New("tenant ID, client ID and client secret are required")
	}
	g := &graph{opt: opt, hc: opt.HTTP}
	return g, g.authenticate(ctx)
}

func graphErr(api string, err error) error {
	if errors.Is(err, errForbidden) {
		return fmt.Errorf("%s refused %v: check the app's permissions and admin consent", api, strings.TrimPrefix(err.Error(), "forbidden: "))
	}
	return err
}

// ---- Defender for Endpoint ------------------------------------------------

type defenderAdapter struct{}

func (defenderAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "defender", Title: "Microsoft Defender for Endpoint", Category: "Devices", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Servers onboarded to Defender, with the security updates each is missing, and the software found across devices with its known vulnerabilities.",
		Types:       []string{"server", "application"},
		Fields: append(entraFields(),
			adapter.Field{Key: "workstations", Label: "Include workstations", Type: "bool", Default: false, Group: "Scope", Help: "Servers only by default: Taisclann records the estate, not each PC"},
			adapter.Field{Key: "missingUpdates", Label: "Missing security updates", Type: "bool", Default: true, Group: "Scope", Help: "One request per server: slower in large estates"},
			adapter.Field{Key: "software", Label: "Software and its vulnerabilities", Type: "bool", Default: true, Group: "Scope"},
			adapter.Field{Key: "cves", Label: "CVE IDs for each server and product", Type: "bool", Default: true, Group: "Scope",
				Help: "So Taisclann can flag vulnerabilities on CISA's Known Exploited Vulnerabilities list"},
			adapter.Field{Key: "minDevices", Label: "Minimum devices per product", Type: "number", Default: 5, Group: "Scope"},
			adapter.Field{Key: "exclude", Label: "Leave out names containing", Type: "list", Group: "Scope", Default: toAnyList(defaultSoftwareExclude)},
			adapter.Field{Key: "apiUrl", Label: "API URL", Type: "url", Default: "https://api.security.microsoft.com", Group: "Advanced",
				Help: "Or the regional one, such as https://uk.api.security.microsoft.com"},
			adapter.Field{Key: "scope", Label: "Token scope", Type: "text", Default: "https://api.securitycenter.microsoft.com/.default", Group: "Advanced"},
		),
		Permissions: []adapter.Permission{
			{Name: "Machine.Read.All", Detail: "WindowsDefenderATP application permission, with admin consent: reads devices"},
			{Name: "Software.Read.All", Detail: "Reads software inventory and missing security updates"},
			{Name: "Vulnerability.Read.All", Detail: "Reads the vulnerabilities in that software"},
		},
		DocsURL: "https://learn.microsoft.com/defender-endpoint/api/apis-intro",
	}
}

func defenderGraph(ctx context.Context, cfg adapter.Config) (*graph, error) {
	return entraGraph(ctx, cfg, cfg.StringOr("apiUrl", "https://api.security.microsoft.com"), cfg.StringOr("scope", "https://api.securitycenter.microsoft.com/.default"))
}

func (defenderAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
	g, err := defenderGraph(ctx, cfg)
	if err != nil {
		return []adapter.Check{{Name: "Sign in to Entra ID", OK: false, Detail: err.Error()}}
	}
	out := []adapter.Check{{Name: "Sign in to Entra ID", OK: true, Detail: "client credentials accepted"}}
	probe := func(name, path string) {
		err := g.list(ctx, path, 1, func(json.RawMessage) {})
		out = append(out, check(name, graphErr("Defender", err), "readable"))
	}
	probe("Machine.Read.All", "/api/machines?$top=1")
	if cfg.Bool("software") || cfg.Values["software"] == nil {
		probe("Software.Read.All", "/api/Software?$top=1")
	}
	return out
}

func serverPlatform(p string) bool {
	p = strings.ToLower(p)
	return strings.Contains(p, "server") || strings.Contains(p, "linux")
}

func (defenderAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	g, err := defenderGraph(ctx, cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	type machine struct {
		ID, ComputerDNSName, OSPlatform, Version, LastIPAddress, LastSeen, HealthStatus, ExposureLevel, RiskScore string
		OSBuild                                                                                                   any
	}
	workstations, missing := cfg.Bool("workstations"), true
	if v, set := cfg.Values["missingUpdates"]; set {
		missing = v == true
	}
	var items []Item
	types := []string{"server"}
	err = g.list(ctx, "/api/machines", 0, func(raw json.RawMessage) {
		var m machine
		if json.Unmarshal(raw, &m) != nil || m.ComputerDNSName == "" || (!workstations && !serverPlatform(m.OSPlatform)) {
			return
		}
		name := strings.ToLower(strings.SplitN(m.ComputerDNSName, ".", 2)[0])
		data := map[string]any{"name": name, "fqdn": strings.ToLower(m.ComputerDNSName), "os": m.OSPlatform, "osVersion": m.Version,
			"ipAddress": m.LastIPAddress, "defenderHealth": m.HealthStatus, "exposureLevel": m.ExposureLevel}
		if len(m.LastSeen) >= 10 {
			data["lastSeen"] = m.LastSeen[:10]
		}
		items = append(items, Item{Type: "server", Key: "defender:machine:" + m.ID, Data: compact(data),
			Match: []Match{{Field: "name", Value: name}}})
	})
	if err != nil {
		return adapter.Result{}, graphErr("Defender", err)
	}
	if missing {
		for i := range items {
			id := strings.TrimPrefix(items[i].Key, "defender:machine:")
			n, cves := 0, 0
			err := g.list(ctx, "/api/machines/"+url.PathEscape(id)+"/getmissingkbs", 0, func(raw json.RawMessage) {
				var kb struct{ CveAddressed float64 }
				if json.Unmarshal(raw, &kb) == nil {
					n++
					cves += int(kb.CveAddressed)
				}
			})
			if err != nil {
				return adapter.Result{}, graphErr("Defender", err)
			}
			items[i].Data["missingUpdates"] = float64(n)
			items[i].Data["missingUpdateCves"] = float64(cves)
			if n == 0 {
				items[i].Data["patchStatus"] = "Current"
			} else {
				items[i].Data["patchStatus"] = "Behind"
			}
		}
	}
	product := map[string]string{} // software item key: Defender's vendor-_-name
	if cfg.Bool("software") || cfg.Values["software"] == nil {
		types = append(types, "application")
		o := softwareOpts(cfg)
		err := g.list(ctx, "/api/Software", 0, func(raw json.RawMessage) {
			var s struct {
				ID, Name, Vendor              string
				Weaknesses, InstalledMachines float64
				ExposedMachines               float64
				PublicExploit, ActiveAlert    bool
			}
			if json.Unmarshal(raw, &s) != nil || int(s.InstalledMachines) < o.minDevices {
				return
			}
			// Defender names products in lower case with underscores.
			name := strings.ReplaceAll(s.Name, "_", " ")
			if o.excluded(name) {
				return
			}
			title := titleCase(name)
			product["defender:software:"+s.ID] = strings.ToLower(s.Vendor + "-_-" + s.Name)
			items = append(items, Item{Type: "application", Key: "defender:software:" + s.ID,
				Data: map[string]any{"name": title, "vendor": titleCase(strings.ReplaceAll(s.Vendor, "_", " ")),
					"defenderDevices": s.InstalledMachines, "vulnerabilities": s.Weaknesses, "exposedDevices": s.ExposedMachines,
					"publicExploit": yesNo(s.PublicExploit)},
				Match: []Match{{Field: "name", Value: title}}})
		})
		if err != nil {
			return adapter.Result{}, graphErr("Defender", err)
		}
	}
	if v, set := cfg.Values["cves"]; !set || v == true {
		if err := defenderCVEs(ctx, g, items, product); err != nil {
			return adapter.Result{}, graphErr("Defender", err)
		}
	}
	return adapter.Result{Types: types}, emitAll(out, items)
}

// maxCVEs caps the CVE IDs kept on one fact sheet; the newest are kept.
const maxCVEs = 400

// defenderCVEs reads every machine's vulnerabilities and puts the CVE IDs on
// the servers and software already found, as a comma-separated "cves" field.
func defenderCVEs(ctx context.Context, g *graph, items []Item, product map[string]string) error {
	byMachine, byProduct := map[string]map[string]bool{}, map[string]map[string]bool{}
	add := func(m map[string]map[string]bool, k, cve string) {
		if m[k] == nil {
			m[k] = map[string]bool{}
		}
		m[k][cve] = true
	}
	err := g.list(ctx, "/api/vulnerabilities/machinesVulnerabilities?$top=10000", 0, func(raw json.RawMessage) {
		var v struct{ CveID, MachineID, ProductName, ProductVendor string }
		if json.Unmarshal(raw, &v) != nil || !strings.HasPrefix(strings.ToUpper(v.CveID), "CVE-") {
			return
		}
		cve := strings.ToUpper(v.CveID)
		add(byMachine, v.MachineID, cve)
		if v.ProductName != "" {
			add(byProduct, strings.ToLower(v.ProductVendor+"-_-"+v.ProductName), cve)
		}
	})
	if err != nil {
		return err
	}
	for i := range items {
		var set map[string]bool
		switch {
		case strings.HasPrefix(items[i].Key, "defender:machine:"):
			set = byMachine[strings.TrimPrefix(items[i].Key, "defender:machine:")]
		case strings.HasPrefix(items[i].Key, "defender:software:"):
			set = byProduct[product[items[i].Key]]
		}
		if len(set) == 0 {
			continue
		}
		ids := make([]string, 0, len(set))
		for c := range set {
			ids = append(ids, c)
		}
		sortCVEs(ids)
		if len(ids) > maxCVEs {
			ids = ids[:maxCVEs]
		}
		items[i].Data["cves"] = strings.Join(ids, ", ")
	}
	return nil
}

// sortCVEs puts the newest CVE IDs first: by year, then number.
func sortCVEs(ids []string) {
	key := func(c string) (int, int) {
		var y, n int
		_, _ = fmt.Sscanf(c, "CVE-%d-%d", &y, &n)
		return y, n
	}
	sort.Slice(ids, func(i, j int) bool {
		yi, ni := key(ids[i])
		yj, nj := key(ids[j])
		if yi != yj {
			return yi > yj
		}
		return ni > nj
	})
}

func titleCase(s string) string {
	words := strings.Fields(s)
	for i, w := range words {
		if w != "" {
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return strings.Join(words, " ")
}

func yesNo(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}

// ---- Microsoft 365 usage --------------------------------------------------

type m365Adapter struct{}

func (m365Adapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "m365-usage", Title: "Microsoft 365 usage", Category: "Usage", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "How many people actively use Exchange, OneDrive, SharePoint, Teams and Viva Engage, from Microsoft 365's usage reports.",
		Types:       []string{"saas"},
		Fields: append(entraFields(),
			adapter.Field{Key: "period", Label: "Period", Type: "select", Options: []string{"D7", "D30", "D90", "D180"}, Default: "D30", Group: "Scope",
				Help: "Active users over the last 7, 30, 90 or 180 days"},
			adapter.Field{Key: "graphUrl", Label: "Graph endpoint", Type: "url", Default: "https://graph.microsoft.com", Group: "Advanced"},
		),
		Permissions: []adapter.Permission{{Name: "Reports.Read.All", Detail: "Microsoft Graph application permission, with admin consent"}},
		DocsURL:     "https://learn.microsoft.com/graph/api/reportroot-getoffice365servicesusercounts",
	}
}

// The services in the report, and the SaaS each is recorded as.
var m365Services = []struct{ column, key, name string }{
	{"Exchange", "exchange", "Exchange Online"},
	{"OneDrive", "onedrive", "OneDrive for Business"},
	{"SharePoint", "sharepoint", "SharePoint Online"},
	{"Teams", "teams", "Microsoft Teams"},
	{"Yammer", "viva-engage", "Viva Engage"},
	{"Skype For Business", "skype", "Skype for Business Online"},
}

func m365Report(ctx context.Context, g *graph, period string) (map[string]string, error) {
	switch period {
	case "D7", "D30", "D90", "D180":
	default:
		return nil, errors.New("the period must be D7, D30, D90 or D180")
	}
	u := strings.TrimRight(g.opt.GraphURL, "/") + "/v1.0/reports/getOffice365ServicesUserCounts(period='" + period + "')"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+g.token)
	// Graph answers with a redirect to a short-lived, pre-signed download
	// address. Follow it by hand, without the token, wherever it points.
	hc := *g.hc
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	if loc := resp.Header.Get("Location"); resp.StatusCode >= 300 && resp.StatusCode < 400 && loc != "" {
		resp.Body.Close()
		next, err := req.URL.Parse(loc)
		if err != nil || next.Scheme != "https" && next.Scheme != req.URL.Scheme {
			return nil, errors.New("the usage report redirected to an unexpected address")
		}
		dl, err := http.NewRequestWithContext(ctx, http.MethodGet, next.String(), nil)
		if err != nil {
			return nil, err
		}
		if resp, err = g.hc.Do(dl); err != nil {
			return nil, err
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized {
		return nil, fmt.Errorf("%w: reports", errForbidden)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("the usage report returned %s: %s", resp.Status, firstLine(string(b)))
	}
	r := csv.NewReader(io.LimitReader(resp.Body, 1<<20))
	rows, err := r.ReadAll()
	if err != nil || len(rows) < 2 {
		return nil, fmt.Errorf("the usage report was empty or not CSV (%v)", err)
	}
	out := map[string]string{}
	for i, h := range rows[0] {
		if i < len(rows[1]) {
			out[strings.TrimPrefix(strings.TrimSpace(h), "\ufeff")] = strings.TrimSpace(rows[1][i])
		}
	}
	return out, nil
}

func (m365Adapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
	g, err := entraGraph(ctx, cfg, cfg.StringOr("graphUrl", "https://graph.microsoft.com"), "")
	if err != nil {
		return []adapter.Check{{Name: "Sign in to Entra ID", OK: false, Detail: err.Error()}}
	}
	_, err = m365Report(ctx, g, "D7")
	return []adapter.Check{{Name: "Sign in to Entra ID", OK: true, Detail: "client credentials accepted"},
		check("Reports.Read.All", graphErr("Microsoft Graph", err), "the usage report is readable")}
}

func (m365Adapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	g, err := entraGraph(ctx, cfg, cfg.StringOr("graphUrl", "https://graph.microsoft.com"), "")
	if err != nil {
		return adapter.Result{}, err
	}
	period := cfg.StringOr("period", "D30")
	row, err := m365Report(ctx, g, period)
	if err != nil {
		return adapter.Result{}, graphErr("Microsoft Graph", err)
	}
	days, _ := strconv.Atoi(strings.TrimPrefix(period, "D"))
	var items []Item
	for _, s := range m365Services {
		active, err1 := strconv.Atoi(row[s.column+" Active"])
		inactive, err2 := strconv.Atoi(row[s.column+" Inactive"])
		if err1 != nil || err2 != nil || active+inactive == 0 {
			continue // not in this tenant's report, or nobody licensed
		}
		data := map[string]any{"name": s.name, "vendor": "Microsoft", "activeUsers": float64(active), "inactiveUsers": float64(inactive),
			"licensedUsers": float64(active + inactive), "activeUsersPeriodDays": float64(days)}
		if d := row["Report Refresh Date"]; len(d) >= 10 {
			data["usageReportDate"] = d[:10]
		}
		items = append(items, Item{Type: "saas", Key: "m365:" + s.key, Data: data, Match: []Match{{Field: "name", Value: s.name}}})
	}
	return adapter.Result{Types: []string{"saas"}}, emitAll(out, items)
}
