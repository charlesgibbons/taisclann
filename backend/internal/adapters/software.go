package adapters

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// Software inventory from device management (Intune, Jamf). Taisclann records
// the IT estate, not each laptop, so what these sources add is the software
// installed across managed devices: one application per product, with the
// versions in use, how many devices have it and the departments of the people
// who use those devices. Software names rarely match the register exactly
// ("Electronic Patient Record Client"), so expect to link some by hand.

func init() {
	adapter.Register(intuneAdapter{})
	adapter.Register(jamfAdapter{})
}

// Installers, runtimes, drivers and updates rather than applications.
var defaultSoftwareExclude = []string{
	"Microsoft Visual C++", "Microsoft .NET", ".NET Runtime", "Desktop Runtime", "ASP.NET Core", "Windows SDK",
	"Update for", "Security Update", "Hotfix", "Driver", "Microsoft Edge Update", "Microsoft Update Health Tools",
	"Teams Machine-Wide Installer", "Intel(R)", "Realtek", "NVIDIA", "AMD Software", "Python Launcher", "Redistributable",
}

type softwareOptions struct {
	minDevices  int
	exclude     []string
	departments bool
	minDept     int
	maxApps     int
}

func softwareFields() []adapter.Field {
	return []adapter.Field{
		{Key: "minDevices", Label: "Minimum devices", Type: "number", Default: 5, Group: "Scope",
			Help: "Software on fewer devices is left out, to keep one-off installs out of the register"},
		{Key: "exclude", Label: "Leave out names containing", Type: "list", Group: "Scope",
			Default: toAnyList(defaultSoftwareExclude), Help: "Runtimes, drivers and updates by default; any case"},
		{Key: "departments", Label: "Departments", Type: "bool", Default: true, Group: "Scope",
			Help: "Link software to the departments of the people whose devices have it"},
		{Key: "minDepartmentDevices", Label: "Minimum devices per department", Type: "number", Default: 3, Group: "Scope"},
		{Key: "maxApps", Label: "At most this many products", Type: "number", Default: 500, Group: "Advanced"},
	}
}

func toAnyList(s []string) []any {
	out := make([]any, len(s))
	for i, x := range s {
		out[i] = x
	}
	return out
}

func softwareOpts(cfg adapter.Config) softwareOptions {
	ex := cfg.List("exclude")
	if _, set := cfg.Values["exclude"]; !set {
		ex = defaultSoftwareExclude
	}
	dept := true
	if _, set := cfg.Values["departments"]; set {
		dept = cfg.Bool("departments")
	}
	return softwareOptions{minDevices: cfg.Int("minDevices", 5), exclude: ex, departments: dept,
		minDept: cfg.Int("minDepartmentDevices", 3), maxApps: cfg.Int("maxApps", 500)}
}

func (o softwareOptions) excluded(name string) bool {
	n := strings.ToLower(name)
	for _, x := range o.exclude {
		if x = strings.ToLower(strings.TrimSpace(x)); x != "" && strings.Contains(n, x) {
			return true
		}
	}
	return false
}

type swProduct struct {
	name, vendor string
	versions     map[string]int             // version -> devices
	devices      map[string]bool            // device IDs, when known
	count        int                        // devices, when IDs are not known
	depts        map[string]map[string]bool // department -> devices
}

// Each source writes its own fields, so Intune and Jamf counts of the same
// product are not mistaken for a disagreement to review.
type inventoryFields struct{ devices, versions, departments string }

type softwareInventory struct {
	source   string
	fields   inventoryFields
	products map[string]*swProduct
}

func newInventory(source string, f inventoryFields) *softwareInventory {
	return &softwareInventory{source: source, fields: f, products: map[string]*swProduct{}}
}

var spaces = regexp.MustCompile(`\s+`)

func productKey(name string) string {
	return strings.ToLower(spaces.ReplaceAllString(strings.TrimSpace(name), " "))
}

func (inv *softwareInventory) product(name, vendor string) *swProduct {
	k := productKey(name)
	p := inv.products[k]
	if p == nil {
		p = &swProduct{name: strings.TrimSpace(name), vendor: strings.TrimSpace(vendor), versions: map[string]int{},
			devices: map[string]bool{}, depts: map[string]map[string]bool{}}
		inv.products[k] = p
	}
	if p.vendor == "" {
		p.vendor = strings.TrimSpace(vendor)
	}
	return p
}

// addDevice records one device with one version of a product.
func (inv *softwareInventory) addDevice(name, vendor, version, device, dept string) {
	p := inv.product(name, vendor)
	if !p.devices[device] {
		p.devices[device] = true
		p.versions[strings.TrimSpace(version)]++
	}
	if dept = strings.TrimSpace(dept); dept != "" {
		if p.depts[dept] == nil {
			p.depts[dept] = map[string]bool{}
		}
		p.depts[dept][device] = true
	}
}

func (p *swProduct) deviceCount() int { return max(len(p.devices), p.count) }

// items turns the inventory into applications and the departments that use them.
func (inv *softwareInventory) items(o softwareOptions) []Item {
	keys := make([]string, 0, len(inv.products))
	for k, p := range inv.products {
		if p.deviceCount() >= o.minDevices && !o.excluded(p.name) {
			keys = append(keys, k)
		}
	}
	// The most widely installed first, so maxApps keeps what matters.
	sort.Slice(keys, func(i, j int) bool {
		a, b := inv.products[keys[i]], inv.products[keys[j]]
		if a.deviceCount() != b.deviceCount() {
			return a.deviceCount() > b.deviceCount()
		}
		return keys[i] < keys[j]
	})
	if o.maxApps > 0 && len(keys) > o.maxApps {
		keys = keys[:o.maxApps]
	}
	var out []Item
	depts := map[string]string{}
	for _, k := range keys {
		p := inv.products[k]
		type vc struct {
			v string
			n int
		}
		var vs []vc
		for v, n := range p.versions {
			if v != "" {
				vs = append(vs, vc{v, n})
			}
		}
		sort.Slice(vs, func(i, j int) bool {
			if vs[i].n != vs[j].n {
				return vs[i].n > vs[j].n
			}
			return vs[i].v > vs[j].v
		})
		parts := make([]string, 0, len(vs))
		for _, x := range vs {
			parts = append(parts, fmt.Sprintf("%s (%d)", x.v, x.n))
		}
		// The installed versions, not the product's version: that stays
		// for people (or a CMDB) to record.
		data := map[string]any{"name": p.name, "vendor": p.vendor, inv.fields.devices: float64(p.deviceCount())}
		if len(vs) > 0 {
			data[inv.fields.versions] = strings.Join(parts, ", ")
		}
		it := Item{Type: "application", Key: inv.source + ":software:" + k, Data: compact(data),
			Match: []Match{{Field: "name", Value: p.name}}}
		if o.departments {
			counts := map[string]any{}
			var names []string
			for d, devs := range p.depts {
				if len(devs) >= o.minDept {
					counts[d] = float64(len(devs))
					names = append(names, d)
				}
			}
			sort.Strings(names)
			if len(names) > 0 {
				it.Data[inv.fields.departments] = counts
			}
			for _, d := range names {
				k := inv.source + ":department:" + strings.ToLower(d)
				it.Relations = append(it.Relations, Relation{Type: "used_by", ToType: "organisation", ToKey: k})
				depts[k] = d
			}
		}
		out = append(out, it)
	}
	dk := make([]string, 0, len(depts))
	for k := range depts {
		dk = append(dk, k)
	}
	sort.Strings(dk)
	for _, k := range dk {
		out = append(out, Item{Type: "organisation", Key: k, Data: map[string]any{"name": depts[k], "kind": "Business unit"},
			Match: []Match{{Field: "name", Value: depts[k]}}})
	}
	return out
}

func softwareTypes(o softwareOptions) []string {
	if o.departments {
		return []string{"application", "organisation"}
	}
	return []string{"application"}
}

// ---- Microsoft Intune ----------------------------------------------------

type intuneAdapter struct{}

func (intuneAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "intune", Title: "Microsoft Intune", Category: "Devices", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Software installed on managed devices: versions in use, how many devices have it, and which departments use it.",
		Types:       []string{"application", "organisation"},
		Fields: append([]adapter.Field{
			{Key: "tenantId", Label: "Tenant ID", Type: "text", Required: true, Group: "Connection", Placeholder: "00000000-0000-0000-0000-000000000000"},
			{Key: "clientId", Label: "Client (application) ID", Type: "text", Required: true, Group: "Connection",
				Help: "The Entra ID connection's app registration can be used, with the permissions below added"},
			{Key: "clientSecret", Label: "Client secret", Type: "secret", Required: true, Group: "Connection", Help: "The secret's value, not its ID"},
		}, append(softwareFields(),
			adapter.Field{Key: "authorityUrl", Label: "Sign-in endpoint", Type: "url", Default: "https://login.microsoftonline.com", Group: "Advanced", Help: "Change only for national clouds"},
			adapter.Field{Key: "graphUrl", Label: "Graph endpoint", Type: "url", Default: "https://graph.microsoft.com", Group: "Advanced"},
		)...),
		Permissions: []adapter.Permission{
			{Name: "DeviceManagementManagedDevices.Read.All", Detail: "Microsoft Graph application permission, with admin consent: reads detected software and which devices have it"},
			{Name: "User.Read.All", Detail: "Reads the departments of devices' users (only with Departments on)"},
		},
		Setup: []adapter.Script{{Title: "Add the permissions to an app registration (Azure CLI)", Language: "sh", Body: intuneSetup}},
	}
}

const intuneSetup = `# Run where the Azure CLI is signed in as an administrator who can grant
# admin consent. APP_ID is the app registration's client ID.
APP_ID=<client id>
GRAPH=00000003-0000-0000-c000-000000000000
for P in DeviceManagementManagedDevices.Read.All User.Read.All; do
  ROLE=$(az ad sp show --id $GRAPH --query "appRoles[?value=='$P'].id" -o tsv)
  az ad app permission add --id $APP_ID --api $GRAPH --api-permissions $ROLE=Role
done
az ad app permission admin-consent --id $APP_ID`

func intuneGraph(ctx context.Context, cfg adapter.Config) (*graph, error) {
	opt := EntraOptions{TenantID: cfg.String("tenantId"), ClientID: cfg.String("clientId"), ClientSecret: cfg.Secret("clientSecret"),
		AuthorityURL: cfg.StringOr("authorityUrl", "https://login.microsoftonline.com"), GraphURL: cfg.StringOr("graphUrl", "https://graph.microsoft.com"),
		HTTP: client(2 * time.Minute)}
	if opt.TenantID == "" || opt.ClientID == "" || opt.ClientSecret == "" {
		return nil, errors.New("tenant ID, client ID and client secret are required")
	}
	g := &graph{opt: opt, hc: opt.HTTP}
	return g, g.authenticate(ctx)
}

func (intuneAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
	g, err := intuneGraph(ctx, cfg)
	if err != nil {
		return []adapter.Check{{Name: "Sign in to Entra ID", OK: false, Detail: err.Error()}}
	}
	out := []adapter.Check{{Name: "Sign in to Entra ID", OK: true, Detail: "client credentials accepted"}}
	probe := func(name, path string) {
		err := g.list(ctx, path, 1, func(json.RawMessage) {})
		if errors.Is(err, errForbidden) {
			err = errors.New("refused: grant this permission and admin consent")
		}
		out = append(out, check(name, err, "readable"))
	}
	probe("DeviceManagementManagedDevices.Read.All", "/v1.0/deviceManagement/detectedApps?$select=id&$top=1")
	if softwareOpts(cfg).departments {
		probe("User.Read.All", "/v1.0/users?$select=id&$top=1")
	}
	return out
}

func (intuneAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	o := softwareOpts(cfg)
	g, err := intuneGraph(ctx, cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	type detected struct {
		ID          string  `json:"id"`
		DisplayName string  `json:"displayName"`
		Version     string  `json:"version"`
		Publisher   string  `json:"publisher"`
		DeviceCount float64 `json:"deviceCount"`
	}
	var apps []detected
	err = g.list(ctx, "/v1.0/deviceManagement/detectedApps?$select=id,displayName,version,publisher,deviceCount&$top=999", 0, func(raw json.RawMessage) {
		var d detected
		if json.Unmarshal(raw, &d) == nil && strings.TrimSpace(d.DisplayName) != "" {
			apps = append(apps, d)
		}
	})
	if err != nil {
		return adapter.Result{}, intuneErr(err)
	}
	// Totals per product, from the per-version counts, decide what is kept.
	totals := map[string]int{}
	for _, a := range apps {
		totals[productKey(a.DisplayName)] += int(a.DeviceCount)
	}
	inv := newInventory("intune", inventoryFields{"installedDevices", "installedVersions", "departmentDevices"})
	keep := func(name string) bool { return totals[productKey(name)] >= o.minDevices && !o.excluded(name) }
	var dept map[string]string
	if o.departments {
		dept = map[string]string{}
		err := g.list(ctx, "/v1.0/users?$select=userPrincipalName,department&$top=999", 0, func(raw json.RawMessage) {
			var u struct{ UserPrincipalName, Department string }
			if json.Unmarshal(raw, &u) == nil && u.Department != "" {
				dept[strings.ToLower(u.UserPrincipalName)] = u.Department
			}
		})
		if err != nil {
			return adapter.Result{}, intuneErr(err)
		}
	}
	for _, a := range apps {
		if !keep(a.DisplayName) {
			continue
		}
		if !o.departments {
			p := inv.product(a.DisplayName, a.Publisher)
			p.versions[strings.TrimSpace(a.Version)] += int(a.DeviceCount)
			p.count += int(a.DeviceCount)
			continue
		}
		path := "/v1.0/deviceManagement/detectedApps/" + url.PathEscape(a.ID) + "/managedDevices?$select=id,userPrincipalName&$top=999"
		err := g.list(ctx, path, 0, func(raw json.RawMessage) {
			var d struct{ ID, UserPrincipalName string }
			if json.Unmarshal(raw, &d) == nil && d.ID != "" {
				inv.addDevice(a.DisplayName, a.Publisher, a.Version, d.ID, dept[strings.ToLower(d.UserPrincipalName)])
			}
		})
		if err != nil {
			return adapter.Result{}, intuneErr(err)
		}
	}
	return adapter.Result{Types: softwareTypes(o)}, emitAll(out, inv.items(o))
}

func intuneErr(err error) error {
	if errors.Is(err, errForbidden) {
		return fmt.Errorf("Microsoft Graph refused %v: check the app's permissions and admin consent", strings.TrimPrefix(err.Error(), "forbidden: "))
	}
	return err
}

// ---- Jamf Pro ------------------------------------------------------------

type jamfAdapter struct{}

func (jamfAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "jamf", Title: "Jamf Pro", Category: "Devices", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Software installed on managed Macs: versions in use, how many Macs have it, and which departments use it.",
		Types:       []string{"application", "organisation"},
		Fields: append([]adapter.Field{
			{Key: "url", Label: "Jamf Pro URL", Type: "url", Required: true, Group: "Connection", Placeholder: "https://yourorg.jamfcloud.com"},
			{Key: "clientId", Label: "API client ID", Type: "text", Required: true, Group: "Connection",
				Help: "From Settings, API roles and clients, with a role that has Read Computers and Read Departments"},
			{Key: "clientSecret", Label: "API client secret", Type: "secret", Required: true, Group: "Connection"},
			{Key: "includeApple", Label: "Include Apple's own apps", Type: "bool", Default: false, Group: "Scope"},
		}, append(softwareFields(),
			adapter.Field{Key: "timeoutSeconds", Label: "Timeout per request (seconds)", Type: "number", Default: 60, Group: "Advanced"},
			adapter.Field{Key: "allowHttp", Label: "Allow plain http://", Type: "bool", Default: false, Group: "Advanced", Help: "Only for test systems"},
		)...),
		Permissions: []adapter.Permission{
			{Name: "Read Computers", Detail: "Jamf Pro API role privilege: reads computer inventory, including applications"},
			{Name: "Read Departments", Detail: "Reads department names (only with Departments on)"},
		},
		DocsURL: "https://developer.jamf.com/jamf-pro/docs/client-credentials",
	}
}

func jamfClient(ctx context.Context, cfg adapter.Config) (*restClient, error) {
	base := strings.TrimRight(cfg.String("url"), "/")
	if base == "" {
		return nil, errors.New("the Jamf Pro URL is required")
	}
	rc := derived(cfg, map[string]any{"baseUrl": base, "auth": "oauth2", "tokenUrl": base + "/api/oauth/token"}, nil)
	return newRestClient(ctx, rc)
}

func zero() *int { z := 0; return &z }

func jamfRequest(name, path string) restRequest {
	r := restRequest{Name: name, Path: path, Query: map[string]any{"page-size": 100}, Items: "results"}
	r.Paginate.Type, r.Paginate.Param, r.Paginate.Size, r.Paginate.Start = "page", "page", 100, zero()
	return r
}

const jamfInventory = "/api/v1/computers-inventory?section=GENERAL&section=APPLICATIONS&section=USER_AND_LOCATION"

func (jamfAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
	c, err := jamfClient(ctx, cfg)
	if err != nil {
		return []adapter.Check{{Name: "Sign in to Jamf Pro", OK: false, Detail: err.Error()}}
	}
	out := []adapter.Check{{Name: "Sign in to Jamf Pro", OK: true, Detail: "client credentials accepted"}}
	err = c.fetch(ctx, jamfRequest("computers", jamfInventory), 1, func(map[string]any) error { return nil })
	out = append(out, check("Read Computers", err, "readable"))
	if softwareOpts(cfg).departments {
		err = c.fetch(ctx, jamfRequest("departments", "/api/v1/departments"), 1, func(map[string]any) error { return nil })
		out = append(out, check("Read Departments", err, "readable"))
	}
	return out
}

func (jamfAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	o := softwareOpts(cfg)
	c, err := jamfClient(ctx, cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	depts := map[string]string{}
	if o.departments {
		err := c.fetch(ctx, jamfRequest("departments", "/api/v1/departments"), 0, func(row map[string]any) error {
			depts[str(row["id"])] = str(row["name"])
			return nil
		})
		if err != nil {
			return adapter.Result{}, err
		}
	}
	apple := cfg.Bool("includeApple")
	inv := newInventory("jamf", inventoryFields{"installedMacs", "installedMacVersions", "departmentMacs"})
	err = c.fetch(ctx, jamfRequest("computers", jamfInventory), 0, func(row map[string]any) error {
		id := str(row["id"])
		dept := ""
		if ul, ok := row["userAndLocation"].(map[string]any); ok {
			dept = depts[str(ul["departmentId"])]
		}
		apps, _ := row["applications"].([]any)
		for _, x := range apps {
			a, ok := x.(map[string]any)
			if !ok || str(a["name"]) == "" {
				continue
			}
			if !apple && strings.HasPrefix(str(a["bundleId"]), "com.apple.") {
				continue
			}
			inv.addDevice(strings.TrimSuffix(str(a["name"]), ".app"), "", str(a["version"]), id, dept)
		}
		return nil
	})
	if err != nil {
		return adapter.Result{}, err
	}
	return adapter.Result{Types: softwareTypes(o)}, emitAll(out, inv.items(o))
}
