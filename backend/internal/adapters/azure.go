package adapters

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// Microsoft Azure through Resource Graph: one query across every
// subscription the app registration can read.

func init() { adapter.Register(azureAdapter{}) }

type azureAdapter struct{}

func (azureAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "azure", Title: "Microsoft Azure", Category: "Cloud", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Virtual machines, databases, storage accounts, AKS clusters, App Service apps and load balancers across your subscriptions, from Azure Resource Graph. No Steampipe needed.",
		Types:       []string{"cloud_account", "server", "database", "application", "cluster", "network_device"},
		Fields: []adapter.Field{
			{Key: "tenantId", Label: "Tenant ID", Type: "text", Required: true, Group: "Connection"},
			{Key: "clientId", Label: "Application (client) ID", Type: "text", Required: true, Group: "Connection"},
			{Key: "clientSecret", Label: "Client secret", Type: "secret", Required: true, Group: "Connection"},
			{Key: "subscriptions", Label: "Subscriptions", Type: "list", Group: "Scope", Help: "Subscription IDs to read; leave empty for every one the app can read"},
			{Key: "authorityUrl", Label: "Sign-in endpoint", Type: "url", Default: "https://login.microsoftonline.com", Group: "Advanced", Help: "Change only for national clouds"},
			{Key: "managementUrl", Label: "Azure Resource Manager", Type: "url", Default: "https://management.azure.com", Group: "Advanced"},
		},
		Permissions: []adapter.Permission{
			{Name: "Reader", Detail: "The app registration needs the built-in Reader role, given at the management group (or on each subscription) to read."},
		},
		Setup: []adapter.Script{{Title: "An app registration with Reader (Azure CLI)", Language: "sh", Body: `az ad sp create-for-rbac --name taisclann-read --role Reader \
  --scopes /providers/Microsoft.Management/managementGroups/<your root management group ID>`}},
		DocsURL: "https://learn.microsoft.com/azure/governance/resource-graph/overview",
	}
}

type azureClient struct {
	arm, token string
	subs       []string
	hc         *http.Client
}

func newAzure(ctx context.Context, cfg adapter.Config) (*azureClient, error) {
	arm := strings.TrimRight(cfg.StringOr("managementUrl", "https://management.azure.com"), "/")
	g := &graph{opt: EntraOptions{TenantID: cfg.String("tenantId"), ClientID: cfg.String("clientId"), ClientSecret: cfg.Secret("clientSecret"),
		AuthorityURL: cfg.StringOr("authorityUrl", "https://login.microsoftonline.com"), GraphURL: arm, Scope: arm + "/.default"}, hc: client(2 * time.Minute)}
	if g.opt.TenantID == "" || g.opt.ClientID == "" || g.opt.ClientSecret == "" {
		return nil, errors.New("give the tenant ID, client ID and client secret")
	}
	if err := g.authenticate(ctx); err != nil {
		return nil, err
	}
	return &azureClient{arm: arm, token: g.token, subs: cfg.List("subscriptions"), hc: g.hc}, nil
}

// query runs a Resource Graph query, following $skipToken pages.
func (a *azureClient) query(ctx context.Context, q string, fn func(map[string]any)) error {
	skip := ""
	for page := 0; page < 1000; page++ {
		body := map[string]any{"query": q, "options": map[string]any{"$top": 1000, "resultFormat": "objectArray"}}
		if len(a.subs) > 0 {
			body["subscriptions"] = a.subs
		}
		if skip != "" {
			body["options"].(map[string]any)["$skipToken"] = skip
		}
		b, _ := json.Marshal(body)
		var v struct {
			Data      []map[string]any `json:"data"`
			SkipToken string           `json:"$skipToken"`
		}
		_, err := doJSON(ctx, a.hc, http.MethodPost, a.arm+"/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01",
			map[string]string{"Authorization": "Bearer " + a.token, "Content-Type": "application/json"}, bytes.NewReader(b), &v)
		if err != nil {
			return err
		}
		for _, r := range v.Data {
			fn(r)
		}
		if v.SkipToken == "" {
			return nil
		}
		skip = v.SkipToken
	}
	return nil
}

func (azureAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
	a, err := newAzure(ctx, cfg)
	if err != nil {
		return []adapter.Check{{Name: "Sign in to Entra ID", Detail: err.Error()}}
	}
	out := []adapter.Check{{Name: "Sign in to Entra ID", OK: true, Detail: "token issued for Azure Resource Manager"}}
	n := 0
	err = a.query(ctx, "ResourceContainers | where type =~ 'microsoft.resources/subscriptions' | project subscriptionId, name", func(map[string]any) { n++ })
	if err == nil && n == 0 {
		err = errors.New("the app can read no subscriptions: give it the Reader role")
	}
	out = append(out, check("Subscriptions readable", err, fmt.Sprintf("%d", n)))
	return out
}

var azureQuery = `Resources
| where type in~ ('microsoft.compute/virtualmachines', 'microsoft.sql/servers/databases', 'microsoft.dbforpostgresql/flexibleservers',
  'microsoft.dbformysql/flexibleservers', 'microsoft.documentdb/databaseaccounts', 'microsoft.storage/storageaccounts',
  'microsoft.containerservice/managedclusters', 'microsoft.web/sites', 'microsoft.network/loadbalancers', 'microsoft.network/applicationgateways')
| project id, name, type, kind, location, resourceGroup, subscriptionId, sku, properties, tags`

func get(m map[string]any, path ...string) any {
	var v any = m
	for _, p := range path {
		mm, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = mm[p]
	}
	return v
}

func (azureAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	a, err := newAzure(ctx, cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	var items []Item
	subName := map[string]string{}
	subRegions := map[string]map[string]bool{}
	if err := a.query(ctx, "ResourceContainers | where type =~ 'microsoft.resources/subscriptions' | project subscriptionId, name, properties", func(r map[string]any) {
		subName[str(r["subscriptionId"])] = str(r["name"])
	}); err != nil {
		return adapter.Result{}, fmt.Errorf("subscriptions: %w", err)
	}
	// Private addresses, from each machine's network interfaces.
	vmIP := map[string]string{}
	_ = a.query(ctx, `Resources | where type =~ 'microsoft.network/networkinterfaces'
| project vm = tolower(tostring(properties.virtualMachine.id)), ip = tostring(properties.ipConfigurations[0].properties.privateIPAddress)`, func(r map[string]any) {
		if vm := str(r["vm"]); vm != "" {
			vmIP[vm] = str(r["ip"])
		}
	})
	err = a.query(ctx, azureQuery, func(r map[string]any) {
		id, name, typ, loc, sub := str(r["id"]), str(r["name"]), strings.ToLower(str(r["type"])), str(r["location"]), str(r["subscriptionId"])
		if subRegions[sub] == nil {
			subRegions[sub] = map[string]bool{}
		}
		subRegions[sub][loc] = true
		in := []Relation{{Type: "hosted_in", ToType: "cloud_account", ToKey: "azure:subscription:" + sub}}
		m := []Match{{Field: "cloudResourceId", Value: id}}
		base := map[string]any{"name": name, "cloudResourceId": id, "location": loc, "resourceGroup": str(r["resourceGroup"])}
		p, _ := r["properties"].(map[string]any)
		switch typ {
		case "microsoft.compute/virtualmachines":
			d := compact(base)
			d["kind"] = "Cloud instance"
			d["instanceType"] = str(get(p, "hardwareProfile", "vmSize"))
			os := str(get(p, "storageProfile", "osDisk", "osType"))
			if offer := str(get(p, "storageProfile", "imageReference", "offer")); offer != "" {
				d["os"] = strings.TrimSpace(offer + " " + str(get(p, "storageProfile", "imageReference", "sku")))
			} else if os != "" {
				d["os"] = os
			}
			if host := str(get(p, "osProfile", "computerName")); host != "" {
				d["name"] = strings.ToLower(host)
				m = append(m, Match{Field: "name", Value: strings.ToLower(host)})
			}
			if st := str(get(p, "extended", "instanceView", "powerState", "displayStatus")); st != "" {
				d["cloudState"] = st
			}
			if ip := vmIP[strings.ToLower(id)]; ip != "" {
				d["ipAddress"] = ip
				m = append(m, Match{Field: "ipAddress", Value: ip})
			}
			items = append(items, Item{Type: "server", Key: "azure:" + strings.ToLower(id), Data: compact(d), Match: m, Relations: in})
		case "microsoft.sql/servers/databases", "microsoft.dbforpostgresql/flexibleservers", "microsoft.dbformysql/flexibleservers",
			"microsoft.documentdb/databaseaccounts", "microsoft.storage/storageaccounts":
			if typ == "microsoft.sql/servers/databases" && strings.EqualFold(name, "master") {
				return
			}
			d := base
			switch typ {
			case "microsoft.sql/servers/databases":
				d["engine"] = "Azure SQL Database"
				parts := strings.Split(id, "/")
				if len(parts) > 8 {
					d["name"] = parts[8] + "/" + name
				}
			case "microsoft.dbforpostgresql/flexibleservers":
				d["engine"], d["engineVersion"] = "PostgreSQL", str(p["version"])
				d["endpoint"] = str(p["fullyQualifiedDomainName"])
				d["publiclyAccessible"] = yesNo(strings.EqualFold(str(get(p, "network", "publicNetworkAccess")), "Enabled"))
			case "microsoft.dbformysql/flexibleservers":
				d["engine"], d["engineVersion"] = "MySQL", str(p["version"])
				d["endpoint"] = str(p["fullyQualifiedDomainName"])
				d["publiclyAccessible"] = yesNo(strings.EqualFold(str(get(p, "network", "publicNetworkAccess")), "Enabled"))
			case "microsoft.documentdb/databaseaccounts":
				d["engine"] = "Azure Cosmos DB"
				d["endpoint"] = str(p["documentEndpoint"])
				d["publiclyAccessible"] = yesNo(!strings.EqualFold(str(p["publicNetworkAccess"]), "Disabled"))
			case "microsoft.storage/storageaccounts":
				d["engine"] = "Azure Storage"
				d["publiclyAccessible"] = yesNo(p["allowBlobPublicAccess"] == true)
				d["encryptedAtRest"] = "Yes"
			}
			items = append(items, Item{Type: "database", Key: "azure:" + strings.ToLower(id), Data: compact(d), Match: m, Relations: in})
		case "microsoft.containerservice/managedclusters":
			d := base
			d["kind"], d["version"] = "Kubernetes", str(p["kubernetesVersion"])
			n := 0.0
			if pools, ok := p["agentPoolProfiles"].([]any); ok {
				for _, x := range pools {
					if c, ok := get(x.(map[string]any), "count").(float64); ok {
						n += c
					}
				}
			}
			if n > 0 {
				d["hosts"] = n
			}
			items = append(items, Item{Type: "cluster", Key: "azure:" + strings.ToLower(id), Data: compact(d), Match: append(m, Match{Field: "name", Value: name}), Relations: in})
		case "microsoft.web/sites":
			d := base
			d["hosting"], d["vendor"], d["platform"] = "PaaS", "Microsoft", "Azure App Service"
			if h := str(p["defaultHostName"]); h != "" {
				d["url"] = "https://" + h
			}
			if strings.Contains(strings.ToLower(str(r["kind"])), "functionapp") {
				d["platform"] = "Azure Functions"
			}
			items = append(items, Item{Type: "application", Key: "azure:" + strings.ToLower(id), Data: compact(d), Match: m, Relations: in})
		case "microsoft.network/loadbalancers", "microsoft.network/applicationgateways":
			d := base
			d["kind"] = "Load balancer"
			d["make"] = map[string]string{"microsoft.network/loadbalancers": "Azure Load Balancer", "microsoft.network/applicationgateways": "Azure Application Gateway"}[typ]
			items = append(items, Item{Type: "network_device", Key: "azure:" + strings.ToLower(id), Data: compact(d), Match: m, Relations: in})
		}
	})
	if err != nil {
		return adapter.Result{}, fmt.Errorf("resources: %w", err)
	}
	for sub, name := range subName {
		var regions []string
		for r := range subRegions[sub] {
			regions = append(regions, r)
		}
		sort.Strings(regions)
		items = append(items, Item{Type: "cloud_account", Key: "azure:subscription:" + sub, Match: []Match{{Field: "accountId", Value: sub}},
			Data: compact(map[string]any{"name": cmpOr(name, sub), "provider": "Azure", "accountId": sub, "regions": toAnyList(regions)})})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Key < items[j].Key })
	if err := emitAll(out, items); err != nil {
		return adapter.Result{}, err
	}
	return adapter.Result{Types: []string{"cloud_account", "server", "database", "application", "cluster", "network_device"}}, nil
}

// ---- Google Cloud ----------------------------------------------------------

func init() { adapter.Register(gcpAdapter{}) }

type gcpAdapter struct{}

func (gcpAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "gcp", Title: "Google Cloud", Category: "Cloud", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Compute Engine instances, Cloud SQL, Cloud Storage buckets, GKE clusters, Cloud Run services, Cloud Functions and load balancers from Cloud Asset Inventory, for an organisation, folder or project. No Steampipe needed.",
		Types:       []string{"cloud_account", "server", "database", "application", "cluster", "network_device"},
		Fields: []adapter.Field{
			{Key: "serviceAccountKey", Label: "Service account key (JSON)", Type: "secret", Required: true, Group: "Connection"},
			{Key: "scope", Label: "Scope", Type: "text", Required: true, Group: "Scope", Placeholder: "organizations/123456789012",
				Help: "organizations/<number>, folders/<number> or projects/<id or number>"},
			{Key: "apiUrl", Label: "Cloud Asset API", Type: "url", Default: "https://cloudasset.googleapis.com", Group: "Advanced"},
		},
		Permissions: []adapter.Permission{
			{Name: "Cloud Asset Viewer", Detail: "roles/cloudasset.viewer on the organisation, folder or project, and the Cloud Asset API (cloudasset.googleapis.com) enabled in the service account's project."},
		},
		Setup: []adapter.Script{{Title: "A service account with Cloud Asset Viewer (gcloud)", Language: "sh", Body: `gcloud iam service-accounts create taisclann-read --project <project>
gcloud services enable cloudasset.googleapis.com --project <project>
gcloud organizations add-iam-policy-binding <organisation number> \
  --member serviceAccount:taisclann-read@<project>.iam.gserviceaccount.com --role roles/cloudasset.viewer
gcloud iam service-accounts keys create key.json --iam-account taisclann-read@<project>.iam.gserviceaccount.com`}},
		DocsURL: "https://cloud.google.com/asset-inventory/docs/reference/rest/v1/TopLevel/searchAllResources",
	}
}

var gcpAssetTypes = []string{"compute.googleapis.com/Instance", "sqladmin.googleapis.com/Instance", "storage.googleapis.com/Bucket",
	"container.googleapis.com/Cluster", "run.googleapis.com/Service", "cloudfunctions.googleapis.com/CloudFunction",
	"compute.googleapis.com/ForwardingRule", "cloudresourcemanager.googleapis.com/Project"}

type gcpClient struct {
	api, token, scope string
	hc                *http.Client
}

func newGCP(ctx context.Context, cfg adapter.Config) (*gcpClient, error) {
	scope := strings.Trim(cfg.String("scope"), "/")
	if !(strings.HasPrefix(scope, "organizations/") || strings.HasPrefix(scope, "folders/") || strings.HasPrefix(scope, "projects/")) {
		return nil, errors.New("the scope is organizations/<number>, folders/<number> or projects/<id>")
	}
	hc := client(2 * time.Minute)
	tok, err := googleTokenFor(ctx, hc, cfg.Secret("serviceAccountKey"), "", "https://www.googleapis.com/auth/cloud-platform.read-only")
	if err != nil {
		return nil, err
	}
	return &gcpClient{api: strings.TrimRight(cfg.StringOr("apiUrl", "https://cloudasset.googleapis.com"), "/"), token: tok, scope: scope, hc: hc}, nil
}

type gcpResource struct {
	Name                 string            `json:"name"`
	AssetType            string            `json:"assetType"`
	Project              string            `json:"project"`
	DisplayName          string            `json:"displayName"`
	Location             string            `json:"location"`
	State                string            `json:"state"`
	Labels               map[string]string `json:"labels"`
	AdditionalAttributes map[string]any    `json:"additionalAttributes"`
	ParentFullName       string            `json:"parentFullResourceName"`
}

func (g *gcpClient) search(ctx context.Context, types []string, max int, fn func(gcpResource)) error {
	token := ""
	n := 0
	for {
		q := url.Values{"pageSize": {"500"}}
		for _, t := range types {
			q.Add("assetTypes", t)
		}
		if token != "" {
			q.Set("pageToken", token)
		}
		var v struct {
			Results       []gcpResource `json:"results"`
			NextPageToken string        `json:"nextPageToken"`
		}
		_, err := doJSON(ctx, g.hc, http.MethodGet, g.api+"/v1/"+g.scope+":searchAllResources?"+q.Encode(),
			map[string]string{"Authorization": "Bearer " + g.token}, nil, &v)
		if err != nil {
			return err
		}
		for _, r := range v.Results {
			fn(r)
			n++
		}
		if v.NextPageToken == "" || (max > 0 && n >= max) {
			return nil
		}
		token = v.NextPageToken
	}
}

func (gcpAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
	g, err := newGCP(ctx, cfg)
	if err != nil {
		return []adapter.Check{{Name: "Sign in to Google Cloud", Detail: err.Error()}}
	}
	out := []adapter.Check{{Name: "Sign in to Google Cloud", OK: true, Detail: "token issued"}}
	n := 0
	err = g.search(ctx, []string{"cloudresourcemanager.googleapis.com/Project"}, 50, func(gcpResource) { n++ })
	if isStatus(err, 403) {
		err = errors.New("refused: give the service account Cloud Asset Viewer on " + g.scope + ", and enable the Cloud Asset API")
	}
	out = append(out, check("Projects readable in "+g.scope, err, fmt.Sprintf("%d", n)))
	return out
}

func attrs(r gcpResource, k string) any {
	if r.AdditionalAttributes == nil {
		return nil
	}
	return r.AdditionalAttributes[k]
}

func firstString(v any) string {
	switch t := v.(type) {
	case []any:
		if len(t) > 0 {
			return str(t[0])
		}
	case string:
		return t
	}
	return ""
}

func (gcpAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	g, err := newGCP(ctx, cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	var items []Item
	projRegions := map[string]map[string]bool{}
	projName := map[string]string{}
	projID := map[string]string{}
	err = g.search(ctx, gcpAssetTypes, 0, func(r gcpResource) {
		full := strings.TrimPrefix(r.Name, "//")
		proj := strings.TrimPrefix(r.Project, "projects/")
		if r.AssetType == "cloudresourcemanager.googleapis.com/Project" {
			projName[proj] = r.DisplayName
			if id := str(attrs(r, "projectId")); id != "" {
				projID[proj] = id
			}
			return
		}
		if projRegions[proj] == nil {
			projRegions[proj] = map[string]bool{}
		}
		if r.Location != "" && r.Location != "global" {
			projRegions[proj][r.Location] = true
		}
		in := []Relation{{Type: "hosted_in", ToType: "cloud_account", ToKey: "gcp:project:" + proj}}
		m := []Match{{Field: "cloudResourceId", Value: full}}
		name := cmpOr(r.DisplayName, full[strings.LastIndex(full, "/")+1:])
		base := map[string]any{"name": name, "cloudResourceId": full, "location": r.Location}
		switch r.AssetType {
		case "compute.googleapis.com/Instance":
			d := base
			d["kind"], d["cloudState"] = "Cloud instance", r.State
			mt := str(attrs(r, "machineType"))
			d["instanceType"] = mt[strings.LastIndex(mt, "/")+1:]
			if ip := firstString(attrs(r, "internalIPs")); ip != "" {
				d["ipAddress"] = ip
				m = append(m, Match{Field: "ipAddress", Value: ip})
			}
			d["publicIp"] = firstString(attrs(r, "externalIPs"))
			m = append(m, Match{Field: "name", Value: name})
			items = append(items, Item{Type: "server", Key: "gcp:" + full, Data: compact(d), Match: m, Relations: in})
		case "sqladmin.googleapis.com/Instance":
			d := base
			dv := strings.ToUpper(str(attrs(r, "databaseVersion")))
			switch {
			case strings.HasPrefix(dv, "POSTGRES"):
				d["engine"], d["engineVersion"] = "PostgreSQL", strings.ReplaceAll(strings.TrimPrefix(dv, "POSTGRES_"), "_", ".")
			case strings.HasPrefix(dv, "MYSQL"):
				d["engine"], d["engineVersion"] = "MySQL", strings.ReplaceAll(strings.TrimPrefix(dv, "MYSQL_"), "_", ".")
			case strings.HasPrefix(dv, "SQLSERVER"):
				d["engine"], d["engineVersion"] = "Microsoft SQL Server", strings.ReplaceAll(strings.TrimPrefix(dv, "SQLSERVER_"), "_", " ")
			default:
				d["engine"] = "Cloud SQL"
			}
			if ip := firstString(attrs(r, "externalIPs")); ip != "" {
				d["publiclyAccessible"] = "Yes"
			}
			items = append(items, Item{Type: "database", Key: "gcp:" + full, Data: compact(d), Match: m, Relations: in})
		case "storage.googleapis.com/Bucket":
			d := base
			d["engine"] = "Cloud Storage"
			items = append(items, Item{Type: "database", Key: "gcp:" + full, Data: compact(d), Match: m, Relations: in})
		case "container.googleapis.com/Cluster":
			d := base
			d["kind"] = "Kubernetes"
			d["version"] = str(attrs(r, "currentMasterVersion"))
			items = append(items, Item{Type: "cluster", Key: "gcp:" + full, Data: compact(d), Match: append(m, Match{Field: "name", Value: name}), Relations: in})
		case "run.googleapis.com/Service", "cloudfunctions.googleapis.com/CloudFunction":
			d := base
			d["hosting"], d["vendor"] = "PaaS", "Google Cloud"
			d["platform"] = map[string]string{"run.googleapis.com/Service": "Cloud Run", "cloudfunctions.googleapis.com/CloudFunction": "Cloud Functions"}[r.AssetType]
			items = append(items, Item{Type: "application", Key: "gcp:" + full, Data: compact(d), Match: m, Relations: in})
		case "compute.googleapis.com/ForwardingRule":
			d := base
			d["kind"], d["make"] = "Load balancer", "Google Cloud Load Balancing"
			items = append(items, Item{Type: "network_device", Key: "gcp:" + full, Data: compact(d), Match: m, Relations: in})
		}
	})
	if err != nil {
		return adapter.Result{}, err
	}
	seen := map[string]bool{}
	for p := range projRegions {
		seen[p] = true
	}
	for p := range projName {
		seen[p] = true
	}
	for p := range seen {
		var regions []string
		for r := range projRegions[p] {
			regions = append(regions, r)
		}
		sort.Strings(regions)
		id := cmpOr(projID[p], p)
		items = append(items, Item{Type: "cloud_account", Key: "gcp:project:" + p, Match: []Match{{Field: "accountId", Value: id}},
			Data: compact(map[string]any{"name": cmpOr(projName[p], id), "provider": "Google Cloud", "accountId": id, "regions": toAnyList(regions)})})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Key < items[j].Key })
	if err := emitAll(out, items); err != nil {
		return adapter.Result{}, err
	}
	return adapter.Result{Types: []string{"cloud_account", "server", "database", "application", "cluster", "network_device"}}, nil
}

