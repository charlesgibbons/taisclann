package adapters

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"strings"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// Product adapters built on the REST adapter: each has its own form and a
// built-in definition, which the Advanced "mapping" field can replace.

func init() {
	adapter.Register(restPreset{name: "servicenow", build: serviceNowConfig, manifest: serviceNowManifest})
	adapter.Register(restPreset{name: "lansweeper", build: lansweeperConfig, manifest: lansweeperManifest})
}

type restPreset struct {
	name     string
	manifest func() adapter.Manifest
	// build turns the form into a REST adapter configuration and definition.
	build func(cfg adapter.Config) (adapter.Config, string, error)
}

func (p restPreset) Manifest() adapter.Manifest { return p.manifest() }

func (p restPreset) prepare(cfg adapter.Config) (adapter.Config, restDefinition, error) {
	rc, text, err := p.build(cfg)
	if err != nil {
		return rc, restDefinition{}, err
	}
	if own := cfg.String("definition"); own != "" {
		text = own
	}
	def, err := parseRestDefinition(text)
	return rc, def, err
}

func (p restPreset) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	rc, def, err := p.prepare(cfg)
	if err != nil {
		return []adapter.Check{{Name: "Settings", OK: false, Detail: err.Error()}}
	}
	return restCheck(ctx, rc, def, nil)
}

func (p restPreset) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	rc, def, err := p.prepare(cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	return restCollect(ctx, rc, def, out)
}

// derived copies cfg's values and secrets, then sets REST settings on top.
func derived(cfg adapter.Config, values map[string]any, secrets map[string]string) adapter.Config {
	out := adapter.Config{Values: maps.Clone(cfg.Values), Secrets: maps.Clone(cfg.Secrets)}
	if out.Values == nil {
		out.Values = map[string]any{}
	}
	if out.Secrets == nil {
		out.Secrets = map[string]string{}
	}
	maps.Copy(out.Values, values)
	maps.Copy(out.Secrets, secrets)
	return out
}

// advancedREST are the Advanced fields of a REST preset. The built-in
// definition is offered as the example to start from.
func advancedREST(builtIn string) []adapter.Field {
	return []adapter.Field{
		{Key: "definition", Label: "Your own requests and mapping", Type: "mapping", Group: "Advanced", Placeholder: builtIn,
			Help: "Leave empty to use the built-in definition. To change what is read or how it maps, start from the built-in one and edit it."},
		{Key: "timeoutSeconds", Label: "Timeout per request (seconds)", Type: "number", Default: 60, Group: "Advanced"},
		{Key: "allowHttp", Label: "Allow plain http://", Type: "bool", Default: false, Group: "Advanced", Help: "Only for test systems: credentials would cross the network unencrypted"},
	}
}

// ---- ServiceNow CMDB -----------------------------------------------------

func serviceNowManifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "servicenow", Title: "ServiceNow CMDB", Category: "CMDB", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Servers, applications, business applications and databases from the CMDB, with what runs on what.",
		Types:       []string{"server", "application", "database"},
		Fields: append([]adapter.Field{
			{Key: "instanceUrl", Label: "Instance URL", Type: "url", Required: true, Group: "Connection", Placeholder: "https://yourinstance.service-now.com"},
			{Key: "auth", Label: "Authentication", Type: "select", Options: []string{"basic", "oauth2"}, Default: "basic", Group: "Connection",
				Help: "OAuth needs an OAuth API endpoint for external clients with the client credentials grant"},
			{Key: "username", Label: "User name", Type: "text", ShowIf: "auth=basic", Group: "Connection"},
			{Key: "password", Label: "Password", Type: "secret", ShowIf: "auth=basic", Group: "Connection"},
			{Key: "clientId", Label: "Client ID", Type: "text", ShowIf: "auth=oauth2", Group: "Connection"},
			{Key: "clientSecret", Label: "Client secret", Type: "secret", ShowIf: "auth=oauth2", Group: "Connection"},
			{Key: "classes", Label: "What to read", Type: "multiselect", Group: "Scope",
				Options: []string{"Servers", "Applications", "Business applications", "Databases"},
				Default: []any{"Servers", "Applications", "Business applications", "Databases"}},
			{Key: "includeRetired", Label: "Include retired CIs", Type: "bool", Default: false, Group: "Scope"},
			{Key: "query", Label: "Extra filter", Type: "text", Group: "Scope", Placeholder: "company.name=Example Trust",
				Help: "An encoded query added to every table, as copied from a ServiceNow list filter"},
		}, advancedREST(serviceNowDefinition(allServiceNowClasses, "install_status!=7"))...),
		Permissions: []adapter.Permission{
			{Name: "cmdb_read (or snc_read_only)", Detail: "Read access to cmdb_ci_server, cmdb_ci_appl, cmdb_ci_business_app, cmdb_ci_db_instance and cmdb_rel_ci, for a dedicated integration user"},
		},
		DocsURL: "https://www.servicenow.com/docs/csh?topicname=c_TableAPI.html",
	}
}

func serviceNowConfig(cfg adapter.Config) (adapter.Config, string, error) {
	base := strings.TrimRight(cfg.String("instanceUrl"), "/")
	if base == "" {
		return cfg, "", errors.New("the instance URL is required")
	}
	values := map[string]any{"baseUrl": base, "auth": cfg.StringOr("auth", "basic")}
	if values["auth"] == "oauth2" {
		values["tokenUrl"] = base + "/oauth_token.do"
	}
	classes := cfg.List("classes")
	if len(classes) == 0 {
		classes = allServiceNowClasses
	}
	filter := ""
	if !cfg.Bool("includeRetired") {
		filter = "install_status!=7"
	}
	if q := cfg.String("query"); q != "" {
		if filter != "" {
			filter += "^"
		}
		filter += q
	}
	return derived(cfg, values, nil), serviceNowDefinition(classes, filter), nil
}

// The Table API, 500 rows a page, display values for references and choices.
func snTable(name, table, fields, filter string, join string) string {
	q := fmt.Sprintf(`  - name: %s
    path: /api/now/table/%s
    query: {sysparm_fields: "%s", sysparm_display_value: "true", sysparm_exclude_reference_link: "true", sysparm_limit: 500, sysparm_query: "%s"}
    items: result
    paginate: {type: offset, param: sysparm_offset, size: 500}
`, name, table, fields, yamlEscape(filter))
	if join != "" {
		q += "    join:\n      - {request: runs_on, from: parent, on: sys_id, value: child, as: runsOn}\n"
	}
	return q
}

func yamlEscape(s string) string { return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) }

var allServiceNowClasses = []string{"Servers", "Applications", "Business applications", "Databases"}

const snCriticality = "1 - most critical=C1 Business critical;2 - somewhat critical=C2 Important;3 - less critical=C3 Supporting;4 - not critical=C4 Non-essential"

func serviceNowDefinition(classes []string, filter string) string {
	has := func(c string) bool { return strings.Contains(strings.Join(classes, "|"), c) }
	var req, items strings.Builder
	req.WriteString("requests:\n")
	needRuns := has("Applications") || has("Databases")
	if needRuns && has("Servers") {
		// What runs on which server: sys_ids, not display values.
		req.WriteString(`  - name: runs_on
    path: /api/now/table/cmdb_rel_ci
    query: {sysparm_fields: "parent,child", sysparm_display_value: "false", sysparm_exclude_reference_link: "true", sysparm_limit: 500, sysparm_query: "type.name=Runs on::Runs"}
    items: result
    paginate: {type: offset, param: sysparm_offset, size: 500}
    lookup: true
`)
	}
	join := ""
	if needRuns && has("Servers") {
		join = "runs_on"
	}
	items.WriteString("items:\n")
	if has("Servers") {
		req.WriteString(snTable("servers", "cmdb_ci_server", "sys_id,name,ip_address,os,os_version,serial_number,cpu_count,location,used_for,support_group,virtual", filter, ""))
		items.WriteString(`  - from: servers
    type: server
    key: "{sys_id}"
    match: [serialNumber, name]
    fields:
      name: "{name|lower}"
      ipAddress: "{ip_address}"
      os: "{os}"
      osVersion: "{os_version}"
      serialNumber: "{serial_number}"
      cpu: "{cpu_count|number}"
      location: "{location}"
      role: "{used_for}"
      technicalOwner: "{support_group}"
      kind: "{virtual|map:true=Virtual machine;false=Physical}"
`)
	}
	if has("Applications") {
		req.WriteString(snTable("applications", "cmdb_ci_appl", "sys_id,name,version,manufacturer,short_description,owned_by,support_group,used_for", filter, join))
		items.WriteString(`  - from: applications
    type: application
    key: "{sys_id}"
    match: [name]
    fields:
      name: "{name}"
      version: "{version}"
      vendor: "{manufacturer}"
      description: "{short_description}"
      businessOwner: "{owned_by}"
      technicalOwner: "{support_group}"
`)
		if join != "" {
			items.WriteString(`    relations:
      - {type: runs_on, toType: server, toKey: "{runsOn}", split: ","}
`)
		}
	}
	if has("Business applications") {
		req.WriteString(snTable("business_applications", "cmdb_ci_business_app", "sys_id,name,short_description,business_criticality,owned_by,it_application_owner,vendor", filter, ""))
		items.WriteString(`  - from: business_applications
    type: application
    key: "ba:{sys_id}"
    match: [name]
    fields:
      name: "{name}"
      description: "{short_description}"
      criticality: "{business_criticality|map:` + snCriticality + `}"
      vendor: "{vendor}"
      businessOwner: "{owned_by}"
      technicalOwner: "{it_application_owner}"
`)
	}
	if has("Databases") {
		req.WriteString(snTable("databases", "cmdb_ci_db_instance", "sys_id,name,sys_class_name,version,owned_by,support_group", filter, join))
		items.WriteString(`  - from: databases
    type: database
    key: "{sys_id}"
    match: [name]
    fields:
      name: "{name}"
      engine: "{sys_class_name}"
      version: "{version}"
      technicalOwner: "{support_group}"
`)
		if join != "" {
			items.WriteString(`    relations:
      - {type: runs_on, toType: server, toKey: "{runsOn}", split: ","}
`)
		}
	}
	return req.String() + items.String()
}

// ---- Lansweeper ----------------------------------------------------------

func lansweeperManifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "lansweeper", Title: "Lansweeper", Category: "Inventory", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Servers and network devices that Lansweeper has scanned, from its cloud Data API.",
		Types:       []string{"server", "network_device"},
		Fields: append([]adapter.Field{
			{Key: "token", Label: "Personal access token", Type: "secret", Required: true, Group: "Connection",
				Help: "Created in Lansweeper under your profile, Developer tools; it reads what your account can see"},
			{Key: "siteId", Label: "Site ID", Type: "text", Required: true, Group: "Connection",
				Help: "From the authorizedSites query, or the site's address in Lansweeper"},
			{Key: "apiUrl", Label: "API URL", Type: "url", Default: "https://api.lansweeper.com", Group: "Advanced"},
		}, advancedREST(lansweeperDefinition("YOUR-SITE-ID"))...),
		Permissions: []adapter.Permission{{Name: "Read access to the site", Detail: "A personal access token for an account that can view the site's assets"}},
		DocsURL:     "https://developer.lansweeper.com/docs/data-api/get-started/welcome",
	}
}

var siteIDPattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,100}$`)

func lansweeperConfig(cfg adapter.Config) (adapter.Config, string, error) {
	site := cfg.String("siteId")
	if !siteIDPattern.MatchString(site) {
		return cfg, "", errors.New("the site ID should be letters, digits and dashes")
	}
	token := cfg.Secret("token")
	if token == "" {
		return cfg, "", errors.New("the personal access token is required")
	}
	values := map[string]any{"baseUrl": cfg.StringOr("apiUrl", "https://api.lansweeper.com"), "auth": "header", "headerName": "Authorization"}
	return derived(cfg, values, map[string]string{"token": "Token " + token}), lansweeperDefinition(site), nil
}

func lansweeperQuery(site, page string) string {
	fields := []string{"key", "assetBasicInfo.name", "assetBasicInfo.type", "assetBasicInfo.ipAddress", "assetBasicInfo.domain",
		"assetBasicInfo.description", "assetBasicInfo.lastSeen", "assetCustom.serialNumber", "assetCustom.manufacturer",
		"assetCustom.model", "assetCustom.location", "assetCustom.firmwareVersion", "operatingSystem.caption", "operatingSystem.version"}
	return fmt.Sprintf(`query { site(id: "%s") { assetResources(assetPagination: { limit: 500, %s }, fields: ["%s"]) { total pagination { limit current next page } items } } }`,
		site, page, strings.Join(fields, `", "`))
}

func lansweeperDefinition(site string) string {
	first := lansweeperQuery(site, "page: FIRST")
	next := lansweeperQuery(site, `page: NEXT, cursor: "{cursor}"`)
	return `requests:
  - name: assets
    path: /api/v2/graphql
    method: POST
    body: {query: "` + yamlEscape(first) + `"}
    items: data.site.assetResources.items
    paginate:
      type: body-cursor
      path: data.site.assetResources.pagination.next
      set: {query: "` + yamlEscape(next) + `"}
items:
  - from: assets
    type: server
    when: "operatingSystem.caption =~ '(?i)server' or assetBasicInfo.type =~ '(?i)^(linux|unix|vmware|esxi|hyper-v)'"
    key: "{key}"
    match: [serialNumber, name]
    fields:
      name: "{assetBasicInfo.name|lower}"
      ipAddress: "{assetBasicInfo.ipAddress}"
      os: "{operatingSystem.caption}"
      osVersion: "{operatingSystem.version}"
      serialNumber: "{assetCustom.serialNumber}"
      location: "{assetCustom.location}"
      lastSeen: "{assetBasicInfo.lastSeen|datetime}"
  - from: assets
    type: network_device
    when: "assetBasicInfo.type =~ '(?i)(switch|router|firewall|access point|wireless|load balancer|vpn)'"
    key: "{key}"
    match: [name]
    fields:
      name: "{assetBasicInfo.name|lower}"
      kind: "{assetBasicInfo.type|map:switch=Switch;router=Router;firewall=Firewall;access point=Wireless;wireless=Wireless;load balancer=Load balancer;vpn=VPN}"
      make: "{assetCustom.manufacturer} {assetCustom.model}"
      firmware: "{assetCustom.firmwareVersion}"
      managementIp: "{assetBasicInfo.ipAddress}"
      location: "{assetCustom.location}"
`
}
