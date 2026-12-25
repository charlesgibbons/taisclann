package adapters

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// CMDB and asset management products, built on the REST adapter like the
// ServiceNow and Lansweeper connections: each has its own form and a built-in
// definition of its requests and mapping, which Advanced can replace. Asset
// fields differ between installations, so the mapping is the place to adjust
// what each field is called in yours.

func init() {
	adapter.Register(restPreset{name: "topdesk", build: topdeskConfig, manifest: topdeskManifest})
	adapter.Register(restPreset{name: "jira-assets", build: jiraAssetsConfig, manifest: jiraAssetsManifest})
	adapter.Register(restPreset{name: "itop", build: itopConfig, manifest: itopManifest})
	adapter.Register(restPreset{name: "freshservice", build: freshserviceConfig, manifest: freshserviceManifest})
	adapter.Register(restPreset{name: "bmc-helix", build: helixConfig, manifest: helixManifest})
}

func requireHTTPS(raw, what string) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(raw), "/")
	if base == "" {
		return "", fmt.Errorf("the %s address is required", what)
	}
	return base, nil
}

var safeName = regexp.MustCompile(`^[A-Za-z0-9 ._()&/-]{1,80}$`)

// ---- TOPdesk ---------------------------------------------------------------

func topdeskManifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "topdesk", Title: "TOPdesk", Category: "CMDB", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Servers and applications from TOPdesk Asset Management, by asset template.",
		Types:       []string{"server", "application"},
		Fields: append([]adapter.Field{
			{Key: "url", Label: "TOPdesk address", Type: "url", Required: true, Group: "Connection", Placeholder: "https://yourtrust.topdesk.net"},
			{Key: "username", Label: "Operator login name", Type: "text", Required: true, Group: "Connection"},
			{Key: "password", Label: "Application password", Type: "secret", Required: true, Group: "Connection",
				Help: "Made by the operator under Settings, Application passwords; not their sign-in password"},
			{Key: "serverTemplate", Label: "Server asset template", Type: "text", Default: "Server", Group: "Scope"},
			{Key: "applicationTemplate", Label: "Application asset template", Type: "text", Default: "Application", Group: "Scope", Help: "Leave empty to read servers only"},
			{Key: "includeArchived", Label: "Include archived assets", Type: "bool", Default: false, Group: "Scope"},
		}, advancedREST(topdeskDefinition("Server", "Application", false))...),
		Permissions: []adapter.Permission{{Name: "Asset Management: read", Detail: "An operator with read access to Asset Management, and an application password for the REST API"}},
		DocsURL:     "https://developers.topdesk.com/explorer/?page=assets",
	}
}

func topdeskConfig(cfg adapter.Config) (adapter.Config, string, error) {
	base, err := requireHTTPS(cfg.String("url"), "TOPdesk")
	if err != nil {
		return cfg, "", err
	}
	st, at := cfg.StringOr("serverTemplate", "Server"), cfg.String("applicationTemplate")
	for _, t := range []string{st, at} {
		if t != "" && !safeName.MatchString(t) {
			return cfg, "", fmt.Errorf("the template name %q has characters a template name cannot", t)
		}
	}
	return derived(cfg, map[string]any{"baseUrl": base, "auth": "basic"}, nil), topdeskDefinition(st, at, cfg.Bool("includeArchived")), nil
}

func topdeskRequest(name, template string, archived bool) string {
	return fmt.Sprintf(`  - name: %s
    path: /tas/api/assetmgmt/assets
    query: {templateName: "%s", archived: "%t", fields: "name,text,ip-address,serial-number,operating-system,os-version,location,supplier,description,owner,status", pageSize: 1000}
    items: dataSet
    paginate: {type: offset, param: pageStart, size: 1000}
`, name, yamlEscape(template), archived)
}

func topdeskDefinition(serverTemplate, appTemplate string, archived bool) string {
	req := "requests:\n" + topdeskRequest("servers", serverTemplate, archived)
	items := `items:
  - from: servers
    type: server
    key: "{id}"
    match: [serialNumber, name]
    fields:
      name: "{name|or:text|lower}"
      ipAddress: "{ip-address}"
      os: "{operating-system}"
      osVersion: "{os-version}"
      serialNumber: "{serial-number}"
      location: "{location}"
`
	if appTemplate != "" {
		req += topdeskRequest("applications", appTemplate, archived)
		items += `  - from: applications
    type: application
    key: "{id}"
    match: [name]
    fields:
      name: "{name|or:text}"
      description: "{description}"
      vendor: "{supplier}"
      businessOwner: "{owner}"
`
	}
	return req + items
}

// ---- Jira Service Management Assets ---------------------------------------

func jiraAssetsManifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "jira-assets", Title: "Jira Service Management Assets", Category: "CMDB", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Servers, applications and databases from Assets in Jira Service Management Cloud, by object type, with their attributes.",
		Types:       []string{"server", "application", "database"},
		Fields: append([]adapter.Field{
			{Key: "workspaceId", Label: "Assets workspace ID", Type: "text", Required: true, Group: "Connection",
				Help: "From https://<your site>.atlassian.net/rest/servicedeskapi/assets/workspace"},
			{Key: "email", Label: "Atlassian account email", Type: "text", Required: true, Group: "Connection"},
			{Key: "apiToken", Label: "API token", Type: "secret", Required: true, Group: "Connection", Help: "From id.atlassian.com, Security, API tokens"},
			{Key: "serverType", Label: "Server object type", Type: "text", Default: "Server", Group: "Scope"},
			{Key: "applicationType", Label: "Application object type", Type: "text", Default: "Application", Group: "Scope", Help: "Leave empty to skip"},
			{Key: "databaseType", Label: "Database object type", Type: "text", Default: "", Group: "Scope", Help: "Leave empty to skip"},
			{Key: "apiUrl", Label: "API address", Type: "url", Default: "https://api.atlassian.com", Group: "Advanced"},
		}, advancedREST(jiraAssetsDefinition("WORKSPACE-ID", "Server", "Application", ""))...),
		Permissions: []adapter.Permission{{Name: "Assets: object viewer", Detail: "An account that can browse the object schemas holding these object types, with an API token"}},
		DocsURL:     "https://developer.atlassian.com/cloud/assets/rest/api-group-object/#api-object-aql-post",
	}
}

var workspacePattern = regexp.MustCompile(`^[A-Za-z0-9-]{1,100}$`)

func jiraAssetsConfig(cfg adapter.Config) (adapter.Config, string, error) {
	ws := cfg.String("workspaceId")
	if !workspacePattern.MatchString(ws) {
		return cfg, "", errors.New("the workspace ID should be letters, digits and dashes")
	}
	if cfg.String("email") == "" || cfg.Secret("apiToken") == "" {
		return cfg, "", errors.New("give the account's email and an API token")
	}
	types := []string{cfg.StringOr("serverType", "Server"), cfg.String("applicationType"), cfg.String("databaseType")}
	for _, t := range types {
		if t != "" && !safeName.MatchString(t) {
			return cfg, "", fmt.Errorf("the object type %q has characters an object type name cannot", t)
		}
	}
	values := map[string]any{"baseUrl": cfg.StringOr("apiUrl", "https://api.atlassian.com"), "auth": "basic", "username": cfg.String("email")}
	return derived(cfg, values, map[string]string{"password": cfg.Secret("apiToken")}), jiraAssetsDefinition(ws, types[0], types[1], types[2]), nil
}

func jiraAQL(name, ws, objectType string) string {
	aql, _ := json.Marshal(`objectType = "` + objectType + `"`)
	return fmt.Sprintf(`  - name: %s
    path: /jsm/assets/workspace/%s/v1/object/aql
    method: POST
    query: {includeAttributes: "true", maxResults: 100}
    body: {qlQuery: %s}
    items: values
    paginate: {type: offset, param: startAt, size: 100}
    flatten:
      - {path: attributes, key: objectTypeAttribute.name, value: "objectAttributeValues.0.displayValue", as: attr}
`, name, ws, string(aql))
}

func jiraAssetsDefinition(ws, serverType, appType, dbType string) string {
	req := "requests:\n" + jiraAQL("servers", ws, serverType)
	items := `items:
  - from: servers
    type: server
    key: "{globalId|or:id}"
    match: [serialNumber, name]
    fields:
      name: "{label|lower}"
      ipAddress: "{attr.ip_address}"
      os: "{attr.operating_system}"
      osVersion: "{attr.os_version}"
      serialNumber: "{attr.serial_number}"
      location: "{attr.location}"
      technicalOwner: "{attr.owner}"
`
	if appType != "" {
		req += jiraAQL("applications", ws, appType)
		items += `  - from: applications
    type: application
    key: "{globalId|or:id}"
    match: [name]
    fields:
      name: "{label}"
      description: "{attr.description}"
      vendor: "{attr.vendor}"
      businessOwner: "{attr.owner}"
`
	}
	if dbType != "" {
		req += jiraAQL("databases", ws, dbType)
		items += `  - from: databases
    type: database
    key: "{globalId|or:id}"
    match: [name]
    fields:
      name: "{label}"
      engine: "{attr.engine}"
      engineVersion: "{attr.version}"
`
	}
	return req + items
}

// ---- iTop -------------------------------------------------------------------

var itopClasses = []string{"Servers", "Virtual machines", "Application solutions", "Database servers"}

func itopManifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "itop", Title: "iTop", Category: "CMDB", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Servers, virtual machines, application solutions and database servers from Combodo iTop, with which server each database server runs on.",
		Types:       []string{"server", "application", "database"},
		Fields: append([]adapter.Field{
			{Key: "url", Label: "iTop address", Type: "url", Required: true, Group: "Connection", Placeholder: "https://itop.example.org"},
			{Key: "username", Label: "User name", Type: "text", Required: true, Group: "Connection"},
			{Key: "password", Label: "Password", Type: "secret", Required: true, Group: "Connection"},
			{Key: "classes", Label: "What to read", Type: "multiselect", Options: itopClasses, Default: []any{"Servers", "Virtual machines", "Application solutions", "Database servers"}, Group: "Scope"},
			{Key: "organisation", Label: "Organisation", Type: "text", Group: "Scope", Help: "Only this organisation's CIs; leave empty for all"},
			{Key: "includeObsolete", Label: "Include obsolete CIs", Type: "bool", Default: false, Group: "Scope"},
		}, advancedREST(itopDefinition(itopClasses, "", false))...),
		Permissions: []adapter.Permission{{Name: "REST Services User profile", Detail: "A user with the REST Services User profile and read access to the configuration items; basic authentication allowed for the REST API (allowed_login_types includes basic)"}},
		DocsURL:     "https://www.itophub.io/wiki/page?id=latest:advancedtopics:rest_json",
	}
}

func itopConfig(cfg adapter.Config) (adapter.Config, string, error) {
	base, err := requireHTTPS(cfg.String("url"), "iTop")
	if err != nil {
		return cfg, "", err
	}
	org := cfg.String("organisation")
	if org != "" && !safeName.MatchString(org) {
		return cfg, "", errors.New("the organisation name has characters iTop's query language would need escaping for")
	}
	classes := cfg.List("classes")
	if len(classes) == 0 {
		classes = itopClasses
	}
	return derived(cfg, map[string]any{"baseUrl": base, "auth": "basic"}, nil), itopDefinition(classes, org, cfg.Bool("includeObsolete")), nil
}

func itopGet(name, class, fields, org string, obsolete bool) string {
	var where []string
	if !obsolete {
		where = append(where, "status != 'obsolete'")
	}
	if org != "" {
		where = append(where, "org_name = '"+org+"'")
	}
	oql := "SELECT " + class
	if len(where) > 0 {
		oql += " WHERE " + strings.Join(where, " AND ")
	}
	j, _ := json.Marshal(map[string]any{"operation": "core/get", "class": class, "key": oql, "output_fields": fields})
	return fmt.Sprintf(`  - name: %s
    path: /webservices/rest.php
    query: {version: "1.3", json_data: "%s"}
    items: objects
`, name, yamlEscape(string(j)))
}

func itopDefinition(classes []string, org string, obsolete bool) string {
	has := func(c string) bool { return strings.Contains(strings.Join(classes, "|"), c) }
	req, items := "requests:\n", "items:\n"
	server := func(from string) string {
		return `  - from: ` + from + `
    type: server
    key: "ci:{key}"
    match: [serialNumber, name]
    fields:
      name: "{fields.name|lower}"
      ipAddress: "{fields.managementip}"
      os: "{fields.osfamily_name}"
      osVersion: "{fields.osversion_name}"
      cpu: "{fields.cpu|number}"
      location: "{fields.location_name}"
      serialNumber: "{fields.serialnumber}"
`
	}
	if has("Servers") {
		req += itopGet("servers", "Server", "name,managementip,osfamily_name,osversion_name,serialnumber,location_name,cpu,ram,status,org_name", org, obsolete)
		items += server("servers") + "      kind: Physical\n"
	}
	if has("Virtual machines") {
		req += itopGet("vms", "VirtualMachine", "name,managementip,osfamily_name,osversion_name,cpu,ram,status,org_name,virtualhost_name", org, obsolete)
		items += server("vms") + "      kind: Virtual machine\n"
	}
	if has("Application solutions") {
		req += itopGet("applications", "ApplicationSolution", "name,description,business_criticity,status,org_name", org, obsolete)
		items += `  - from: applications
    type: application
    key: "ci:{key}"
    match: [name]
    fields:
      name: "{fields.name}"
      description: "{fields.description}"
      criticality: "{fields.business_criticity|map:high=C1 Business critical;medium=C2 Important;low=C3 Supporting}"
`
	}
	if has("Database servers") {
		req += itopGet("databases", "DBServer", "name,software_name,status,org_name,system_id,system_name", org, obsolete)
		items += `  - from: databases
    type: database
    key: "ci:{key}"
    match: [name]
    fields:
      name: "{fields.name}"
      engine: "{fields.software_name}"
    relations:
      - {type: runs_on, toType: server, toKey: "ci:{fields.system_id}"}
`
	}
	return req + items
}

// ---- Freshservice -------------------------------------------------------------

func freshserviceManifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "freshservice", Title: "Freshservice", Category: "CMDB", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Servers from Freshservice's assets, by asset type, and the software it has discovered.",
		Types:       []string{"server", "application"},
		Fields: append([]adapter.Field{
			{Key: "domain", Label: "Freshservice address", Type: "url", Required: true, Group: "Connection", Placeholder: "https://yourtrust.freshservice.com"},
			{Key: "apiKey", Label: "API key", Type: "secret", Required: true, Group: "Connection", Help: "From your profile settings in Freshservice"},
			{Key: "serverTypes", Label: "Asset types that are servers", Type: "text", Default: "server", Group: "Scope", Help: "A pattern: asset types whose names contain it are read as servers"},
			{Key: "software", Label: "Read discovered software", Type: "bool", Default: true, Group: "Scope"},
		}, advancedREST(freshserviceDefinition("server", true))...),
		Permissions: []adapter.Permission{{Name: "Agent with asset read access", Detail: "An agent role that can view assets and software; its API key"}},
		DocsURL:     "https://api.freshservice.com/#assets",
	}
}

func freshserviceConfig(cfg adapter.Config) (adapter.Config, string, error) {
	base, err := requireHTTPS(cfg.String("domain"), "Freshservice")
	if err != nil {
		return cfg, "", err
	}
	if !strings.Contains(base, "://") {
		base = "https://" + base
	}
	pattern := cfg.StringOr("serverTypes", "server")
	if !safeName.MatchString(pattern) {
		return cfg, "", errors.New("the asset type pattern has characters it cannot")
	}
	software := true
	if v, set := cfg.Values["software"]; set {
		software = v == true
	}
	values := map[string]any{"baseUrl": base, "auth": "basic", "username": cfg.Secret("apiKey")}
	return derived(cfg, values, map[string]string{"password": "X"}), freshserviceDefinition(pattern, software), nil
}

func freshserviceDefinition(serverPattern string, software bool) string {
	d := `requests:
  - name: asset_types
    path: /api/v2/asset_types
    query: {per_page: 100}
    items: asset_types
    paginate: {type: page, param: page, size: 100}
    lookup: true
  - name: assets
    path: /api/v2/assets
    query: {include: type_fields, per_page: 100}
    items: assets
    paginate: {type: page, param: page, size: 100}
    join:
      - {request: asset_types, from: id, on: asset_type_id, value: name, as: assetType}
    flatten:
      - {path: type_fields, trimSuffix: "_[0-9]+$", as: tf}
`
	if software {
		d += `  - name: applications
    path: /api/v2/applications
    query: {per_page: 100}
    items: applications
    paginate: {type: page, param: page, size: 100}
`
	}
	d += `items:
  - from: assets
    type: server
    when: "assetType =~ '(?i)` + regexp.QuoteMeta(serverPattern) + `'"
    key: "asset:{id}"
    match: [serialNumber, name]
    fields:
      name: "{tf.hostname|or:name|lower}"
      ipAddress: "{tf.ip_address}"
      os: "{tf.os}"
      osVersion: "{tf.os_version}"
      serialNumber: "{tf.serial_number}"
      cpu: "{tf.cpu_core_count|number}"
      description: "{description}"
`
	if software {
		d += `  - from: applications
    type: application
    key: "software:{id}"
    match: [name]
    fields:
      name: "{name}"
      description: "{description}"
      users: "{user_count|number}"
      installedDevices: "{installation_count|number}"
`
	}
	return d
}

// ---- BMC Helix CMDB -----------------------------------------------------------

var helixClasses = []string{"Computer systems", "Applications", "Databases"}

func helixManifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "bmc-helix", Title: "BMC Helix CMDB", Category: "CMDB", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Computer systems, applications and databases from BMC Helix CMDB (or an on-premises BMC CMDB with the REST API), from one dataset.",
		Types:       []string{"server", "application", "database"},
		Fields: append([]adapter.Field{
			{Key: "url", Label: "REST API address", Type: "url", Required: true, Group: "Connection", Placeholder: "https://yourtrust-restapi.onbmc.com"},
			{Key: "username", Label: "User name", Type: "text", Required: true, Group: "Connection"},
			{Key: "password", Label: "Password", Type: "secret", Required: true, Group: "Connection"},
			{Key: "dataset", Label: "Dataset", Type: "text", Default: "BMC.ASSET", Group: "Scope", Help: "The production dataset is usually BMC.ASSET"},
			{Key: "classes", Label: "What to read", Type: "multiselect", Options: helixClasses, Default: []any{"Computer systems", "Applications", "Databases"}, Group: "Scope"},
		}, advancedREST(helixDefinition("BMC.ASSET", helixClasses))...),
		Permissions: []adapter.Permission{{Name: "CMDB Data View", Detail: "A user with the CMDB Data View role (read-only) and a fixed licence or read access to the REST API"}},
		DocsURL:     "https://docs.bmc.com/xwiki/bin/view/Service-Management/CMDB/",
	}
}

var datasetPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,80}$`)

func helixConfig(cfg adapter.Config) (adapter.Config, string, error) {
	base, err := requireHTTPS(cfg.String("url"), "BMC Helix")
	if err != nil {
		return cfg, "", err
	}
	ds := cfg.StringOr("dataset", "BMC.ASSET")
	if !datasetPattern.MatchString(ds) {
		return cfg, "", errors.New("the dataset should be letters, digits, dots and dashes")
	}
	classes := cfg.List("classes")
	if len(classes) == 0 {
		classes = helixClasses
	}
	values := map[string]any{"baseUrl": base, "auth": "login", "loginUrl": "/api/jwt/login", "headerName": "Authorization", "tokenPrefix": "AR-JWT "}
	return derived(cfg, values, nil), helixDefinition(ds, classes), nil
}

func helixRequest(name, ds, class, attrs string) string {
	return fmt.Sprintf(`  - name: %s
    path: /api/cmdb/v1.0/instances/%s/BMC.CORE/%s
    query: {attributes: "%s", num_matches: "true", limit: 500}
    items: instances
    paginate: {type: offset, param: offset, size: 500}
`, name, ds, class, attrs)
}

func helixDefinition(ds string, classes []string) string {
	has := func(c string) bool { return strings.Contains(strings.Join(classes, "|"), c) }
	req, items := "requests:\n", "items:\n"
	if has("Computer systems") {
		req += helixRequest("systems", ds, "BMC_ComputerSystem", "Name,HostName,Domain,SerialNumber,ManufacturerName,Model,isVirtual,ShortDescription,Site,InstanceId,MarkAsDeleted")
		items += `  - from: systems
    type: server
    when: "attributes.MarkAsDeleted != 'Yes'"
    key: "{attributes.InstanceId|or:instance_id}"
    match: [serialNumber, name]
    fields:
      name: "{attributes.HostName|or:attributes.Name|lower}"
      serialNumber: "{attributes.SerialNumber}"
      location: "{attributes.Site}"
      kind: "{attributes.isVirtual|map:Yes=Virtual machine;No=Physical;1=Virtual machine;0=Physical}"
      role: "{attributes.ShortDescription}"
`
	}
	if has("Applications") {
		req += helixRequest("applications", ds, "BMC_Application", "Name,ShortDescription,ManufacturerName,VersionNumber,InstanceId,MarkAsDeleted")
		items += `  - from: applications
    type: application
    when: "attributes.MarkAsDeleted != 'Yes'"
    key: "{attributes.InstanceId|or:instance_id}"
    match: [name]
    fields:
      name: "{attributes.Name}"
      description: "{attributes.ShortDescription}"
      vendor: "{attributes.ManufacturerName}"
      version: "{attributes.VersionNumber}"
`
	}
	if has("Databases") {
		req += helixRequest("databases", ds, "BMC_Database", "Name,ShortDescription,ManufacturerName,VersionNumber,InstanceId,MarkAsDeleted")
		items += `  - from: databases
    type: database
    when: "attributes.MarkAsDeleted != 'Yes'"
    key: "{attributes.InstanceId|or:instance_id}"
    match: [name]
    fields:
      name: "{attributes.Name}"
      engine: "{attributes.ManufacturerName}"
      engineVersion: "{attributes.VersionNumber}"
`
	}
	return req + items
}
