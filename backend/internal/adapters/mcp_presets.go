package adapters

import (
	"context"
	"errors"
	"regexp"
	"strings"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// Connections set up for well-known MCP servers. Each is the generic MCP
// connection with its address, sign-in and a definition filled in; the
// definition can be replaced under Advanced. Tool names and argument names
// follow each server's documentation; argument spellings are matched to the
// tool's own (page_size or pageSize), and Test connection lists the
// arguments a tool takes when a call fails.

func init() {
	for _, p := range mcpPresets {
		adapter.Register(p)
	}
}

type mcpPreset struct {
	manifest   adapter.Manifest
	definition string
	// values turns the preset's settings into the generic connection's.
	values func(cfg adapter.Config) (map[string]any, error)
}

func (p mcpPreset) Manifest() adapter.Manifest {
	m := p.manifest
	m.Runs, m.Status, m.Version = "collector", "core", "1.0.0"
	m.Fields = append(append([]adapter.Field{}, m.Fields...),
		adapter.Field{Key: "definition", Label: "Tool calls and mapping (leave empty for the built-in one)", Type: "mapping", Group: "Advanced", Placeholder: p.definition},
		adapter.Field{Key: "timeoutSeconds", Label: "Timeout per call (seconds)", Type: "number", Default: 180, Group: "Advanced"},
	)
	return m
}

// placeholderRe finds ${setting} in a built-in definition.
var placeholderRe = regexp.MustCompile(`\$\{([a-zA-Z]+)\}`)

func (p mcpPreset) config(cfg adapter.Config) (adapter.Config, error) {
	v, err := p.values(cfg)
	if err != nil {
		return adapter.Config{}, err
	}
	def := cfg.String("definition")
	if strings.TrimSpace(def) == "" {
		def = placeholderRe.ReplaceAllStringFunc(p.definition, func(m string) string {
			return cfg.String(placeholderRe.FindStringSubmatch(m)[1])
		})
	}
	v["definition"] = def
	v["timeoutSeconds"] = cfg.Int("timeoutSeconds", 180)
	return adapter.Config{Values: v, Secrets: cfg.Secrets}, nil
}

func (p mcpPreset) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	c, err := p.config(cfg)
	if err != nil {
		return []adapter.Check{{Name: "Settings", OK: false, Detail: err.Error()}}
	}
	return mcpCheck(ctx, c)
}

func (p mcpPreset) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	c, err := p.config(cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	return mcpCollect(ctx, c, out)
}

var gcpParentRe = regexp.MustCompile(`^(projects|folders|organizations)/[A-Za-z0-9_.:-]+$`)

var mcpPresets = []mcpPreset{
	{
		manifest: adapter.Manifest{
			Name: "gcp-asset-mcp", Title: "Google Cloud (Asset Inventory MCP)", Category: "Cloud",
			Description: "Google Cloud's own hosted MCP server for Cloud Asset Inventory: virtual machines, Cloud SQL, GKE clusters and Cloud Run services across a project, folder or whole organisation.",
			Types:       []string{"server", "database", "cluster", "application"},
			Fields: []adapter.Field{
				{Key: "parent", Label: "What to read", Type: "text", Required: true, Group: "Connection", Placeholder: "organizations/123456789012",
					Help: "projects/PROJECT_ID, folders/NUMBER or organizations/NUMBER"},
				{Key: "serviceAccountKey", Label: "Service-account key (JSON)", Type: "secret", Required: true, Group: "Connection",
					Help: "A service account with Cloud Asset Viewer (roles/cloudasset.viewer) on what to read, and the MCP server enabled for its project"},
				{Key: "url", Label: "MCP server address", Type: "url", Default: "https://cloudasset.googleapis.com/mcp", Group: "Advanced"},
			},
			Permissions: []adapter.Permission{{Name: "roles/cloudasset.viewer", Detail: "Read-only access to Cloud Asset Inventory on the project, folder or organisation"}},
			DocsURL:     "https://docs.cloud.google.com/asset-inventory/docs/reference/mcp",
		},
		values: func(cfg adapter.Config) (map[string]any, error) {
			if !gcpParentRe.MatchString(cfg.String("parent")) {
				return nil, errors.New("what to read is projects/PROJECT_ID, folders/NUMBER or organizations/NUMBER")
			}
			return map[string]any{"transport": "http", "url": cfg.StringOr("url", "https://cloudasset.googleapis.com/mcp"), "auth": "google",
				"scope": "https://www.googleapis.com/auth/cloud-platform", "allowHttp": cfg.Bool("allowHttp")}, nil
		},
		definition: gcpAssetMCPDefinition,
	},
	{
		manifest: adapter.Manifest{
			Name: "servicenow-mcp", Title: "ServiceNow (CMDB MCP server)", Category: "CMDB",
			Description: "ServiceNow's own CMDB MCP server: application services and the servers in each one's service map, with what runs on what. Complements the ServiceNow CMDB connection, which reads the tables.",
			Types:       []string{"application", "server"},
			Fields: []adapter.Field{
				{Key: "url", Label: "MCP server address", Type: "url", Required: true, Group: "Connection", Placeholder: "https://example.service-now.com/…",
					Help: "From All > MCP Server Console > CMDB MCP Server on your instance"},
				{Key: "instance", Label: "Instance address", Type: "url", Required: true, Group: "Connection", Placeholder: "https://example.service-now.com"},
				{Key: "clientId", Label: "Client ID", Type: "text", Required: true, Group: "Connection",
					Help: "An OAuth inbound integration with the client credentials grant, for a service account with the Service Mapping MCP role"},
				{Key: "clientSecret", Label: "Client secret", Type: "secret", Required: true, Group: "Connection"},
				{Key: "maxServices", Label: "Service maps to read (most)", Type: "number", Default: 300, Group: "Advanced"},
			},
			Permissions: []adapter.Permission{{Name: "Service Mapping MCP role", Detail: "The CMDB MCP Server's tools are read-only; the account needs its Service Mapping MCP user role"}},
			DocsURL:     "https://www.servicenow.com/docs/r/guxhDnVk8OUAJKLm7WZsYA/hqsQmIBs1A6p9gb_3bRR_w",
		},
		values: func(cfg adapter.Config) (map[string]any, error) {
			inst := strings.TrimRight(cfg.String("instance"), "/")
			if !strings.HasPrefix(inst, "https://") && !cfg.Bool("allowHttp") {
				return nil, errors.New("the instance address starts https://")
			}
			return map[string]any{"transport": "http", "url": cfg.String("url"), "auth": "oauth2", "tokenUrl": inst + "/oauth_token.do",
				"clientId": cfg.String("clientId"), "allowHttp": cfg.Bool("allowHttp")}, nil
		},
		definition: serviceNowMCPDefinition,
	},
	{
		manifest: adapter.Manifest{
			Name: "netbox-mcp", Title: "NetBox (MCP server)", Category: "Inventory and CMDB",
			Description: "NetBox Labs' read-only MCP server: devices (servers and network devices) and virtual machines, with their sites, makes and models.",
			Types:       []string{"server", "network_device"},
			Fields: []adapter.Field{
				{Key: "url", Label: "MCP server address", Type: "url", Required: true, Group: "Connection", Placeholder: "https://netbox-mcp.example.org/mcp",
					Help: "Run netboxlabs/netbox-mcp-server with TRANSPORT=http, NETBOX_URL and a read-only NETBOX_TOKEN"},
				{Key: "token", Label: "MCP server token (MCP_AUTH_TOKEN)", Type: "secret", Group: "Connection", Help: "Leave empty if the server has none"},
				{Key: "allowHttp", Label: "Allow plain http:// (inside your network)", Type: "bool", Default: false, Group: "Advanced"},
			},
			Permissions: []adapter.Permission{{Name: "Read-only NetBox token", Detail: "The server only reads; give it a NetBox token that can only read too"}},
			DocsURL:     "https://github.com/netboxlabs/netbox-mcp-server",
		},
		values: func(cfg adapter.Config) (map[string]any, error) {
			auth := "none"
			if cfg.Secret("token") != "" {
				auth = "bearer"
			}
			return map[string]any{"transport": "http", "url": cfg.String("url"), "auth": auth, "allowHttp": cfg.Bool("allowHttp")}, nil
		},
		definition: netBoxMCPDefinition,
	},
	{
		manifest: adapter.Manifest{
			Name: "cloudquery-mcp", Title: "CloudQuery (MCP server)", Category: "Cloud",
			Description: "CloudQuery's MCP server over the database CloudQuery syncs into: AWS instances and databases, Azure and Google Cloud virtual machines. Tables your sync lacks are skipped.",
			Types:       []string{"server", "database"},
			Fields: []adapter.Field{
				{Key: "transport", Label: "How to reach the MCP server", Type: "select", Options: []string{"stdio", "http"}, Default: "stdio", Group: "Connection",
					Help: "stdio: the collector starts cq-platform-mcp (allowed in its " + MCPServersEnv + " setting as cloudquery). http: a server started with HTTP_ADDRESS"},
				{Key: "server", Label: "Local server name", Type: "text", Default: "cloudquery", ShowIf: "transport=stdio", Group: "Connection"},
				{Key: "environment", Label: "CloudQuery's database (one NAME=value a line)", Type: "secret", ShowIf: "transport=stdio", Group: "Connection",
					Placeholder: "POSTGRES_CONNECTION_STRING=postgres://reader:…@cloudquery-db:5432/cloudquery", Help: "Sealed to the collector; use a read-only database user"},
				{Key: "url", Label: "MCP server address", Type: "url", ShowIf: "transport=http", Group: "Connection", Placeholder: "https://cloudquery-mcp.example.org/mcp"},
				{Key: "token", Label: "Token (if the server needs one)", Type: "secret", ShowIf: "transport=http", Group: "Connection"},
			},
			Permissions: []adapter.Permission{{Name: "Read-only database user", Detail: "The server runs SQL against CloudQuery's database: connect it as a user that can only read"}},
			DocsURL:     "https://www.cloudquery.io/docs/platform/features/mcp-server",
		},
		values: func(cfg adapter.Config) (map[string]any, error) {
			v := map[string]any{"transport": cfg.StringOr("transport", "stdio"), "server": cfg.StringOr("server", "cloudquery"), "url": cfg.String("url"), "auth": "none",
				"allowHttp": cfg.Bool("allowHttp")}
			if cfg.Secret("token") != "" {
				v["auth"] = "bearer"
			}
			return v, nil
		},
		definition: cloudQueryMCPDefinition,
	},
}

const gcpAssetMCPDefinition = `calls:
  - name: assets
    tool: list_assets
    arguments:
      parent: "${parent}"
      asset_types:
        - compute.googleapis.com/Instance
        - sqladmin.googleapis.com/Instance
        - container.googleapis.com/Cluster
        - run.googleapis.com/Service
      content_type: RESOURCE
    page: {limit: page_size, size: 500, token: page_token, next: "next_page_token|nextPageToken"}
    items: assets
items:
  - from: assets
    type: server
    when: "asset_type == 'compute.googleapis.com/Instance' or assetType == 'compute.googleapis.com/Instance'"
    key: "gcp:{name}"
    match: [cloudResourceId, name]
    fields:
      name: "{resource.data.name}"
      kind: Cloud instance
      cloudResourceId: "{name}"
      location: "{resource.location|or:resource.data.zone}"
      cloudState: "{resource.data.status}"
      instanceType: "{resource.data.machineType}"
  - from: assets
    type: database
    when: "asset_type == 'sqladmin.googleapis.com/Instance' or assetType == 'sqladmin.googleapis.com/Instance'"
    key: "gcp:{name}"
    match: [name]
    fields:
      name: "{resource.data.name}"
      engine: "{resource.data.databaseVersion}"
  - from: assets
    type: cluster
    when: "asset_type == 'container.googleapis.com/Cluster' or assetType == 'container.googleapis.com/Cluster'"
    key: "gcp:{name}"
    match: [name]
    fields:
      name: "{resource.data.name}"
      kind: Kubernetes
      version: "{resource.data.currentMasterVersion}"
      location: "{resource.location}"
  - from: assets
    type: application
    when: "asset_type == 'run.googleapis.com/Service' or assetType == 'run.googleapis.com/Service'"
    key: "gcp:{name}"
    match: [name]
    fields:
      name: "{resource.data.metadata.name|or:resource.data.name}"
      hosting: PaaS
      platform: Cloud Run
      vendor: Google Cloud
complete: true`

const serviceNowMCPDefinition = `calls:
  - name: services
    tool: get_all_application_service_names
    arguments: {include_inactive: false}
    page: {limit: limit, size: 800, offset: offset, next: next_offset, more: has_more}
  - name: topology
    tool: get_application_service_topology
    each: services
    maxEach: ${maxServices}
    argument: "{sys_id|or:system_id|or:name|or:service_name}"
items:
  - from: services
    type: application
    key: "sn:{sys_id|or:system_id|or:name}"
    match: [name]
    fields:
      name: "{name|or:service_name}"
  - from: topology
    type: server
    when: "ci_class =~ '(?i)server' or class =~ '(?i)server' or sys_class_name =~ '(?i)server'"
    key: "sn:ci:{ci_name|or:name}"
    match: [name]
    fields:
      name: "{ci_name|or:name}"
  - from: topology
    type: application
    when: "ci_class =~ '(?i)server' or class =~ '(?i)server' or sys_class_name =~ '(?i)server'"
    key: "sn:{_from.sys_id|or:_from.system_id|or:_from.name}"
    match: [name]
    fields:
      name: "{_from.name|or:_from.service_name}"
    relations:
      - {type: runs_on, toType: server, toKey: "sn:ci:{ci_name|or:name}"}
complete: false`

const netBoxMCPDefinition = `calls:
  - name: devices
    tool: netbox_get_objects
    arguments: {object_type: dcim.device, filters: {}}
    page: {limit: limit, size: 100, offset: offset}
  - name: vms
    tool: netbox_get_objects
    arguments: {object_type: virtualization.virtualmachine, filters: {}}
    page: {limit: limit, size: 100, offset: offset}
items:
  - from: devices
    type: network_device
    when: "role.name =~ '(?i)switch|router|firewall|load|wireless|access' or device_role.name =~ '(?i)switch|router|firewall|load|wireless|access'"
    key: "netbox:device:{id}"
    match: [name]
    fields:
      name: "{name}"
      kind: "{role.name|or:device_role.name}"
      make: "{device_type.manufacturer.name}"
      managementIp: "{primary_ip.address|or:primary_ip4.address}"
      location: "{site.name}"
  - from: devices
    type: server
    when: "role.name !~ '(?i)switch|router|firewall|load|wireless|access' and device_role.name !~ '(?i)switch|router|firewall|load|wireless|access'"
    key: "netbox:device:{id}"
    match: [serialNumber, name]
    fields:
      name: "{name}"
      kind: Physical server
      role: "{role.name|or:device_role.name}"
      serialNumber: "{serial}"
      ipAddress: "{primary_ip.address|or:primary_ip4.address}"
      os: "{platform.name}"
      location: "{site.name}"
  - from: vms
    type: server
    key: "netbox:vm:{id}"
    match: [name]
    fields:
      name: "{name}"
      kind: Virtual machine
      role: "{role.name}"
      ipAddress: "{primary_ip.address|or:primary_ip4.address}"
      os: "{platform.name}"
      cpu: "{vcpus|number}"
      memoryGb: "{memory|number}"
      location: "{site.name|or:cluster.name}"
complete: true`

const cloudQueryMCPDefinition = `calls:
  - name: ec2
    tool: execute-postgres-query
    optional: true
    argument: >
      select instance_id, tags->>'Name' as name, instance_type, private_ip_address,
      platform_details, region, state->>'Name' as state, arn from aws_ec2_instances
  - name: rds
    tool: execute-postgres-query
    optional: true
    argument: >
      select db_instance_identifier, engine, engine_version, storage_encrypted,
      allocated_storage, region, arn from aws_rds_instances
  - name: azurevms
    tool: execute-postgres-query
    optional: true
    argument: select id, name, location from azure_compute_virtual_machines
  - name: gcpvms
    tool: execute-postgres-query
    optional: true
    argument: select self_link, name, zone, machine_type, status from gcp_compute_instances
items:
  - from: ec2
    type: server
    key: "aws:{arn|or:instance_id}"
    match: [cloudResourceId, name]
    fields:
      name: "{name|or:instance_id}"
      kind: Cloud instance
      cloudResourceId: "{instance_id}"
      ipAddress: "{private_ip_address}"
      os: "{platform_details}"
      instanceType: "{instance_type}"
      cloudState: "{state}"
      location: "{region}"
  - from: rds
    type: database
    key: "aws:{arn|or:db_instance_identifier}"
    match: [name]
    fields:
      name: "{db_instance_identifier}"
      engine: "{engine}"
      engineVersion: "{engine_version}"
      sizeGb: "{allocated_storage|number}"
      encryptedAtRest: "{storage_encrypted|bool}"
  - from: azurevms
    type: server
    key: "azure:{id|lower}"
    match: [cloudResourceId, name]
    fields:
      name: "{name}"
      kind: Cloud instance
      cloudResourceId: "{id}"
      location: "{location}"
  - from: gcpvms
    type: server
    key: "gcp:{self_link}"
    match: [name]
    fields:
      name: "{name}"
      kind: Cloud instance
      cloudResourceId: "{self_link}"
      instanceType: "{machine_type}"
      cloudState: "{status}"
      location: "{zone}"
complete: true`
