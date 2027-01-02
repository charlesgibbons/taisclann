package adapters

import (
	"errors"
	"strings"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// Asset aggregators: Axonius and Flexera One, which already gather devices
// and software from many tools. Both are REST presets whose definitions
// were written from the vendors' API documentation: check them against
// your own instance (its API reference), and adjust the definition under
// Advanced if your fields differ.

func init() {
	adapter.Register(restPreset{name: "axonius", build: axoniusConfig, manifest: axoniusManifest})
	adapter.Register(restPreset{name: "flexera", build: flexeraConfig, manifest: flexeraManifest})
}

func axoniusManifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "axonius", Title: "Axonius", Category: "Aggregators", Version: "0.9.0", Status: "experimental", Runs: "collector",
		Description: "Devices Axonius has correlated from all its adapters: host names, operating systems, addresses and when last seen.",
		Types:       []string{"server"},
		Fields: append([]adapter.Field{
			{Key: "url", Label: "Axonius address", Type: "url", Required: true, Group: "Connection", Placeholder: "https://axonius.example.org"},
			{Key: "apiKey", Label: "API key", Type: "secret", Required: true, Group: "Connection", Help: "A service account with API access (Settings > API Keys)"},
			{Key: "apiSecret", Label: "API secret", Type: "secret", Required: true, Group: "Connection"},
			{Key: "query", Label: "Only devices matching (AQL)", Type: "text", Group: "Scope", Help: "Leave empty for servers: an operating system type of Windows Server or Linux"},
		}, advancedREST(axoniusDefinition(""))...),
		Permissions: []adapter.Permission{{Name: "API access", Detail: "A service account whose role has API access and can view devices"}},
		DocsURL:     "https://docs.axonius.com/docs/axonius-rest-api",
	}
}

func axoniusConfig(cfg adapter.Config) (adapter.Config, string, error) {
	base, err := requireHTTPS(cfg.String("url"), "Axonius")
	if err != nil {
		return cfg, "", err
	}
	if cfg.Secret("apiKey") == "" || cfg.Secret("apiSecret") == "" {
		return cfg, "", errors.New("give the API key and secret")
	}
	return derived(cfg, map[string]any{"baseUrl": strings.TrimRight(base, "/"), "auth": "none"}, nil), axoniusDefinition(cfg.String("query")), nil
}

func axoniusDefinition(query string) string {
	q := strings.ReplaceAll(query, `"`, `\"`)
	return `requests:
  - name: devices
    method: POST
    path: /api/v2/assets/devices
    headers: {api-key: "${secret:apiKey}", api-secret: "${secret:apiSecret}"}
    body:
      query: "` + q + `"
      fields: [specific_data.data.hostname, specific_data.data.name, specific_data.data.os.type, specific_data.data.os.distribution,
               specific_data.data.network_interfaces.ips, specific_data.data.last_seen, internal_axon_id]
      page: {limit: 500, offset: 0}
    items: assets
    paginate: {type: body-offset, size: 500, set: {page.offset: "{cursor}"}}
items:
  - from: devices
    type: server
    key: "axonius:{internal_axon_id}"
    match: [name]
    fields:
      name: "{specific_data.data.hostname|or:specific_data.data.name|lower}"
      os: "{specific_data.data.os.type}"
      osVersion: "{specific_data.data.os.distribution}"
      ipAddress: "{specific_data.data.network_interfaces.ips}"
`
}

func flexeraManifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "flexera", Title: "Flexera One (IT Visibility)", Category: "Aggregators", Version: "0.9.0", Status: "experimental", Runs: "collector",
		Description: "Devices and their normalised software from Flexera One IT Visibility.",
		Types:       []string{"server"},
		Fields: append([]adapter.Field{
			{Key: "region", Label: "Flexera One zone", Type: "select", Options: []string{"eu", "us"}, Default: "eu", Group: "Connection"},
			{Key: "orgId", Label: "Organization ID", Type: "text", Required: true, Group: "Connection"},
			{Key: "refreshToken", Label: "API refresh token", Type: "secret", Required: true, Group: "Connection",
				Help: "From Flexera One: User settings > API Credentials. A service account's is better than a person's"},
			{Key: "apiUrl", Label: "API address (if not the zone's)", Type: "url", Group: "Advanced"},
			{Key: "loginUrl", Label: "Sign-in address (if not the zone's)", Type: "url", Group: "Advanced"},
		}, advancedREST(flexeraDefinition())...),
		Permissions: []adapter.Permission{{Name: "View IT assets & call APIs", Detail: "The Flexera One role that lets the token read IT Visibility"}},
		DocsURL:     "https://developer.flexera.com/docs/page/authentication",
	}
}

func flexeraHosts(region string) (login, api string) {
	switch region {
	case "us":
		return "https://login.flexera.com", "https://api.flexera.com"
	}
	return "https://login.flexera.eu", "https://api.flexera.eu"
}

func flexeraConfig(cfg adapter.Config) (adapter.Config, string, error) {
	org := strings.TrimSpace(cfg.String("orgId"))
	if org == "" || !safeName.MatchString(org) {
		return cfg, "", errors.New("give the organization ID")
	}
	login, api := flexeraHosts(cfg.StringOr("region", "eu"))
	if u := strings.TrimRight(cfg.String("apiUrl"), "/"); u != "" {
		api = u
	}
	if u := strings.TrimRight(cfg.String("loginUrl"), "/"); u != "" {
		login = u
	}
	values := map[string]any{"baseUrl": api + "/graphql/v1/orgs/" + org, "auth": "oauth2", "oauthGrant": "refresh_token", "tokenUrl": login + "/oidc/token"}
	return derived(cfg, values, nil), flexeraDefinition(), nil
}

func flexeraDefinition() string {
	return `requests:
  - name: devices
    method: POST
    path: /graphql
    body:
      query: "query($offset: Int) { devices(limit: 500, offset: $offset) { deviceId name operatingSystem operatingSystemVersion ipAddress serialNumber } }"
      variables: {offset: 0}
    items: data.devices
    paginate: {type: body-offset, size: 500, set: {variables.offset: "{cursor}"}}
items:
  - from: devices
    type: server
    key: "flexera:{deviceId}"
    match: [serialNumber, name]
    fields:
      name: "{name|lower}"
      os: "{operatingSystem}"
      osVersion: "{operatingSystemVersion}"
      ipAddress: "{ipAddress}"
      serialNumber: "{serialNumber}"
`
}
