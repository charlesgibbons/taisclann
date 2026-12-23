package adapters

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

func init() {
	adapter.Register(entraAdapter{})
	adapter.Register(cartographyAdapter{})
}

// HTTPClient, when set, is used by adapters that call HTTP APIs. Tests use it
// to reach fake servers.
var HTTPClient *http.Client

func client(timeout time.Duration) *http.Client {
	if HTTPClient != nil {
		return HTTPClient
	}
	return httpClient(timeout)
}

// Entra ID

type entraAdapter struct{}

const entraSetup = `# Run in Azure Cloud Shell, or anywhere the Azure CLI is signed in as an
# administrator who can grant admin consent.
APP_ID=$(az ad app create --display-name "Taisclann discovery" --query appId -o tsv)
GRAPH=00000003-0000-0000-c000-000000000000
for P in Application.Read.All AuditLog.Read.All User.Read.All; do
  ROLE=$(az ad sp show --id $GRAPH --query "appRoles[?value=='$P'].id" -o tsv)
  az ad app permission add --id $APP_ID --api $GRAPH --api-permissions $ROLE=Role
done
az ad sp create --id $APP_ID
az ad app permission admin-consent --id $APP_ID
echo "Tenant ID: $(az account show --query tenantId -o tsv)"
echo "Client ID: $APP_ID"
# The client secret is printed once: paste it into Taisclann's wizard.
az ad app credential reset --id $APP_ID --display-name taisclann --years 1 --query password -o tsv`

func (entraAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "entra", Title: "Microsoft Entra ID", Category: "Identity", Version: "2.0.0", Status: "core", Runs: "collector",
		Description: "Enterprise applications and app registrations, who uses them by department, and when they were last used.",
		Types:       []string{"application", "saas", "organisation"},
		Fields: []adapter.Field{
			{Key: "tenantId", Label: "Tenant ID", Type: "text", Required: true, Group: "Connection", Placeholder: "00000000-0000-0000-0000-000000000000"},
			{Key: "clientId", Label: "Client (application) ID", Type: "text", Required: true, Group: "Connection"},
			{Key: "clientSecret", Label: "Client secret", Type: "secret", Required: true, Group: "Connection", Help: "The secret's value, not its ID"},
			{Key: "signInDays", Label: "Usage period (days)", Type: "number", Default: 30, Group: "Scope", Help: "Sign-ins over this many days give active users, last use and departments. 0 turns usage off."},
			{Key: "minDepartmentUsers", Label: "Minimum users per department", Type: "number", Default: 3, Group: "Scope", Help: "Departments with fewer active users of an app are not linked to it"},
			{Key: "includeMicrosoft", Label: "Include Microsoft's own apps", Type: "bool", Default: false, Group: "Scope"},
			{Key: "authorityUrl", Label: "Sign-in endpoint", Type: "url", Default: "https://login.microsoftonline.com", Group: "Advanced", Help: "Change only for national clouds"},
			{Key: "graphUrl", Label: "Graph endpoint", Type: "url", Default: "https://graph.microsoft.com", Group: "Advanced"},
		},
		Permissions: []adapter.Permission{
			{Name: "Application.Read.All", Detail: "Microsoft Graph application permission, with admin consent: lists enterprise applications"},
			{Name: "AuditLog.Read.All", Detail: "Reads sign-in logs for usage, last use and departments. Needs Entra ID P1 or P2"},
			{Name: "User.Read.All", Detail: "Reads users' departments"},
		},
		Setup: []adapter.Script{{Title: "Create the app registration (Azure CLI)", Language: "sh", Body: entraSetup}},
	}
}

func entraOptions(cfg adapter.Config) EntraOptions {
	return EntraOptions{
		TenantID: cfg.String("tenantId"), ClientID: cfg.String("clientId"), ClientSecret: cfg.Secret("clientSecret"),
		AuthorityURL: cfg.String("authorityUrl"), GraphURL: cfg.String("graphUrl"),
		SignInDays: cfg.Int("signInDays", 30), MinDeptUsers: cfg.Int("minDepartmentUsers", 3),
		IncludeMicrosoft: cfg.Bool("includeMicrosoft"), HTTP: client(2 * time.Minute),
	}
}

func (entraAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
	opt := entraOptions(cfg)
	if opt.AuthorityURL == "" {
		opt.AuthorityURL = "https://login.microsoftonline.com"
	}
	if opt.GraphURL == "" {
		opt.GraphURL = "https://graph.microsoft.com"
	}
	g := &graph{opt: opt, hc: opt.HTTP}
	if err := g.authenticate(ctx); err != nil {
		return []adapter.Check{{Name: "Sign in to Entra ID", OK: false, Detail: err.Error()}}
	}
	out := []adapter.Check{{Name: "Sign in to Entra ID", OK: true, Detail: "client credentials accepted"}}
	probe := func(name, path string) {
		n := 0
		err := g.list(ctx, path, 1, func(json.RawMessage) { n++ })
		if errors.Is(err, errForbidden) {
			err = errors.New("refused: grant this permission and admin consent")
		}
		out = append(out, check(name, err, "readable"))
	}
	probe("Application.Read.All", "/v1.0/servicePrincipals?$select=id&$top=1")
	probe("User.Read.All", "/v1.0/users?$select=id&$top=1")
	if opt.SignInDays > 0 {
		probe("AuditLog.Read.All", "/v1.0/auditLogs/signIns?$select=id&$top=1")
	}
	return out
}

func (entraAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	b, err := CollectEntra(ctx, entraOptions(cfg))
	if err != nil {
		return adapter.Result{}, err
	}
	return adapter.Result{Types: b.Types}, emitAll(out, b.Items)
}

// Cartography

type cartographyAdapter struct{}

func (cartographyAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "cartography", Title: "Cartography", Category: "Cloud", Version: "2.0.0", Status: "core", Runs: "collector",
		Description: "AWS, Azure and Google Cloud accounts, servers, databases and DNS records, from a Cartography Neo4j graph.",
		Types:       []string{"cloud_account", "server", "database", "dns_record"},
		Fields: []adapter.Field{
			{Key: "neo4jUrl", Label: "Neo4j HTTP URL", Type: "url", Required: true, Default: "http://neo4j:7474", Group: "Connection"},
			{Key: "database", Label: "Database", Type: "text", Default: "neo4j", Group: "Connection"},
			{Key: "user", Label: "User", Type: "text", Default: "neo4j", Group: "Connection", Help: "A read-only Neo4j user"},
			{Key: "password", Label: "Password", Type: "secret", Group: "Connection"},
			{Key: "providers", Label: "Clouds", Type: "multiselect", Options: []string{"aws", "azure", "gcp"}, Default: []any{"aws", "azure", "gcp"}, Group: "Scope"},
		},
		Permissions: []adapter.Permission{
			{Name: "Neo4j reader", Detail: "A Neo4j user with read access to the Cartography database"},
			{Name: "Cartography's own access", Detail: "AWS SecurityAudit; Azure Reader on subscriptions; Google Cloud Viewer or Security Reviewer. Cartography uses these, not Taisclann"},
		},
		Setup: []adapter.Script{{Title: "Create a read-only Neo4j user (Neo4j Enterprise)", Language: "cypher",
			Body: "CREATE USER taisclann SET PASSWORD 'choose-a-password' CHANGE NOT REQUIRED;\nGRANT ROLE reader TO taisclann;"}},
	}
}

func cartographyClient(cfg adapter.Config) *Neo4j {
	return &Neo4j{URL: cfg.StringOr("neo4jUrl", "http://neo4j:7474"), Database: cfg.StringOr("database", "neo4j"),
		User: cfg.StringOr("user", "neo4j"), Password: cfg.Secret("password"), HTTP: client(2 * time.Minute)}
}

func (cartographyAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
	n := cartographyClient(cfg)
	if _, err := n.Query(ctx, "RETURN 1 AS ok", nil); err != nil {
		return []adapter.Check{{Name: "Connect to Neo4j", OK: false, Detail: err.Error()}}
	}
	out := []adapter.Check{{Name: "Connect to Neo4j", OK: true, Detail: "query accepted"}}
	for _, p := range []struct{ name, label string }{{"aws", "AWSAccount"}, {"azure", "AzureSubscription"}, {"gcp", "GCPProject"}} {
		if !contains(cfg.List("providers"), p.name) && len(cfg.List("providers")) > 0 {
			continue
		}
		rows, err := n.Query(ctx, fmt.Sprintf("MATCH (a:%s) RETURN count(a) AS n", p.label), nil)
		detail := ""
		if err == nil && len(rows) > 0 {
			detail = str(rows[0]["n"]) + " found"
			if str(rows[0]["n"]) == "0" {
				err = fmt.Errorf("no %s nodes: has Cartography synced %s yet?", p.label, strings.ToUpper(p.name))
			}
		}
		out = append(out, check(strings.ToUpper(p.name)+" data in the graph", err, detail))
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func (cartographyAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	b, err := CollectCartography(ctx, cartographyClient(cfg), CartographyOptions{Providers: cfg.List("providers")})
	if err != nil {
		return adapter.Result{}, err
	}
	return adapter.Result{Types: b.Types}, emitAll(out, b.Items)
}
