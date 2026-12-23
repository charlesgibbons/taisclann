package adapters

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/goccy/go-yaml"
	"github.com/lib/pq"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// Steampipe adapter: SQL over Steampipe's Postgres endpoint, which reaches
// hundreds of APIs through Steampipe's plugins. Each query's rows are mapped
// like any other rows. Queries run in read-only transactions with a timeout.
//
// Presets cover common tables; their column names come from the plugins'
// own table definitions (turbot/steampipe-plugin-aws, -azure, -gcp).

func init() { adapter.Register(steampipeAdapter{}) }

type steampipeAdapter struct{}

type spQuery struct {
	Name  string         `json:"name"`
	SQL   string         `json:"sql"`
	Items []adapter.Rule `json:"items"`
}

type spPreset struct {
	Title string
	Table string // checked for existence
	Query spQuery
}

func rule(typ, key string, match []string, fields map[string]any, rels ...adapter.RelationRule) adapter.Rule {
	return adapter.Rule{Type: typ, Key: key, Match: match, Fields: fields, Relations: rels}
}

var steampipePresets = map[string]spPreset{
	"aws_ec2_instance": {Title: "AWS EC2 instances", Table: "aws_ec2_instance", Query: spQuery{
		SQL: `select instance_id, instance_type, instance_state, private_ip_address, public_ip_address, platform_details,
  launch_time, account_id, region, arn, coalesce(tags ->> 'Name', instance_id) as display_name
from aws_ec2_instance`,
		Items: []adapter.Rule{
			rule("server", "aws:ec2:{instance_id}", []string{"cloudResourceId", "name"}, map[string]any{
				"name": "{display_name}", "kind": "Cloud instance", "os": "{platform_details}", "instanceType": "{instance_type}",
				"ipAddress": "{private_ip_address}", "publicIp": "{public_ip_address}", "cloudState": "{instance_state}",
				"location": "{region}", "cloudResourceId": "{instance_id}", "launched": "{launch_time|date}"},
				adapter.RelationRule{Type: "hosted_in", ToType: "cloud_account", ToKey: "aws:account:{account_id}"}),
			rule("cloud_account", "aws:account:{account_id}", []string{"accountId"}, map[string]any{
				"name": "AWS {account_id}", "provider": "AWS", "accountId": "{account_id}"}),
		}}},
	"aws_rds_db_instance": {Title: "AWS RDS databases", Table: "aws_rds_db_instance", Query: spQuery{
		SQL: `select db_instance_identifier, arn, engine, engine_version, class, endpoint_address, publicly_accessible,
  storage_encrypted, account_id, region
from aws_rds_db_instance`,
		Items: []adapter.Rule{
			rule("database", "aws:rds:{arn}", []string{"cloudResourceId", "name"}, map[string]any{
				"name": "{db_instance_identifier}", "engine": "{engine}", "engineVersion": "{engine_version}", "instanceType": "{class}",
				"endpoint": "{endpoint_address}", "publiclyAccessible": "{publicly_accessible|bool}", "encryptedAtRest": "{storage_encrypted|bool}",
				"location": "{region}", "cloudResourceId": "{arn}"},
				adapter.RelationRule{Type: "hosted_in", ToType: "cloud_account", ToKey: "aws:account:{account_id}"}),
			rule("cloud_account", "aws:account:{account_id}", []string{"accountId"}, map[string]any{
				"name": "AWS {account_id}", "provider": "AWS", "accountId": "{account_id}"}),
		}}},
	"azure_compute_virtual_machine": {Title: "Azure virtual machines", Table: "azure_compute_virtual_machine", Query: spQuery{
		SQL: `select id, coalesce(computer_name, name) as display_name, size, os_type, os_name, os_version, power_state,
  private_ips, public_ips, resource_group, subscription_id, region
from azure_compute_virtual_machine`,
		Items: []adapter.Rule{
			rule("server", "azure:vm:{id|lower}", []string{"cloudResourceId", "name"}, map[string]any{
				"name": "{display_name}", "kind": "Cloud instance", "os": "{os_name} {os_version}", "instanceType": "{size}",
				"ipAddress": "{private_ips|first}", "publicIp": "{public_ips|first}", "cloudState": "{power_state}",
				"location": "{region}", "resourceGroup": "{resource_group}", "cloudResourceId": "{id}"},
				adapter.RelationRule{Type: "hosted_in", ToType: "cloud_account", ToKey: "azure:account:{subscription_id}"}),
			rule("cloud_account", "azure:account:{subscription_id}", []string{"accountId"}, map[string]any{
				"name": "Azure {subscription_id}", "provider": "Azure", "accountId": "{subscription_id}"}),
		}}},
	"aws_route53_record": {Title: "AWS Route 53 DNS records", Table: "aws_route53_record", Query: spQuery{
		SQL: `select rtrim(name, '.') as fqdn, type, zone_id, coalesce(set_identifier, '') as set_identifier, ttl,
  array_to_string(array(select jsonb_array_elements_text(coalesce(records, '[]'::jsonb))), ', ') as value,
  alias_target ->> 'DNSName' as alias, account_id
from aws_route53_record`,
		Items: []adapter.Rule{
			rule("dns_record", "aws:route53:{zone_id}:{fqdn}:{type}:{set_identifier}", []string{"name"}, map[string]any{
				"name": "{fqdn|lower}", "recordType": "{type}", "value": "{value}", "alias": "{alias}", "ttl": "{ttl|number}", "zone": "{zone_id}"},
				adapter.RelationRule{Type: "hosted_in", ToType: "cloud_account", ToKey: "aws:account:{account_id}"}),
			rule("cloud_account", "aws:account:{account_id}", []string{"accountId"}, map[string]any{
				"name": "AWS {account_id}", "provider": "AWS", "accountId": "{account_id}"}),
		}}},
	"gcp_sql_database_instance": {Title: "Google Cloud SQL instances", Table: "gcp_sql_database_instance", Query: spQuery{
		SQL: `select name, database_version, split_part(database_version, '_', 1) as engine,
  substr(database_version, length(split_part(database_version, '_', 1)) + 2) as engine_version,
  state, machine_type, location, project, ip_addresses -> 0 ->> 'ipAddress' as ip
from gcp_sql_database_instance`,
		Items: []adapter.Rule{
			rule("database", "gcp:sql:{project}:{name}", []string{"cloudResourceId", "name"}, map[string]any{
				"name": "{name}", "engine": "{engine}", "engineVersion": "{engine_version}", "instanceType": "{machine_type}",
				"endpoint": "{ip}", "cloudState": "{state}", "location": "{location}", "cloudResourceId": "{project}:{name}"},
				adapter.RelationRule{Type: "hosted_in", ToType: "cloud_account", ToKey: "gcp:account:{project}"}),
			rule("cloud_account", "gcp:account:{project}", []string{"accountId"}, map[string]any{
				"name": "{project}", "provider": "Google Cloud", "accountId": "{project}"}),
		}}},
	"gcp_compute_instance": {Title: "Google Cloud instances", Table: "gcp_compute_instance", Query: spQuery{
		SQL: `select id, name, machine_type_name, status, zone_name, project, self_link,
  network_interfaces -> 0 ->> 'networkIP' as private_ip
from gcp_compute_instance`,
		Items: []adapter.Rule{
			rule("server", "gcp:instance:{id}", []string{"cloudResourceId", "name"}, map[string]any{
				"name": "{name}", "kind": "Cloud instance", "instanceType": "{machine_type_name}", "ipAddress": "{private_ip}",
				"cloudState": "{status}", "location": "{zone_name}", "cloudResourceId": "{id}"},
				adapter.RelationRule{Type: "hosted_in", ToType: "cloud_account", ToKey: "gcp:account:{project}"}),
			rule("cloud_account", "gcp:account:{project}", []string{"accountId"}, map[string]any{
				"name": "{project}", "provider": "Google Cloud", "accountId": "{project}"}),
		}}},
}

// SteampipePresetNames lists the presets, for the form.
func SteampipePresetNames() []string {
	out := make([]string, 0, len(steampipePresets))
	for k := range steampipePresets {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

const steampipeExample = `queries:
  - name: m365_users_by_department
    sql: |
      select department, count(*) as users
      from azuread_user where department is not null
      group by department
    items:
      - type: organisation
        key: "entra:department:{department|lower}"
        match: [name]
        fields: {name: "{department}", kind: Business unit, headcount: "{users|number}"}`

func (steampipeAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "steampipe", Title: "Steampipe", Category: "Generic", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "SQL over Steampipe, which reaches hundreds of cloud and SaaS APIs through its plugins. Use the presets or write your own queries.",
		Types:       []string{"any"},
		Fields: []adapter.Field{
			{Key: "host", Label: "Host", Type: "text", Required: true, Default: "steampipe", Group: "Connection", Help: "Where `steampipe service start` is running"},
			{Key: "port", Label: "Port", Type: "number", Default: 9193, Group: "Connection"},
			{Key: "database", Label: "Database", Type: "text", Default: "steampipe", Group: "Connection"},
			{Key: "user", Label: "User", Type: "text", Default: "steampipe", Group: "Connection"},
			{Key: "password", Label: "Password", Type: "secret", Required: true, Group: "Connection", Help: "Shown by `steampipe service status --show-password`"},
			{Key: "sslMode", Label: "TLS", Type: "select", Options: []string{"require", "verify-full", "disable"}, Default: "require", Group: "Connection",
				Help: "require encrypts without checking Steampipe's self-signed certificate; verify-full also checks it"},
			{Key: "presets", Label: "Presets", Type: "multiselect", Options: SteampipePresetNames(), Group: "Scope"},
			{Key: "queries", Label: "Your own queries", Type: "mapping", Group: "Mapping", Placeholder: steampipeExample},
			{Key: "timeoutSeconds", Label: "Query timeout (seconds)", Type: "number", Default: 300, Group: "Advanced"},
		},
		Permissions: []adapter.Permission{
			{Name: "Steampipe service password", Detail: "Taisclann only runs SELECT queries, in read-only transactions"},
			{Name: "Each plugin's own credentials", Detail: "Configured in Steampipe's connection files, with read-only access (for example AWS ReadOnlyAccess or SecurityAudit)"},
		},
		Setup: []adapter.Script{{Title: "Run Steampipe as a service in a container", Language: "sh", Body: `docker run -d --name steampipe -p 127.0.0.1:9193:9193 \
  -v steampipe-config:/home/steampipe/.steampipe/config \
  ghcr.io/turbot/steampipe service start --foreground --database-listen network
docker exec steampipe steampipe plugin install aws azure gcp
docker exec steampipe steampipe service status --show-password`}},
	}
}

func steampipeQueries(cfg adapter.Config) ([]spQuery, error) {
	var qs []spQuery
	for _, p := range cfg.List("presets") {
		pr, ok := steampipePresets[p]
		if !ok {
			return nil, fmt.Errorf("unknown preset %q", p)
		}
		q := pr.Query
		q.Name = p
		qs = append(qs, q)
	}
	if text := cfg.String("queries"); text != "" {
		var raw any
		if err := yaml.Unmarshal([]byte(text), &raw); err != nil {
			return nil, fmt.Errorf("queries are not valid YAML: %s", strings.SplitN(err.Error(), "\n", 2)[0])
		}
		var def struct {
			Queries []spQuery `json:"queries"`
		}
		if err := adapter.Remarshal(adapter.Normalise(raw), &def); err != nil {
			return nil, fmt.Errorf("queries: %v", err)
		}
		for i, q := range def.Queries {
			if q.Name == "" {
				q.Name = fmt.Sprintf("query%d", i+1)
			}
			if strings.TrimSpace(q.SQL) == "" {
				return nil, fmt.Errorf("query %s has no sql", q.Name)
			}
			if err := (adapter.Mapping{Items: q.Items}).Check(); err != nil {
				return nil, fmt.Errorf("query %s: %v", q.Name, err)
			}
			qs = append(qs, q)
		}
	}
	if len(qs) == 0 {
		return nil, errors.New("choose at least one preset or write a query")
	}
	return qs, nil
}

func steampipeDB(cfg adapter.Config) (*sql.DB, error) {
	q := func(s string) string { return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'" }
	dsn := fmt.Sprintf("host=%s port=%d dbname=%s user=%s password=%s sslmode=%s connect_timeout=15 application_name=taisclann",
		q(cfg.StringOr("host", "steampipe")), cfg.Int("port", 9193), q(cfg.StringOr("database", "steampipe")),
		q(cfg.StringOr("user", "steampipe")), q(cfg.Secret("password")), q(cfg.StringOr("sslMode", "require")))
	conn, err := pq.NewConnector(dsn)
	if err != nil {
		return nil, err
	}
	db := sql.OpenDB(conn)
	db.SetMaxOpenConns(2)
	return db, nil
}

// runQuery runs one query read-only and passes each row to fn.
func runQuery(ctx context.Context, db *sql.DB, query string, timeout time.Duration, limit int, fn func(map[string]any) error) error {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, fmt.Sprintf("set local statement_timeout = %d", timeout.Milliseconds())); err != nil {
		return err
	}
	if limit > 0 {
		query = fmt.Sprintf("select * from (%s) as q limit %d", strings.TrimRight(strings.TrimSpace(query), ";"), limit)
	}
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return err
	}
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return err
		}
		row := make(map[string]any, len(cols))
		for i, c := range cols {
			row[c] = sqlValue(vals[i])
		}
		if err := fn(row); err != nil {
			return err
		}
	}
	return rows.Err()
}

// sqlValue converts a driver value: JSON(B) columns arrive as bytes.
func sqlValue(v any) any {
	switch t := v.(type) {
	case []byte:
		s := strings.TrimSpace(string(t))
		if s != "" && (s[0] == '{' || s[0] == '[') {
			var x any
			if json.Unmarshal(t, &x) == nil {
				return x
			}
		}
		return string(t)
	case time.Time:
		return t.UTC().Format(time.RFC3339)
	case int64:
		return float64(t)
	}
	return v
}

func (steampipeAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, 90*time.Second)
	defer cancel()
	qs, err := steampipeQueries(cfg)
	if err != nil {
		return []adapter.Check{{Name: "Queries", OK: false, Detail: err.Error()}}
	}
	db, err := steampipeDB(cfg)
	if err != nil {
		return []adapter.Check{{Name: "Connect to Steampipe", OK: false, Detail: err.Error()}}
	}
	defer db.Close()
	if err := runQuery(ctx, db, "select 1", 15*time.Second, 0, func(map[string]any) error { return nil }); err != nil {
		return []adapter.Check{{Name: "Connect to Steampipe", OK: false, Detail: err.Error()}}
	}
	out := []adapter.Check{{Name: "Connect to Steampipe", OK: true, Detail: "connected, read-only"}}
	for _, p := range cfg.List("presets") {
		pr := steampipePresets[p]
		found := false
		_ = runQuery(ctx, db, "select 1 from information_schema.tables where table_name = '"+pr.Table+"' limit 1", 15*time.Second, 0,
			func(map[string]any) error { found = true; return nil })
		var e error
		if !found {
			e = fmt.Errorf("table %s not found: install its plugin (steampipe plugin install %s)", pr.Table, strings.SplitN(pr.Table, "_", 2)[0])
		}
		out = append(out, check(pr.Title, e, "table available"))
	}
	for _, q := range qs {
		n := 0
		err := runQuery(ctx, db, q.SQL, time.Minute, 1, func(map[string]any) error { n++; return nil })
		detail := "runs"
		if err == nil && n == 0 {
			detail = "runs, but returned no rows"
		}
		out = append(out, check("Query "+q.Name, err, detail))
	}
	return out
}

func (steampipeAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	qs, err := steampipeQueries(cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	db, err := steampipeDB(cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	defer db.Close()
	timeout := time.Duration(cfg.Int("timeoutSeconds", 300)) * time.Second
	types := map[string]bool{}
	for _, q := range qs {
		m := adapter.Mapping{Items: q.Items}
		for _, t := range m.Types() {
			types[t] = true
		}
		err := runQuery(ctx, db, q.SQL, timeout, 0, func(row map[string]any) error {
			items, err := m.Apply(row)
			if err != nil {
				return err
			}
			for _, it := range items {
				if err := out.Emit(it); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return adapter.Result{}, fmt.Errorf("query %s: %w", q.Name, err)
		}
	}
	res := adapter.Result{Types: []string{}}
	for t := range types {
		res.Types = append(res.Types, t)
	}
	sort.Strings(res.Types)
	return res, nil
}
