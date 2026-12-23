package adapters

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

// Cartography collector.
//
// Cartography (a CNCF project) loads cloud infrastructure and its
// relationships into Neo4j. This collector reads that graph through Neo4j's
// HTTP API (read-only Cypher) and maps it to Taisclann fact sheets:
//
//	AWS account / Azure subscription / GCP project -> cloud_account
//	EC2 instance / Azure VM / GCP instance          -> server (hosted in its account)
//	RDS instance / Azure SQL database               -> database (hosted in its account)
//	Route 53 record                                 -> dns_record (resolves to its instance)
//
// Cartography is renaming some labels (EC2Instance -> AWSEC2Instance,
// RDSInstance -> AWSRDSInstance); the queries accept both.

// Neo4j is a minimal client for Neo4j's transactional HTTP endpoint.
type Neo4j struct {
	URL      string // e.g. http://neo4j:7474
	Database string
	User     string
	Password string
	HTTP     *http.Client
}

// Query runs one read-only statement and returns rows as maps.
func (n *Neo4j) Query(ctx context.Context, cypher string, params map[string]any) ([]map[string]any, error) {
	body, _ := json.Marshal(map[string]any{"statements": []any{map[string]any{"statement": cypher, "parameters": params}}})
	db := n.Database
	if db == "" {
		db = "neo4j"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(n.URL, "/")+"/db/"+db+"/tx/commit", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	// Ask Neo4j to run the transaction read-only where supported.
	req.Header.Set("Access-Mode", "READ")
	if n.User != "" {
		req.SetBasicAuth(n.User, n.Password)
	}
	hc := n.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 2 * time.Minute}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("neo4j returned %s", resp.Status)
	}
	var out struct {
		Results []struct {
			Columns []string `json:"columns"`
			Data    []struct {
				Row []any `json:"row"`
			} `json:"data"`
		} `json:"results"`
		Errors []struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if len(out.Errors) > 0 {
		return nil, fmt.Errorf("neo4j: %s: %s", out.Errors[0].Code, out.Errors[0].Message)
	}
	var rows []map[string]any
	for _, r := range out.Results {
		for _, d := range r.Data {
			m := map[string]any{}
			for i, c := range r.Columns {
				if i < len(d.Row) {
					m[c] = d.Row[i]
				}
			}
			rows = append(rows, m)
		}
	}
	return rows, nil
}

// Cypher used by the collector. Each returns flat columns.
var cartographyQueries = map[string]string{
	"aws_accounts": `MATCH (a:AWSAccount) WHERE coalesce(a.inscope, true) AND NOT coalesce(a.foreign, false)
		RETURN a.id AS id, a.name AS name`,
	"aws_instances": `MATCH (a:AWSAccount)-[:RESOURCE]-(i) WHERE (i:AWSEC2Instance OR i:EC2Instance)
		AND coalesce(i.state, '') <> 'terminated'
		OPTIONAL MATCH (i)-[:TAGGED]-(t:AWSTag) WHERE t.key = 'Name'
		RETURN DISTINCT i.id AS id, i.instanceid AS instanceid, head(collect(t.value)) AS tagname,
		  i.privateipaddress AS privateip, i.publicipaddress AS publicip, i.publicdnsname AS publicdns,
		  i.state AS state, i.instancetype AS instancetype, i.platform AS platform, i.region AS region, a.id AS account`,
	"aws_rds": `MATCH (a:AWSAccount)-[:RESOURCE]-(d) WHERE (d:AWSRDSInstance OR d:RDSInstance)
		RETURN DISTINCT d.id AS id, d.db_instance_identifier AS name, d.engine AS engine, d.engine_version AS version,
		  d.storage_encrypted AS encrypted, d.endpoint_address AS endpoint, d.publicly_accessible AS public,
		  d.region AS region, d.multi_az AS multiaz, a.id AS account`,
	"aws_dns": `MATCH (a:AWSAccount)-[:RESOURCE]-(r:AWSDNSRecord)
		OPTIONAL MATCH (r)-[:DNS_POINTS_TO]->(i) WHERE (i:AWSEC2Instance OR i:EC2Instance)
		RETURN DISTINCT r.id AS id, r.name AS name, r.type AS type, r.value AS value, head(collect(i.id)) AS instance, a.id AS account`,
	"azure_subscriptions": `MATCH (s:AzureSubscription) RETURN s.id AS id, s.name AS name, s.state AS state`,
	"azure_vms": `MATCH (s:AzureSubscription)-[:RESOURCE]-(v:AzureVirtualMachine)
		RETURN DISTINCT v.id AS id, v.name AS name, v.computer_name AS computername, v.location AS location,
		  v.size AS size, v.resourcegroup AS resourcegroup, s.id AS subscription`,
	"azure_sql": `MATCH (s:AzureSubscription)-[:RESOURCE]-(d:AzureSQLDatabase)
		OPTIONAL MATCH (srv:AzureSQLServer)-[:CONTAINS]-(d)
		RETURN DISTINCT d.id AS id, d.name AS name, head(collect(srv.name)) AS server, head(collect(srv.version)) AS version,
		  d.location AS location, s.id AS subscription`,
	"gcp_projects": `MATCH (p:GCPProject) RETURN p.id AS id, p.displayname AS name, p.lifecyclestate AS state`,
	"gcp_instances": `MATCH (p:GCPProject)-[:RESOURCE]-(i:GCPInstance) WHERE coalesce(i.status, '') <> 'TERMINATED'
		RETURN DISTINCT i.id AS id, i.instancename AS name, i.hostname AS hostname, i.zone_name AS zone,
		  i.machine_type AS machinetype, i.status AS status, i.private_ip AS privateip, i.public_ip AS publicip, p.id AS project`,
}

// CartographyOptions selects providers.
type CartographyOptions struct {
	Providers []string // aws, azure, gcp
}

func lastSegment(s string) string {
	if i := strings.LastIndex(s, "/"); i >= 0 {
		return s[i+1:]
	}
	return s
}

// CollectCartography reads the Cartography graph and returns a batch.
func CollectCartography(ctx context.Context, n *Neo4j, opt CartographyOptions) (Batch, error) {
	b := Batch{Types: []string{"cloud_account", "server", "database", "dns_record"}}
	want := func(p string) bool { return len(opt.Providers) == 0 || slices.Contains(opt.Providers, p) }
	q := func(name string) ([]map[string]any, error) {
		rows, err := n.Query(ctx, cartographyQueries[name], nil)
		if err != nil {
			return nil, fmt.Errorf("query %s: %w", name, err)
		}
		return rows, nil
	}
	account := func(provider, id, name, extra string) Item {
		if name == "" {
			name = id
		}
		return Item{Type: "cloud_account", Key: provider + ":account:" + id,
			Data:  compact(map[string]any{"name": name, "provider": map[string]string{"aws": "AWS", "azure": "Azure", "gcp": "Google Cloud"}[provider], "accountId": id, "cloudState": extra}),
			Match: []Match{{Field: "accountId", Value: id}, {Field: "name", Value: name}}}
	}
	server := func(key, name, resourceID string, data map[string]any, accountKey string) Item {
		data["name"] = name
		data["kind"] = "Cloud instance"
		data["cloudResourceId"] = resourceID
		return Item{Type: "server", Key: key, Data: compact(data),
			Match:     []Match{{Field: "cloudResourceId", Value: resourceID}, {Field: "name", Value: name}},
			Relations: []Relation{{Type: "hosted_in", ToType: "cloud_account", ToKey: accountKey}}}
	}

	if want("aws") {
		rows, err := q("aws_accounts")
		if err != nil {
			return b, err
		}
		for _, r := range rows {
			b.Items = append(b.Items, account("aws", str(r["id"]), str(r["name"]), ""))
		}
		if rows, err = q("aws_instances"); err != nil {
			return b, err
		}
		for _, r := range rows {
			name := str(r["tagname"])
			if name == "" {
				name = str(r["instanceid"])
			}
			os := "Linux/UNIX"
			if strings.EqualFold(str(r["platform"]), "windows") {
				os = "Windows"
			}
			b.Items = append(b.Items, server("aws:ec2:"+str(r["id"]), name, str(r["id"]), map[string]any{
				"ipAddress": str(r["privateip"]), "publicIp": str(r["publicip"]), "publicDns": str(r["publicdns"]),
				"os": os, "instanceType": str(r["instancetype"]), "location": str(r["region"]), "cloudState": str(r["state"]),
			}, "aws:account:"+str(r["account"])))
		}
		if rows, err = q("aws_rds"); err != nil {
			return b, err
		}
		for _, r := range rows {
			enc := "No"
			if r["encrypted"] == true {
				enc = "Yes"
			}
			public := ""
			if r["public"] == true {
				public = "Yes"
			} else if r["public"] == false {
				public = "No"
			}
			b.Items = append(b.Items, Item{Type: "database", Key: "aws:rds:" + str(r["id"]),
				Data: compact(map[string]any{"name": str(r["name"]), "engine": str(r["engine"]), "engineVersion": str(r["version"]),
					"encryptedAtRest": enc, "endpoint": str(r["endpoint"]), "publiclyAccessible": public, "location": str(r["region"]),
					"cloudResourceId": str(r["id"])}),
				Match:     []Match{{Field: "cloudResourceId", Value: str(r["id"])}, {Field: "name", Value: str(r["name"])}},
				Relations: []Relation{{Type: "hosted_in", ToType: "cloud_account", ToKey: "aws:account:" + str(r["account"])}}})
		}
		if rows, err = q("aws_dns"); err != nil {
			return b, err
		}
		for _, r := range rows {
			name := strings.TrimSuffix(str(r["name"]), ".")
			if name == "" {
				continue
			}
			it := Item{Type: "dns_record", Key: "aws:dns:" + str(r["id"]),
				Data:  compact(map[string]any{"name": name, "recordType": str(r["type"]), "value": str(r["value"]), "cloudResourceId": str(r["id"])}),
				Match: []Match{{Field: "cloudResourceId", Value: str(r["id"])}}}
			if inst := str(r["instance"]); inst != "" {
				it.Relations = append(it.Relations, Relation{Type: "resolves_to", ToType: "server", ToKey: "aws:ec2:" + inst})
			}
			b.Items = append(b.Items, it)
		}
	}

	if want("azure") {
		rows, err := q("azure_subscriptions")
		if err != nil {
			return b, err
		}
		for _, r := range rows {
			id := lastSegment(str(r["id"]))
			b.Items = append(b.Items, account("azure", id, str(r["name"]), str(r["state"])))
		}
		if rows, err = q("azure_vms"); err != nil {
			return b, err
		}
		for _, r := range rows {
			name := str(r["computername"])
			if name == "" {
				name = str(r["name"])
			}
			b.Items = append(b.Items, server("azure:vm:"+strings.ToLower(str(r["id"])), name, str(r["id"]), map[string]any{
				"instanceType": str(r["size"]), "location": str(r["location"]), "resourceGroup": str(r["resourcegroup"]),
			}, "azure:account:"+lastSegment(str(r["subscription"]))))
		}
		if rows, err = q("azure_sql"); err != nil {
			return b, err
		}
		for _, r := range rows {
			name := str(r["name"])
			if srv := str(r["server"]); srv != "" {
				name = srv + "/" + name
			}
			b.Items = append(b.Items, Item{Type: "database", Key: "azure:sql:" + strings.ToLower(str(r["id"])),
				Data: compact(map[string]any{"name": name, "engine": "Azure SQL Database", "engineVersion": str(r["version"]),
					"location": str(r["location"]), "cloudResourceId": str(r["id"])}),
				Match:     []Match{{Field: "cloudResourceId", Value: str(r["id"])}, {Field: "name", Value: name}},
				Relations: []Relation{{Type: "hosted_in", ToType: "cloud_account", ToKey: "azure:account:" + lastSegment(str(r["subscription"]))}}})
		}
	}

	if want("gcp") {
		rows, err := q("gcp_projects")
		if err != nil {
			return b, err
		}
		for _, r := range rows {
			b.Items = append(b.Items, account("gcp", str(r["id"]), str(r["name"]), str(r["state"])))
		}
		if rows, err = q("gcp_instances"); err != nil {
			return b, err
		}
		for _, r := range rows {
			b.Items = append(b.Items, server("gcp:instance:"+str(r["id"]), str(r["name"]), str(r["id"]), map[string]any{
				"ipAddress": str(r["privateip"]), "publicIp": str(r["publicip"]), "instanceType": lastSegment(str(r["machinetype"])),
				"location": str(r["zone"]), "cloudState": str(r["status"]),
			}, "gcp:account:"+str(r["project"])))
		}
	}
	if len(b.Items) == 0 {
		return b, errors.New("the Cartography graph returned nothing: check NEO4J_URL and that Cartography has run")
	}
	return b, nil
}
