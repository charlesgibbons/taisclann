// Package export writes the inventory in formats other tools can import:
// a full JSON bundle, CSV per fact sheet type, a ServiceNow CMDB import pack
// and GraphML for graph tools such as yEd and Gephi.
package export

import (
	"archive/zip"
	"context"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/graph"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Bundle is the full JSON export. Import accepts the same shape.
type Bundle struct {
	Format     string                 `json:"format"`
	ExportedAt time.Time              `json:"exportedAt"`
	Types      []map[string]any       `json:"factSheetTypes"`
	Relations  []map[string]any       `json:"relationTypes"`
	FactSheets map[string][]store.Doc `json:"factSheets"`
	Edges      []store.Doc            `json:"relations"`
}

const BundleFormat = "taisclann.bundle.v1"

// JSON writes the full bundle (all non-system data plus the metamodel).
func JSON(ctx context.Context, s store.Store, types []string, w io.Writer) error {
	b := Bundle{Format: BundleFormat, ExportedAt: time.Now().UTC(), FactSheets: map[string][]store.Doc{}}
	for _, coll := range []string{model.CollFactSheetTypes, model.CollRelationTypes} {
		docs, err := store.ListAll(ctx, s, coll, store.ListOptions{})
		if err != nil {
			return err
		}
		for _, d := range docs {
			if coll == model.CollFactSheetTypes {
				b.Types = append(b.Types, d.Data)
			} else {
				b.Relations = append(b.Relations, d.Data)
			}
		}
	}
	for _, t := range types {
		docs, err := store.ListAll(ctx, s, t, store.ListOptions{})
		if err != nil {
			return err
		}
		b.FactSheets[t] = docs
	}
	edges, err := store.ListAll(ctx, s, model.CollRelations, store.ListOptions{})
	if err != nil {
		return err
	}
	b.Edges = edges
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(b)
}

func cell(v any) string {
	switch t := v.(type) {
	case []any:
		parts := make([]string, 0, len(t))
		for _, x := range t {
			parts = append(parts, store.FieldString(x))
		}
		return strings.Join(parts, "; ")
	default:
		return store.FieldString(v)
	}
}

// safeCell stops spreadsheet formula injection (CWE-1236) when a CSV is
// opened in Excel or similar.
func safeCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// CSV writes one fact sheet type with a column per attribute found.
func CSV(ctx context.Context, s store.Store, typ string, w io.Writer) error {
	docs, err := store.ListAll(ctx, s, typ, store.ListOptions{Sort: "name"})
	if err != nil {
		return err
	}
	keys := map[string]bool{}
	for _, d := range docs {
		for k := range d.Data {
			keys[k] = true
		}
	}
	delete(keys, "name")
	cols := make([]string, 0, len(keys))
	for k := range keys {
		cols = append(cols, k)
	}
	sort.Strings(cols)
	cw := csv.NewWriter(w)
	_ = cw.Write(append([]string{"id", "name"}, append(cols, "updatedAt", "updatedBy")...))
	for _, d := range docs {
		row := []string{d.ID, safeCell(cell(d.Data["name"]))}
		for _, c := range cols {
			row = append(row, safeCell(cell(d.Data[c])))
		}
		row = append(row, d.UpdatedAt.Format(time.RFC3339), d.UpdatedBy)
		_ = cw.Write(row)
	}
	cw.Flush()
	return cw.Error()
}

// snClass maps fact sheet types to ServiceNow CMDB classes (CSDM-aligned
// where a class exists) and attributes to columns.
var snClass = map[string]struct {
	Table string
	Cols  [][2]string // ServiceNow column, Taisclann field
}{
	"application": {"cmdb_ci_business_app", [][2]string{
		{"short_description", "description"}, {"business_criticality", "criticality"}, {"life_cycle_stage", "lifecycle"},
		{"data_classification", "dataClassification"}, {"vendor", "vendor"}, {"version", "version"},
		{"u_business_owner", "businessOwner"}, {"u_technical_owner", "technicalOwner"}, {"u_hosting", "hosting"},
		{"u_rto_hours", "rtoHours"}, {"u_rpo_hours", "rpoHours"}, {"url", "url"}}},
	"saas": {"cmdb_ci_business_app", [][2]string{
		{"short_description", "purpose"}, {"u_business_owner", "businessOwner"}, {"u_sso_integrated", "ssoIntegrated"},
		{"u_data_location", "dataLocation"}, {"data_classification", "dataClassification"}, {"u_sanctioned", "sanctioned"}}},
	"server": {"cmdb_ci_server", [][2]string{
		{"ip_address", "ipAddress"}, {"os", "os"}, {"os_version", "osVersion"}, {"cpu_count", "cpu"},
		{"u_memory_gb", "memoryGb"}, {"serial_number", "serialNumber"}, {"u_environment", "environment"},
		{"location", "location"}, {"u_kind", "kind"}, {"u_support_end", "supportEnd"}, {"u_technical_owner", "technicalOwner"}}},
	"database": {"cmdb_ci_db_instance", [][2]string{
		{"type", "engine"}, {"version", "engineVersion"}, {"u_data_classification", "dataClassification"},
		{"u_size_gb", "sizeGb"}, {"u_backup", "backup"}, {"u_encrypted_at_rest", "encryptedAtRest"}}},
	"network_device": {"cmdb_ci_netgear", [][2]string{
		{"u_kind", "kind"}, {"model_id", "make"}, {"firmware_version", "firmware"}, {"ip_address", "managementIp"},
		{"location", "location"}, {"u_support_end", "supportEnd"}}},
	"dns_record": {"cmdb_ci_dns_name", [][2]string{
		{"u_record_type", "recordType"}, {"u_value", "value"}, {"u_ttl", "ttl"}, {"u_zone", "zone"}, {"u_visibility", "visibility"}}},
	"cloud_account": {"cmdb_ci_cloud_service_account", [][2]string{
		{"account_id", "accountId"}, {"u_provider", "provider"}, {"u_purpose", "purpose"}, {"u_billing_owner", "billingOwner"}}},
	"organisation": {"business_unit", [][2]string{
		{"description", "description"}, {"u_kind", "kind"}, {"bu_head", "head"}, {"u_code", "code"},
		{"u_location", "location"}, {"u_headcount", "headcount"}}},
	"business_capability": {"cmdb_ci_business_capability", [][2]string{
		{"short_description", "description"}, {"u_level", "level"}, {"u_business_owner", "businessOwner"}}},
	"licence": {"alm_license", [][2]string{
		{"u_vendor", "vendor"}, {"u_metric", "metric"}, {"rights", "entitlement"}, {"u_deployed", "deployed"},
		{"cost", "annualCost"}, {"end_date", "renewalDate"}}},
	"provider": {"core_company", [][2]string{
		{"u_service", "service"}, {"u_contract_end", "contractEnd"}, {"u_sla", "sla"}, {"u_contract_owner", "contractOwner"}}},
}

// snRelation maps relation types to ServiceNow cmdb_rel_type names.
var snRelation = map[string]string{
	"depends_on":          "Depends on::Used by",
	"runs_on":             "Runs on::Runs",
	"hosted_in":           "Hosted on::Hosts",
	"deployed_in":         "Contained by::Contains",
	"reads_from":          "Depends on::Used by",
	"writes_to":           "Depends on::Used by",
	"sends_data_to":       "Sends data to::Receives data from",
	"authenticates_via":   "Depends on::Used by",
	"connects_through":    "Connected by::Connects",
	"resolves_to":         "Uses::Used by",
	"backed_up_by":        "Backed up by::Backs up",
	"licensed_by":         "Licensed by::Licenses",
	"supported_by":        "Managed by::Manages",
	"supports_capability": "Provides::Provided by",
	"part_of":             "Member of::Has members",
	"used_by":             "Used by::Uses",
	"owned_by":            "Owned by::Owns",
}

const snReadme = `Taisclann export for ServiceNow CMDB
====================================

One CSV per CMDB class, plus cmdb_rel_ci.csv for relationships.
Organisations go to business_unit; their kind (business unit, region,
legal entity, customer group) is in u_kind. Map regions to cmn_location and
legal entities to core_company in your transform if you prefer.

Suggested import:
 1. Create an Import Set table from each CSV (System Import Sets > Load Data).
 2. Create a Transform Map to the class named in the file name.
 3. Coalesce on u_taisclann_id (create that column on the target class, or
    coalesce on name if you prefer). Columns starting u_ are custom fields:
    map them to your own fields or create them.
 4. Load the class files first, then cmdb_rel_ci.csv. Its parent and child
    columns hold names; u_parent_taisclann_id and u_child_taisclann_id are
    the stable identifiers to resolve in a transform script.
 5. Prefer IntegrationHub ETL or the Identification and Reconciliation Engine
    (IRE) for repeat loads so CIs are matched rather than duplicated.

Relation types use ServiceNow's "parent descriptor::child descriptor" names.
`

// ServiceNow writes a zip of CSVs ready for ServiceNow import sets.
func ServiceNow(ctx context.Context, s store.Store, w io.Writer) error {
	zw := zip.NewWriter(w)
	names := map[string]struct{ name, class string }{}

	// Group types by table so two types mapped to one class share a file.
	tables := map[string][]string{}
	for typ, c := range snClass {
		tables[c.Table] = append(tables[c.Table], typ)
	}
	tableNames := make([]string, 0, len(tables))
	for t := range tables {
		tableNames = append(tableNames, t)
	}
	sort.Strings(tableNames)

	for _, table := range tableNames {
		types := tables[table]
		sort.Strings(types)
		colSet := map[string]bool{}
		for _, typ := range types {
			for _, c := range snClass[typ].Cols {
				colSet[c[0]] = true
			}
		}
		cols := make([]string, 0, len(colSet))
		for c := range colSet {
			cols = append(cols, c)
		}
		sort.Strings(cols)
		var rows [][]string
		for _, typ := range types {
			docs, err := store.ListAll(ctx, s, typ, store.ListOptions{Sort: "name"})
			if err != nil {
				return err
			}
			mapping := map[string]string{}
			for _, c := range snClass[typ].Cols {
				mapping[c[0]] = c[1]
			}
			for _, d := range docs {
				name := cell(d.Data["name"])
				names[graph.NodeKey(typ, d.ID)] = struct{ name, class string }{name, table}
				row := []string{safeCell(name), d.ID, typ}
				for _, c := range cols {
					if f, ok := mapping[c]; ok {
						row = append(row, safeCell(cell(d.Data[f])))
					} else {
						row = append(row, "")
					}
				}
				rows = append(rows, row)
			}
		}
		if len(rows) == 0 {
			continue
		}
		f, err := zw.Create(table + ".csv")
		if err != nil {
			return err
		}
		cw := csv.NewWriter(f)
		_ = cw.Write(append([]string{"name", "u_taisclann_id", "u_taisclann_type"}, cols...))
		_ = cw.WriteAll(rows)
		if err := cw.Error(); err != nil {
			return err
		}
	}

	rels, err := store.ListAll(ctx, s, model.CollRelations, store.ListOptions{})
	if err != nil {
		return err
	}
	f, err := zw.Create("cmdb_rel_ci.csv")
	if err != nil {
		return err
	}
	cw := csv.NewWriter(f)
	_ = cw.Write([]string{"parent", "parent_class", "type", "child", "child_class", "u_parent_taisclann_id", "u_child_taisclann_id", "u_taisclann_relation"})
	for _, d := range rels {
		e := graph.RelationEdge(d)
		p, okP := names[e.From]
		c, okC := names[e.To]
		if !okP || !okC {
			continue // an end has no ServiceNow class mapping
		}
		rt := snRelation[e.Type]
		if rt == "" {
			rt = "Depends on::Used by"
		}
		_ = cw.Write([]string{safeCell(p.name), p.class, rt, safeCell(c.name), c.class,
			cell(d.Data["from"]), cell(d.Data["to"]), e.Type})
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		return err
	}
	rf, err := zw.Create("README.txt")
	if err != nil {
		return err
	}
	_, _ = io.WriteString(rf, snReadme)
	return zw.Close()
}

// GraphML writes the whole dependency graph.
func GraphML(g graph.Graph, w io.Writer) error {
	esc := func(s string) string {
		var b strings.Builder
		_ = xml.EscapeText(&b, []byte(s))
		return b.String()
	}
	_, _ = io.WriteString(w, xml.Header)
	_, _ = io.WriteString(w, `<graphml xmlns="http://graphml.graphdrawing.org/xmlns">
  <key id="name" for="node" attr.name="name" attr.type="string"/>
  <key id="type" for="node" attr.name="type" attr.type="string"/>
  <key id="criticality" for="node" attr.name="criticality" attr.type="string"/>
  <key id="relation" for="edge" attr.name="relation" attr.type="string"/>
  <graph id="taisclann" edgedefault="directed">
`)
	for _, n := range g.Nodes {
		fmt.Fprintf(w, "    <node id=\"%s\"><data key=\"name\">%s</data><data key=\"type\">%s</data><data key=\"criticality\">%s</data></node>\n",
			esc(n.ID), esc(n.Name), esc(n.Type), esc(n.Criticality))
	}
	for _, e := range g.Edges {
		fmt.Fprintf(w, "    <edge id=\"%s\" source=\"%s\" target=\"%s\"><data key=\"relation\">%s</data></edge>\n",
			esc(e.ID), esc(e.From), esc(e.To), esc(e.Type))
	}
	_, err := io.WriteString(w, "  </graph>\n</graphml>\n")
	return err
}
