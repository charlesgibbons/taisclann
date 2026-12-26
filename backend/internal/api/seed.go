package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

func remarshal(in any, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// createIfMissing inserts a document unless one with that id exists.
func createIfMissing(ctx context.Context, s store.Store, coll, id string, v any) error {
	data := map[string]any{}
	if err := remarshal(v, &data); err != nil {
		return err
	}
	if _, err := s.Create(ctx, coll, id, data, "setup"); err != nil && !errors.Is(err, store.ErrExists) {
		return err
	}
	return nil
}

// seed writes the default metamodel, roles and settings, and optionally a
// small demonstration estate.
func (s *Server) seed(ctx context.Context, org string, sample bool) error {
	for _, t := range model.DefaultFactSheetTypes() {
		if err := createIfMissing(ctx, s.Store, model.CollFactSheetTypes, t.Key, t); err != nil {
			return err
		}
	}
	for _, rt := range model.DefaultRelationTypes() {
		if err := createIfMissing(ctx, s.Store, model.CollRelationTypes, rt.Key, rt); err != nil {
			return err
		}
	}
	for _, r := range auth.BuiltInRoles() {
		if err := createIfMissing(ctx, s.Store, model.CollRoles, r.Key, map[string]any{
			"name": r.Name, "description": r.Description, "permissions": r.Permissions, "builtIn": true}); err != nil {
			return err
		}
	}
	applied := make([]string, 0, len(migrations))
	for _, m := range migrations {
		applied = append(applied, m.id) // new installs already have everything
	}
	if err := createIfMissing(ctx, s.Store, model.CollSettings, "global", map[string]any{
		"organisationName": org, "initialisedAt": time.Now().UTC().Format(time.RFC3339), "migrations": applied}); err != nil {
		return err
	}
	if sample {
		return seedSample(ctx, s.Store)
	}
	return nil
}

// migration adds metamodel items introduced after an instance was set up.
// Migrations only add what is missing; they never change or remove anything
// an administrator has edited.
type migration struct {
	id  string
	run func(ctx context.Context, s store.Store) error
}

func addDefaults(typeKeys, relationKeys []string) func(context.Context, store.Store) error {
	return func(ctx context.Context, s store.Store) error {
		for _, t := range model.DefaultFactSheetTypes() {
			if slices.Contains(typeKeys, t.Key) {
				if err := createIfMissing(ctx, s, model.CollFactSheetTypes, t.Key, t); err != nil {
					return err
				}
			}
		}
		for _, r := range model.DefaultRelationTypes() {
			if slices.Contains(relationKeys, r.Key) {
				if err := createIfMissing(ctx, s, model.CollRelationTypes, r.Key, r); err != nil {
					return err
				}
			}
		}
		return nil
	}
}

// addMissingFields appends default fields a type lacks, leaving every
// existing field (and any an administrator added) untouched.
func addMissingFields(typeKeys []string, fields func() []model.Field) func(context.Context, store.Store) error {
	return func(ctx context.Context, s store.Store) error {
		for _, k := range typeKeys {
			d, err := s.Get(ctx, model.CollFactSheetTypes, k)
			if errors.Is(err, store.ErrNotFound) {
				continue // the administrator removed this type
			}
			if err != nil {
				return err
			}
			existing, _ := d.Data["fields"].([]any)
			have := map[string]bool{}
			for _, f := range existing {
				if m, ok := f.(map[string]any); ok {
					have[str(m["key"])] = true
				}
			}
			added := false
			for _, f := range fields() {
				if have[f.Key] {
					continue
				}
				m := map[string]any{}
				if err := remarshal(f, &m); err != nil {
					return err
				}
				existing = append(existing, m)
				added = true
			}
			if added {
				d.Data["fields"] = existing
				if _, err := s.Update(ctx, model.CollFactSheetTypes, k, d.Data, 0, "system"); err != nil {
					return err
				}
			}
		}
		return nil
	}
}

var migrations = []migration{
	{"2026-12-organisation", addDefaults([]string{"organisation"}, []string{"used_by", "owned_by"})},
	{"2026-12-lifecycle-dates", addMissingFields(model.LifecycleTypes, model.LifecycleFields)},
	{"2026-12-discovery-roles", addDiscoveryRoles},
	{"2026-12-discovery-fields", addDiscoveryFields},
	{"2026-12-profile-fields", addDiscoveryFields},
	{"2027-01-software-fields", addDiscoveryFields},
	{"2027-01-clusters-repositories", addDefaults([]string{"cluster", "repository"}, []string{"builds", "member_of"})},
	{"2027-01-security-fields", addDiscoveryFields},
	{"2027-01-probe-fields", addDiscoveryFields},
	{"2027-02-organisation-tree", addMissingFields([]string{"organisation"}, model.OrganisationTreeFields)},
}

func addDiscoveryFields(ctx context.Context, s store.Store) error {
	for _, t := range model.DiscoveryTypes {
		if err := addMissingFields([]string{t}, func() []model.Field { return model.DiscoveryFields(t) })(ctx, s); err != nil {
			return err
		}
	}
	return nil
}

// addDiscoveryRoles adds the collector role and lets architects review
// discovery, unless an administrator has changed the architect role.
func addDiscoveryRoles(ctx context.Context, s store.Store) error {
	for _, r := range auth.BuiltInRoles() {
		if r.Key == "collector" {
			if err := createIfMissing(ctx, s, model.CollRoles, r.Key, map[string]any{
				"name": r.Name, "description": r.Description, "permissions": r.Permissions, "builtIn": true}); err != nil {
				return err
			}
		}
	}
	d, err := s.Get(ctx, model.CollRoles, "architect")
	if err != nil || d.Version > 1 {
		return nil // missing or edited: leave it alone
	}
	perms := strSlice(d.Data["permissions"])
	if !slices.Contains(perms, string(auth.PermReview)) {
		d.Data["permissions"] = append(perms, string(auth.PermReview))
		_, err = s.Update(ctx, model.CollRoles, "architect", d.Data, 0, "system")
	}
	return err
}

// Migrate applies any migrations an existing instance has not yet had.
// It does nothing before first-run setup.
func (s *Server) Migrate(ctx context.Context) error {
	d, err := s.Store.Get(ctx, model.CollSettings, "global")
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	done := strSlice(d.Data["migrations"])
	changed := false
	for _, m := range migrations {
		if slices.Contains(done, m.id) {
			continue
		}
		if err := m.run(ctx, s.Store); err != nil {
			return fmt.Errorf("migration %s: %w", m.id, err)
		}
		done = append(done, m.id)
		changed = true
		slog.Info("applied migration", "id", m.id)
	}
	if changed {
		d.Data["migrations"] = done
		_, err = s.Store.Update(ctx, model.CollSettings, "global", d.Data, 0, "system")
	}
	return err
}

type sampleFS struct {
	typ  string
	data map[string]any
}

// seedSample loads a small, fictional hospital-trust estate so the graph and
// findings have something to show.
func seedSample(ctx context.Context, s store.Store) error {
	d := func(years, months int) string { return time.Now().AddDate(years, months, 0).Format("2006-01-02") }
	soon := time.Now().AddDate(0, 0, 45).Format("2006-01-02")
	past := time.Now().AddDate(0, -3, 0).Format("2006-01-02")
	later := time.Now().AddDate(2, 0, 0).Format("2006-01-02")
	items := []sampleFS{
		{"organisation", map[string]any{"name": "Example NHS Trust", "kind": "Legal entity", "head": "Chief Executive", "description": "The trust as a whole."}},
		{"organisation", map[string]any{"name": "Clinical Services", "kind": "Business unit", "head": "Chief Operating Officer", "headcount": 6200}},
		{"organisation", map[string]any{"name": "Corporate Services", "kind": "Business unit", "head": "Chief Financial Officer", "headcount": 900}},
		{"organisation", map[string]any{"name": "Digital Services", "kind": "Business unit", "head": "Chief Information Officer", "headcount": 140}},
		{"business_capability", map[string]any{"name": "Patient care", "level": "L1", "businessOwner": "Chief Medical Officer", "description": "Delivering clinical care"}},
		{"business_capability", map[string]any{"name": "Clinical records", "level": "L2", "businessOwner": "CCIO"}},
		{"business_capability", map[string]any{"name": "Patient engagement", "level": "L2", "businessOwner": "Head of Digital"}},
		{"business_capability", map[string]any{"name": "Interoperability", "level": "L2", "businessOwner": "CCIO"}},
		{"business_capability", map[string]any{"name": "Pay and pensions", "level": "L2", "businessOwner": "HR Director"}},
		{"business_capability", map[string]any{"name": "Rostering", "level": "L2", "businessOwner": "HR Director"}},
		{"business_capability", map[string]any{"name": "Enabling services", "level": "L1", "businessOwner": "CIO", "description": "Shared technology services"}},
		{"business_capability", map[string]any{"name": "Identity and access", "level": "L2", "businessOwner": "CIO"}},
		{"business_capability", map[string]any{"name": "Workforce management", "level": "L1", "businessOwner": "HR Director", "description": "Paying and rostering staff"}},
		{"environment", map[string]any{"name": "Production", "code": "prd", "dnsSuffix": "prod.example.org", "namingPattern": "{app}-{env}-{role}{nn}", "networkRange": []string{"10.10.0.0/16"}}},
		{"environment", map[string]any{"name": "Staging", "code": "stg", "dnsSuffix": "stage.example.org", "namingPattern": "{app}-{env}-{role}{nn}", "networkRange": []string{"10.20.0.0/16"}}},
		{"application", map[string]any{"name": "Electronic Patient Record", "lifecyclePhaseIn": d(-6, 0), "lifecycleActive": d(-5, 0), "lifecyclePhaseOut": d(2, 0), "lifecycleEndOfLife": d(3, 6), "criticality": "C1 Business critical", "lifecycle": "Active", "dataClassification": "Special category", "hosting": "On-premises", "vendor": "Example Health Systems", "businessOwner": "Chief Clinical Information Officer", "technicalOwner": "Clinical Systems Team", "users": 4200, "rtoHours": 4, "rpoHours": 1, "description": "Core clinical record used across all wards."}},
		{"application", map[string]any{"name": "Patient Portal", "lifecyclePlan": d(-3, 0), "lifecyclePhaseIn": d(-2, 0), "lifecycleActive": d(-1, -6), "criticality": "C2 Important", "lifecycle": "Active", "dataClassification": "Special category", "hosting": "IaaS", "businessOwner": "Head of Digital", "technicalOwner": "", "description": "Lets patients see appointments and letters."}},
		{"application", map[string]any{"name": "Payroll", "lifecycleActive": d(-9, 0), "lifecyclePhaseOut": d(0, -4), "lifecycleEndOfLife": d(1, 0), "criticality": "C1 Business critical", "lifecycle": "Phase out", "dataClassification": "Confidential", "hosting": "SaaS", "vendor": "Example Payroll Ltd", "businessOwner": "HR Director", "technicalOwner": "Corporate Systems"}},
		{"application", map[string]any{"name": "Integration Engine", "lifecyclePhaseIn": d(-4, 0), "lifecycleActive": d(-3, -6), "criticality": "C1 Business critical", "lifecycle": "Active", "dataClassification": "Special category", "hosting": "On-premises", "businessOwner": "CCIO", "technicalOwner": "Integration Team", "rtoHours": 2, "rpoHours": 0}},
		{"application", map[string]any{"name": "Identity Provider", "lifecycleActive": d(-4, 0), "criticality": "C1 Business critical", "lifecycle": "Active", "dataClassification": "Confidential", "hosting": "SaaS", "businessOwner": "CIO", "technicalOwner": "Identity Team", "rtoHours": 1, "rpoHours": 0}},
		{"interface", map[string]any{"name": "EPR to Portal appointments feed", "protocol": "FHIR R4", "frequency": "Real-time", "dataClassification": "Special category"}},
		{"server", map[string]any{"name": "epr-prd-app01", "lifecycleActive": d(-3, 0), "lifecyclePhaseOut": d(1, 6), "ipAddress": "10.10.1.11", "kind": "Virtual machine", "os": "Red Hat Enterprise Linux", "osVersion": "9.4", "patchStatus": "Current", "supportEnd": later, "technicalOwner": "Clinical Systems Team"}},
		{"server", map[string]any{"name": "epr-prd-db01", "lifecycleActive": d(-10, 0), "lifecyclePhaseOut": d(-2, 0), "ipAddress": "10.10.1.21", "kind": "Physical", "os": "Windows Server", "osVersion": "2012 R2", "patchStatus": "Unsupported", "supportEnd": past, "technicalOwner": "Infrastructure Team"}},
		{"server", map[string]any{"name": "int-prd-app01", "lifecycleActive": d(-2, 0), "lifecyclePhaseOut": d(0, -1), "ipAddress": "10.10.2.11", "kind": "Virtual machine", "os": "Ubuntu", "osVersion": "24.04", "patchStatus": "Current", "supportEnd": soon, "technicalOwner": "Integration Team"}},
		{"server", map[string]any{"name": "portal-prd-web01", "lifecycleActive": d(-1, -6), "lifecyclePhaseOut": d(1, 0), "lifecycleEndOfLife": d(1, 9), "ipAddress": "10.10.3.11", "kind": "Cloud instance", "os": "Ubuntu", "osVersion": "22.04", "patchStatus": "Behind", "technicalOwner": "Digital Team"}},
		{"database", map[string]any{"name": "EPR clinical database", "lifecycleActive": d(-8, 0), "lifecyclePhaseOut": d(-1, 0), "lifecycleEndOfLife": d(0, 6), "engine": "Microsoft SQL Server", "engineVersion": "2016", "dataClassification": "Special category", "encryptedAtRest": "No", "backup": "Nightly full, 15-minute logs"}},
		{"network_device", map[string]any{"name": "core-fw01", "lifecycleActive": d(-2, 0), "lifecyclePhaseOut": d(3, 0), "kind": "Firewall", "make": "Example Networks NGFW", "firmware": "10.2", "managementIp": "10.0.0.1", "supportEnd": later}},
		{"cloud_account", map[string]any{"name": "Digital production", "provider": "Azure", "accountId": "00000000-0000-0000-0000-000000000000", "purpose": "Patient Portal hosting", "billingOwner": "Head of Digital", "technicalOwner": "Digital Team"}},
		{"dns_record", map[string]any{"name": "portal.example.org", "recordType": "A", "value": "10.10.3.11", "ttl": 300, "visibility": "Public", "zone": "example.org"}},
		{"dns_record", map[string]any{"name": "old-portal.example.org", "recordType": "A", "value": "203.0.113.50", "ttl": 3600, "visibility": "Public", "zone": "example.org"}},
		{"dns_record", map[string]any{"name": "epr-prd-app01.prod.example.org", "recordType": "A", "value": "10.10.1.11", "ttl": 300, "visibility": "Internal", "zone": "prod.example.org"}},
		{"saas", map[string]any{"name": "Online whiteboard", "purpose": "Workshops", "businessOwner": "Unknown", "ssoIntegrated": "No", "sanctioned": "No", "dataClassification": "Internal"}},
		{"licence", map[string]any{"name": "EPR named-user licence", "vendor": "Example Health Systems", "metric": "Per user", "entitlement": 4000, "deployed": 4200, "annualCost": 850000, "renewalDate": soon}},
		{"provider", map[string]any{"name": "Example Payroll Ltd", "service": "Payroll bureau", "contractEnd": soon, "contractOwner": "HR Director", "sla": "99.5%"}},
	}
	ids := map[string]string{}
	for _, it := range items {
		d, err := s.Create(ctx, it.typ, "", it.data, "setup")
		if err != nil {
			return fmt.Errorf("sample %s: %w", it.data["name"], err)
		}
		ids[it.data["name"].(string)] = it.typ + "|" + d.ID
	}
	rel := func(from, typ, to string) error {
		f, t := ids[from], ids[to]
		var ft, fi, tt, ti string
		fmt.Sscanf(replaceBar(f), "%s %s", &ft, &fi)
		fmt.Sscanf(replaceBar(t), "%s %s", &tt, &ti)
		_, err := s.Create(ctx, model.CollRelations, "", map[string]any{"fromType": ft, "from": fi, "toType": tt, "to": ti, "type": typ}, "setup")
		return err
	}
	links := [][3]string{
		{"Clinical records", "part_of", "Patient care"},
		{"Patient engagement", "part_of", "Patient care"},
		{"Interoperability", "part_of", "Patient care"},
		{"Pay and pensions", "part_of", "Workforce management"},
		{"Rostering", "part_of", "Workforce management"},
		{"Identity and access", "part_of", "Enabling services"},
		{"Electronic Patient Record", "supports_capability", "Clinical records"},
		{"Patient Portal", "supports_capability", "Patient engagement"},
		{"Integration Engine", "supports_capability", "Interoperability"},
		{"Payroll", "supports_capability", "Pay and pensions"},
		{"Identity Provider", "supports_capability", "Identity and access"},
		{"Electronic Patient Record", "runs_on", "epr-prd-app01"},
		{"Electronic Patient Record", "reads_from", "EPR clinical database"},
		{"EPR clinical database", "hosted_in", "epr-prd-db01"},
		{"Electronic Patient Record", "authenticates_via", "Identity Provider"},
		{"Patient Portal", "authenticates_via", "Identity Provider"},
		{"Payroll", "authenticates_via", "Identity Provider"},
		{"Electronic Patient Record", "sends_data_to", "Integration Engine"},
		{"Integration Engine", "sends_data_to", "Patient Portal"},
		{"Integration Engine", "runs_on", "int-prd-app01"},
		{"Patient Portal", "runs_on", "portal-prd-web01"},
		{"portal-prd-web01", "hosted_in", "Digital production"},
		{"portal.example.org", "resolves_to", "portal-prd-web01"},
		{"epr-prd-app01.prod.example.org", "resolves_to", "epr-prd-app01"},
		{"epr-prd-app01", "deployed_in", "Production"},
		{"epr-prd-db01", "deployed_in", "Production"},
		{"int-prd-app01", "deployed_in", "Production"},
		{"portal-prd-web01", "deployed_in", "Production"},
		{"epr-prd-app01", "connects_through", "core-fw01"},
		{"Electronic Patient Record", "licensed_by", "EPR named-user licence"},
		{"Payroll", "supported_by", "Example Payroll Ltd"},
		{"EPR to Portal appointments feed", "part_of", "Integration Engine"},
		{"Clinical Services", "part_of", "Example NHS Trust"},
		{"Corporate Services", "part_of", "Example NHS Trust"},
		{"Digital Services", "part_of", "Example NHS Trust"},
		{"Electronic Patient Record", "used_by", "Clinical Services"},
		{"Patient Portal", "used_by", "Clinical Services"},
		{"Payroll", "used_by", "Corporate Services"},
		{"Electronic Patient Record", "owned_by", "Clinical Services"},
		{"Payroll", "owned_by", "Corporate Services"},
		{"Identity Provider", "owned_by", "Digital Services"},
		{"Integration Engine", "owned_by", "Digital Services"},
		{"Patient Portal", "owned_by", "Digital Services"},
	}
	for _, l := range links {
		if err := rel(l[0], l[1], l[2]); err != nil {
			return err
		}
	}
	return nil
}

func replaceBar(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '|' {
			return s[:i] + " " + s[i+1:]
		}
	}
	return s
}
