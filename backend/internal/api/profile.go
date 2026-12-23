package api

import (
	"context"
	"net/http"
	"slices"
	"sort"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Application profile.
//
// One view of what discovery and the register know about an application or
// SaaS service: patching, usage, the departments that use it, the business
// capabilities (functions) it supports, its interactions with other systems,
// and the sources that report it. The same shape is returned for an approved
// fact sheet and for a discovered item still under review, so reviewers see
// the fact sheet it would become.

var infraTypes = []string{"server", "database", "cloud_account", "network_device"}

type profileRel struct {
	Direction string `json:"direction"` // out: this -> other; in: other -> this
	Type      string `json:"type"`
	Label     string `json:"label"`
	OtherType string `json:"otherType"`
	OtherID   string `json:"otherId,omitempty"`
	OtherName string `json:"otherName"`
	Source    string `json:"source"`  // manual, or the discovery source
	Pending   bool   `json:"pending"` // the other end is not approved yet
}

func (s *Server) relationLabels(ctx context.Context) map[string][2]string {
	out := map[string][2]string{}
	for _, r := range model.DefaultRelationTypes() {
		out[r.Key] = [2]string{r.Label, r.Inverse}
	}
	docs, _ := store.ListAll(ctx, s.Store, model.CollRelationTypes, store.ListOptions{})
	for _, d := range docs {
		out[d.ID] = [2]string{str(d.Data["label"]), str(d.Data["inverse"])}
	}
	return out
}

// factSheetRelations lists a fact sheet's relations, both directions.
func (s *Server) factSheetRelations(ctx context.Context, typ, id string) []profileRel {
	labels := s.relationLabels(ctx)
	var out []profileRel
	add := func(rels []store.Doc, out_ bool) {
		for _, r := range rels {
			otherType, otherID := str(r.Data["toType"]), str(r.Data["to"])
			label := labels[str(r.Data["type"])][0]
			dir := "out"
			if !out_ {
				otherType, otherID = str(r.Data["fromType"]), str(r.Data["from"])
				label = labels[str(r.Data["type"])][1]
				dir = "in"
			}
			name := otherID
			if d, err := s.Store.Get(ctx, otherType, otherID); err == nil {
				name = str(d.Data["name"])
			}
			src := str(r.Data["source"])
			if src == "" {
				src = "manual"
			}
			out = append(out, profileRel{Direction: dir, Type: str(r.Data["type"]), Label: label, OtherType: otherType, OtherID: otherID, OtherName: name, Source: src})
		}
	}
	from, _ := store.ListAll(ctx, s.Store, model.CollRelations, store.ListOptions{Filter: map[string]string{"from": id, "fromType": typ}})
	to, _ := store.ListAll(ctx, s.Store, model.CollRelations, store.ListOptions{Filter: map[string]string{"to": id, "toType": typ}})
	add(from, true)
	add(to, false)
	return out
}

// recordRelations lists a discovered record's proposed relations.
func (s *Server) recordRelations(ctx context.Context, rec store.Doc) []profileRel {
	labels := s.relationLabels(ctx)
	source := str(rec.Data["source"])
	var out []profileRel
	rels, _ := rec.Data["relations"].([]any)
	for _, x := range rels {
		m, _ := x.(map[string]any)
		toType, toKey := str(m["toType"]), str(m["toKey"])
		pr := profileRel{Direction: "out", Type: str(m["type"]), Label: labels[str(m["type"])][0], OtherType: toType, OtherName: toKey, Source: source, Pending: true}
		if other, err := s.Store.Get(ctx, model.CollDiscovered, recordID(source, toType, toKey)); err == nil {
			pr.OtherName = str(other.Data["name"])
			if str(other.Data["status"]) == "approved" {
				pr.OtherID, pr.Pending = str(other.Data["factSheetId"]), false
			}
		}
		out = append(out, pr)
	}
	return out
}

func num(v any) (float64, bool) {
	f, ok := v.(float64)
	return f, ok
}

// buildProfile assembles the profile from a fact sheet's (or a record's)
// data, its relations and its discovery records.
func (s *Server) buildProfile(ctx context.Context, typ string, data map[string]any, rels []profileRel, recs []store.Doc) map[string]any {
	summary := map[string]any{"type": typ}
	for _, k := range []string{"name", "description", "vendor", "version", "hosting", "lifecycle", "criticality", "url", "ssoMode",
		"ssoIntegrated", "sanctioned", "businessOwner", "dataClassification", "lifecycleEndOfLife", "supportEnd"} {
		if v, ok := data[k]; ok && !isEmpty(v) {
			summary[k] = v
		}
	}

	// Patching: the application's own date, and its infrastructure's.
	patch := map[string]any{"lastPatched": data["lastPatched"], "version": data["version"]}
	infra := []map[string]any{}
	oldest := ""
	for _, r := range rels {
		if r.Direction != "out" || !slices.Contains(infraTypes, r.OtherType) || r.OtherID == "" {
			continue
		}
		d, err := s.Store.Get(ctx, r.OtherType, r.OtherID)
		if err != nil {
			continue
		}
		lp := str(d.Data["lastPatched"])
		infra = append(infra, map[string]any{"id": d.ID, "type": r.OtherType, "name": d.Data["name"], "os": d.Data["os"],
			"lastPatched": lp, "relation": r.Label})
		if lp != "" && (oldest == "" || lp < oldest) {
			oldest = lp
		}
	}
	patch["infrastructure"] = infra
	if oldest != "" {
		patch["oldestInfrastructurePatch"] = oldest
	}
	if lp := str(data["lastPatched"]); lp != "" {
		if t, err := time.Parse("2006-01-02", lp[:min(10, len(lp))]); err == nil {
			patch["daysSincePatch"] = int(time.Since(t).Hours() / 24)
		}
	}

	// Usage, with a trend from discovery history.
	usage := map[string]any{"activeUsers": data["activeUsers"], "periodDays": data["activeUsersPeriodDays"], "lastUsed": data["lastUsed"]}
	history := map[string]float64{}
	for _, rec := range recs {
		h, _ := rec.Data["history"].(map[string]any)
		list, _ := h["activeUsers"].([]any)
		for _, x := range list {
			m, _ := x.(map[string]any)
			if v, ok := num(m["value"]); ok {
				history[str(m["date"])] = max(history[str(m["date"])], v)
			}
		}
	}
	days := make([]string, 0, len(history))
	for d := range history {
		days = append(days, d)
	}
	sort.Strings(days)
	hist := []map[string]any{}
	for _, d := range days {
		hist = append(hist, map[string]any{"date": d, "value": history[d]})
	}
	usage["history"] = hist

	// Software installed on managed devices (Intune) and Macs (Jamf).
	if n, ok := num(data["installedDevices"]); ok || data["installedMacs"] != nil {
		macs, _ := num(data["installedMacs"])
		usage["installed"] = map[string]any{"devices": n, "macs": macs, "total": n + macs,
			"versions": data["installedVersions"], "macVersions": data["installedMacVersions"]}
	}

	// Departments: "used by" and "owned by" organisations, with user counts
	// (from sign-ins) and device counts (from device management).
	counts, _ := data["departmentUsers"].(map[string]any)
	devices := map[string]float64{}
	for _, f := range []string{"departmentDevices", "departmentMacs"} {
		m, _ := data[f].(map[string]any)
		for d, v := range m {
			if n, ok := num(v); ok {
				devices[d] += n
			}
		}
	}
	depts := []map[string]any{}
	owners := []map[string]any{}
	for _, r := range rels {
		if r.OtherType != "organisation" {
			continue
		}
		entry := map[string]any{"id": r.OtherID, "name": r.OtherName, "source": r.Source, "pending": r.Pending}
		switch {
		case r.Type == "used_by" && r.Direction == "out":
			if n, ok := num(counts[r.OtherName]); ok {
				entry["users"] = n
			}
			if n, ok := devices[r.OtherName]; ok {
				entry["devices"] = n
			}
			depts = append(depts, entry)
		case r.Type == "owned_by" && r.Direction == "out":
			owners = append(owners, entry)
		}
	}
	sort.Slice(depts, func(i, j int) bool {
		a, _ := num(depts[i]["users"])
		b, _ := num(depts[j]["users"])
		if a == b {
			a, _ = num(depts[i]["devices"])
			b, _ = num(depts[j]["devices"])
		}
		if a != b {
			return a > b
		}
		return str(depts[i]["name"]) < str(depts[j]["name"])
	})

	// Functions: business capabilities supported.
	functions := []map[string]any{}
	for _, r := range rels {
		if r.OtherType == "business_capability" && r.Type == "supports_capability" && r.Direction == "out" {
			f := map[string]any{"id": r.OtherID, "name": r.OtherName, "source": r.Source}
			if r.OtherID != "" {
				if d, err := s.Store.Get(ctx, "business_capability", r.OtherID); err == nil {
					f["level"] = d.Data["level"]
				}
			}
			functions = append(functions, f)
		}
	}

	// Interactions: everything else between systems.
	interactions := []profileRel{}
	for _, r := range rels {
		if r.OtherType == "organisation" || r.OtherType == "business_capability" || (r.Direction == "out" && slices.Contains(infraTypes, r.OtherType)) {
			continue
		}
		interactions = append(interactions, r)
	}

	// Sources.
	sources := []map[string]any{}
	for _, rec := range recs {
		e := map[string]any{"recordId": rec.ID, "source": rec.Data["source"], "status": rec.Data["status"], "firstSeen": rec.Data["firstSeen"],
			"lastSeen": rec.Data["lastSeen"], "missingSince": rec.Data["missingSince"]}
		if src, err := s.Store.Get(ctx, model.CollSources, str(rec.Data["source"])); err == nil {
			e["sourceName"] = src.Data["displayName"]
		}
		sources = append(sources, e)
	}

	return map[string]any{"summary": summary, "patching": patch, "usage": usage, "departments": depts, "owners": owners,
		"functions": functions, "interactions": interactions, "infrastructure": infra, "sources": sources}
}

func (s *Server) factSheetProfile(w http.ResponseWriter, r *http.Request) {
	typ, ok := s.knownType(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	d, err := s.Store.Get(ctx, typ, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	recs, _ := store.ListAll(ctx, s.Store, model.CollDiscovered, store.ListOptions{Filter: map[string]string{"factSheetId": d.ID, "type": typ}})
	p := s.buildProfile(ctx, typ, d.Data, s.factSheetRelations(ctx, typ, d.ID), recs)
	p["id"] = d.ID
	p["provenance"] = s.loadProvenance(ctx, typ, d.ID)
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) discoveredProfile(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rec, err := s.Store.Get(ctx, model.CollDiscovered, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	typ := str(rec.Data["type"])
	data, _ := rec.Data["data"].(map[string]any)
	if data == nil {
		data = map[string]any{}
	}
	p := s.buildProfile(ctx, typ, data, s.recordRelations(ctx, rec), []store.Doc{rec})
	p["record"] = s.recordView(r, rec)
	if id := str(rec.Data["factSheetId"]); id != "" {
		p["factSheetId"] = id
	}
	writeJSON(w, http.StatusOK, p)
}
