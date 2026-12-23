package api

import (
	"context"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Provenance records, for every attribute of a fact sheet, who or what last
// set it: a person ("manual"), a bulk import ("import") or a discovery source
// ("discovered"). It is kept in its own document per fact sheet so fact sheet
// data stays clean and schemaless.

type fieldSource struct {
	Kind   string `json:"kind"`             // manual | import | discovered
	Source string `json:"source,omitempty"` // discovery source name
	By     string `json:"by,omitempty"`     // user id for manual / import
	At     string `json:"at"`
}

func provID(typ, id string) string { return typ + ":" + id }

func (s *Server) loadProvenance(ctx context.Context, typ, id string) map[string]fieldSource {
	out := map[string]fieldSource{}
	d, err := s.Store.Get(ctx, model.CollProvenance, provID(typ, id))
	if err != nil {
		return out
	}
	fields, _ := d.Data["fields"].(map[string]any)
	for k, v := range fields {
		m, _ := v.(map[string]any)
		out[k] = fieldSource{Kind: str(m["kind"]), Source: str(m["source"]), By: str(m["by"]), At: str(m["at"])}
	}
	return out
}

func (s *Server) saveProvenance(ctx context.Context, typ, id string, p map[string]fieldSource) {
	fields := map[string]any{}
	for k, v := range p {
		m := map[string]any{"kind": v.Kind, "at": v.At}
		if v.Source != "" {
			m["source"] = v.Source
		}
		if v.By != "" {
			m["by"] = v.By
		}
		fields[k] = m
	}
	data := map[string]any{"type": typ, "factSheetId": id, "fields": fields}
	if _, err := s.Store.Update(ctx, model.CollProvenance, provID(typ, id), data, 0, "system"); err != nil {
		_, _ = s.Store.Create(ctx, model.CollProvenance, provID(typ, id), data, "system")
	}
}

// markFields records that fields were set by kind/source/by now.
func (s *Server) markFields(ctx context.Context, typ, id string, fields []string, kind, source, by string) {
	if len(fields) == 0 {
		return
	}
	p := s.loadProvenance(ctx, typ, id)
	now := time.Now().UTC().Format(time.RFC3339)
	for _, f := range fields {
		p[f] = fieldSource{Kind: kind, Source: source, By: by, At: now}
	}
	s.saveProvenance(ctx, typ, id, p)
}

// dropFields removes provenance for fields that no longer exist.
func (s *Server) dropFields(ctx context.Context, typ, id string, data map[string]any) {
	p := s.loadProvenance(ctx, typ, id)
	changed := false
	for k := range p {
		if _, ok := data[k]; !ok {
			delete(p, k)
			changed = true
		}
	}
	if changed {
		s.saveProvenance(ctx, typ, id, p)
	}
}

func (s *Server) deleteProvenance(ctx context.Context, typ, id string) {
	_ = s.Store.Delete(ctx, model.CollProvenance, provID(typ, id))
}

// discoveryLinks lists the discovered records linked to a fact sheet.
func (s *Server) discoveryLinks(ctx context.Context, typ, id string) []map[string]any {
	docs, _ := store.ListAll(ctx, s.Store, model.CollDiscovered, store.ListOptions{Filter: map[string]string{"factSheetId": id, "type": typ}})
	out := []map[string]any{}
	for _, d := range docs {
		out = append(out, map[string]any{"id": d.ID, "source": d.Data["source"], "key": d.Data["key"],
			"lastSeen": d.Data["lastSeen"], "missingSince": d.Data["missingSince"], "status": d.Data["status"]})
	}
	return out
}
