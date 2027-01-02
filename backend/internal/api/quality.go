package api

import (
	"context"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Discovery quality:
//
//   - the review queue ranked by what is at stake (the stake of the fact
//     sheet an item would update, or, for a new item, its criticality);
//   - which source is trusted first for a field, when sources disagree;
//   - a fact sheet's sources, and splitting off a record merged in error.

// ---- source trust order ---------------------------------------------------

// sourceTrust is, by fact sheet type and field, the discovery sources in the
// order they are trusted (first wins). Kept in _settings/source-trust.
type sourceTrust map[string]map[string][]string

func (s *Server) loadTrust(ctx context.Context) sourceTrust {
	out := sourceTrust{}
	d, err := s.Store.Get(ctx, model.CollSettings, "source-trust")
	if err != nil {
		return out
	}
	_ = remarshal(d.Data["trust"], &out)
	return out
}

// trustRank says where source stands for a field: its place in the order,
// or -1 if the order does not name it.
func (t sourceTrust) rank(typ, field, source string) int {
	return slices.Index(t[typ][field], source)
}

// outranks reports whether a value from source should replace one set by
// other: both are named in the field's order and source comes first.
func (t sourceTrust) outranks(typ, field, source, other string) (decided, wins bool) {
	a, b := t.rank(typ, field, source), t.rank(typ, field, other)
	if a < 0 || b < 0 {
		return false, false
	}
	return true, a < b
}

func (s *Server) getTrust(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"trust": s.loadTrust(r.Context())})
}

func (s *Server) putTrust(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Trust sourceTrust `json:"trust"`
	}
	if !readJSON(w, r, &b, 256<<10) {
		return
	}
	ctx := r.Context()
	clean := sourceTrust{}
	for typ, fields := range b.Trust {
		if _, err := s.Store.Get(ctx, model.CollFactSheetTypes, typ); err != nil {
			writeErr(w, http.StatusBadRequest, "unknown fact sheet type "+typ)
			return
		}
		for f, order := range fields {
			if !store.ValidField(f) {
				writeErr(w, http.StatusBadRequest, "invalid field "+f)
				return
			}
			var seen []string
			for _, src := range order {
				src = strings.TrimSpace(src)
				if src != "" && !slices.Contains(seen, src) {
					seen = append(seen, src)
				}
			}
			if len(seen) >= 2 {
				if clean[typ] == nil {
					clean[typ] = map[string][]string{}
				}
				clean[typ][f] = seen
			}
		}
	}
	data := map[string]any{"trust": clean}
	if _, err := s.Store.Update(ctx, model.CollSettings, "source-trust", data, 0, principal(r).UserID); err != nil {
		if _, err := s.Store.Create(ctx, model.CollSettings, "source-trust", data, principal(r).UserID); err != nil {
			storeErr(w, err)
			return
		}
	}
	s.audit(r, "update", model.CollSettings, "source-trust", "Source trust order", nil, nil)
	writeJSON(w, http.StatusOK, map[string]any{"trust": clean})
}

// ---- ranking the queue ----------------------------------------------------

// stakeOf scores a discovered record 0-10 by what is at stake: for an item
// that would update a fact sheet, that fact sheet's stake in the intent
// graph; for a new item, its own criticality.
func stakeOf(g *intentGraph, d store.Doc) int {
	typ := str(d.Data["type"])
	target := str(d.Data["factSheetId"])
	if target == "" {
		target = str(d.Data["candidateId"])
	}
	if g != nil && target != "" {
		if im, ok := g.impactOf(typ, target, 8); ok {
			return im.Stake
		}
	}
	data, _ := d.Data["data"].(map[string]any)
	return critRank(str(data["criticality"])) * 2
}

func sortByStake(views []map[string]any) {
	sort.SliceStable(views, func(i, j int) bool {
		a, _ := views[i]["stake"].(int)
		b, _ := views[j]["stake"].(int)
		return a > b
	})
}

// ---- a fact sheet's sources, and splitting ----------------------------------

// GET /api/fs/{type}/{id}/sources: the discovered records merged into a
// fact sheet, and which fields each set.
func (s *Server) factSheetSources(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	typ, id := r.PathValue("type"), r.PathValue("id")
	if _, err := s.Store.Get(ctx, typ, id); err != nil {
		storeErr(w, err)
		return
	}
	recs, err := store.ListAll(ctx, s.Store, model.CollDiscovered, store.ListOptions{Filter: map[string]string{"type": typ, "factSheetId": id}})
	if err != nil {
		storeErr(w, err)
		return
	}
	prov := s.loadProvenance(ctx, typ, id)
	out := []map[string]any{}
	for _, d := range recs {
		var fields []string
		for f, p := range prov {
			if p.Kind == "discovered" && p.Source == str(d.Data["source"]) {
				fields = append(fields, f)
			}
		}
		sort.Strings(fields)
		out = append(out, map[string]any{"id": d.ID, "source": d.Data["source"], "key": d.Data["key"], "name": d.Data["name"], "status": d.Data["status"],
			"data": d.Data["data"], "lastSeenAt": d.Data["lastSeenAt"], "fieldsSet": fields})
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /api/discovery/items/{id}/split: take a discovered record off the
// fact sheet it was merged into. "new" makes a fact sheet of its own from
// it; "pending" puts it back in the queue. The fields it set on the old
// fact sheet lose their provenance, so another source or a person can set
// them; their values stay until then.
func (s *Server) splitDiscovered(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Action string `json:"action"`
	}
	if !readJSON(w, r, &b, 4<<10) {
		return
	}
	if b.Action != "new" && b.Action != "pending" {
		writeErr(w, http.StatusBadRequest, "action is new or pending")
		return
	}
	ctx := r.Context()
	rec, err := s.Store.Get(ctx, model.CollDiscovered, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	typ, oldID, source := str(rec.Data["type"]), str(rec.Data["factSheetId"]), str(rec.Data["source"])
	if oldID == "" {
		writeErr(w, http.StatusBadRequest, "this record is not merged into a fact sheet")
		return
	}
	// Another record from the same source still on the fact sheet keeps
	// the provenance; otherwise drop it.
	others, _ := store.ListAll(ctx, s.Store, model.CollDiscovered, store.ListOptions{Filter: map[string]string{"type": typ, "factSheetId": oldID, "source": source}})
	if len(others) <= 1 {
		prov := s.loadProvenance(ctx, typ, oldID)
		for f, p := range prov {
			if p.Kind == "discovered" && p.Source == source {
				delete(prov, f)
			}
		}
		s.saveProvenance(ctx, typ, oldID, prov)
	}
	delete(rec.Data, "factSheetId")
	delete(rec.Data, "candidateId")
	delete(rec.Data, "conflicts")
	rec.Data["splitFrom"] = oldID
	var newID string
	if b.Action == "pending" {
		rec.Data["status"] = "pending"
		rec.Data["proposal"] = "create"
		if _, err := s.Store.Update(ctx, model.CollDiscovered, rec.ID, rec.Data, 0, principal(r).UserID); err != nil {
			storeErr(w, err)
			return
		}
	} else {
		if _, err := s.Store.Update(ctx, model.CollDiscovered, rec.ID, rec.Data, 0, principal(r).UserID); err != nil {
			storeErr(w, err)
			return
		}
		rec, _ = s.Store.Get(ctx, model.CollDiscovered, rec.ID)
		nrec, err := s.approveRecord(ctx, rec, "create", "", principal(r).UserID)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		newID = str(nrec.Data["factSheetId"])
	}
	s.audit(r, "split", model.CollDiscovered, rec.ID, str(rec.Data["name"]), nil, map[string]any{"from": oldID, "to": newID, "source": source})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "factSheetId": newID})
}
