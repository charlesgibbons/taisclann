package api

import (
	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Review queue for discovered items.

func (s *Server) recordView(r *http.Request, d store.Doc) map[string]any {
	v := map[string]any{"id": d.ID, "version": d.Version}
	for k, x := range d.Data {
		v[k] = x
	}
	// For links and approved records, show the current fact sheet values so
	// reviewers see exactly what would change.
	typ := str(d.Data["type"])
	target := str(d.Data["factSheetId"])
	if target == "" {
		target = str(d.Data["candidateId"])
	}
	if target != "" {
		if fs, err := s.Store.Get(r.Context(), typ, target); err == nil {
			v["current"] = fs.Data
			v["currentName"] = fs.Data["name"]
		}
	}
	return v
}

func (s *Server) discoverySummary(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	recs, err := store.ListAll(ctx, s.Store, model.CollDiscovered, store.ListOptions{})
	if err != nil {
		storeErr(w, err)
		return
	}
	out := map[string]int{"pending": 0, "conflicts": 0, "missing": 0, "rejected": 0, "approved": 0}
	for _, d := range recs {
		st := str(d.Data["status"])
		out[st]++
		if c, _ := d.Data["conflicts"].(map[string]any); st == "approved" && len(c) > 0 {
			out["conflicts"]++
		}
		if st == "approved" && str(d.Data["missingSince"]) != "" {
			out["missing"]++
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) listDiscovered(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	view := q.Get("view")
	filter := map[string]string{}
	for _, f := range []string{"source", "type"} {
		if v := q.Get(f); v != "" {
			filter[f] = v
		}
	}
	switch view {
	case "", "pending":
		filter["status"] = "pending"
	case "rejected", "approved":
		filter["status"] = view
	case "conflicts", "missing":
		filter["status"] = "approved"
	default:
		writeErr(w, http.StatusBadRequest, "view must be pending, conflicts, missing, approved or rejected")
		return
	}
	recs, err := store.ListAll(ctx, s.Store, model.CollDiscovered, store.ListOptions{Filter: filter, Query: q.Get("q"), Sort: "name"})
	if err != nil {
		storeErr(w, err)
		return
	}
	out := []map[string]any{}
	// Pending items and changes are ranked by what is at stake, unless the
	// caller asks for names (sort=name).
	var g *intentGraph
	rank := q.Get("sort") != "name" && (view == "" || view == "pending" || view == "conflicts")
	if rank {
		g, _ = s.loadIntentGraph(ctx)
	}
	for _, d := range recs {
		c, _ := d.Data["conflicts"].(map[string]any)
		if view == "conflicts" && len(c) == 0 {
			continue
		}
		if view == "missing" && str(d.Data["missingSince"]) == "" {
			continue
		}
		v := s.recordView(r, d)
		if rank {
			v["stake"] = stakeOf(g, d)
		}
		out = append(out, v)
		if len(out) >= 1000 {
			break
		}
	}
	if rank {
		sortByStake(out)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getDiscovered(w http.ResponseWriter, r *http.Request) {
	d, err := s.Store.Get(r.Context(), model.CollDiscovered, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.recordView(r, d))
}

func (s *Server) reviewActor(r *http.Request) string { return principal(r).UserID }

func (s *Server) approveDiscovered(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Action      string `json:"action"` // create | link (default: the proposal)
		FactSheetID string `json:"factSheetId"`
		// Extra fields set by the reviewer, such as criticality or owner.
		Fields map[string]any `json:"fields"`
		// Relations added by the reviewer, from the approved fact sheet,
		// such as "supports capability" or "owned by".
		Relations []struct {
			Type   string `json:"type"`
			ToType string `json:"toType"`
			ToID   string `json:"toId"`
		} `json:"relations"`
	}
	if !readJSON(w, r, &b, 0) {
		return
	}
	ctx := r.Context()
	for _, rel := range b.Relations {
		if _, err := s.Store.Get(ctx, model.CollRelationTypes, rel.Type); err != nil {
			writeErr(w, http.StatusBadRequest, "unknown relation type "+rel.Type)
			return
		}
		if _, err := s.Store.Get(ctx, rel.ToType, rel.ToID); err != nil || strings.HasPrefix(rel.ToType, "_") {
			writeErr(w, http.StatusBadRequest, "the fact sheet to relate to does not exist")
			return
		}
	}
	for k := range b.Fields {
		if !store.ValidField(k) || k == "name" {
			writeErr(w, http.StatusBadRequest, "invalid field "+k)
			return
		}
	}
	rec, err := s.Store.Get(ctx, model.CollDiscovered, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	if str(rec.Data["status"]) == "approved" {
		writeErr(w, http.StatusConflict, "already approved")
		return
	}
	updated, err := s.approveRecord(ctx, rec, b.Action, b.FactSheetID, s.reviewActor(r))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	typ, fsID := str(updated.Data["type"]), str(updated.Data["factSheetId"])
	if len(b.Fields) > 0 {
		if fs, err := s.Store.Get(ctx, typ, fsID); err == nil {
			var set []string
			for k, v := range b.Fields {
				if isEmpty(v) {
					continue
				}
				fs.Data[k] = v
				set = append(set, k)
			}
			if data, err := cleanData(fs.Data); err == nil && len(set) > 0 {
				syncLifecycle(typ, data)
				if _, err := s.Store.Update(ctx, typ, fsID, data, 0, s.reviewActor(r)); err == nil {
					s.markFields(ctx, typ, fsID, set, "manual", "", s.reviewActor(r))
				}
			}
		}
	}
	for _, rel := range b.Relations {
		dup, _, _ := s.Store.List(ctx, model.CollRelations, store.ListOptions{Limit: 1, Filter: map[string]string{
			"from": fsID, "fromType": typ, "to": rel.ToID, "toType": rel.ToType, "type": rel.Type}})
		if len(dup) == 0 {
			_, _ = s.Store.Create(ctx, model.CollRelations, "", map[string]any{
				"fromType": typ, "from": fsID, "toType": rel.ToType, "to": rel.ToID, "type": rel.Type}, s.reviewActor(r))
		}
	}
	s.audit(r, "approve", model.CollDiscovered, rec.ID, str(rec.Data["name"]), nil, map[string]any{
		"source": rec.Data["source"], "type": rec.Data["type"], "factSheetId": updated.Data["factSheetId"]})
	writeJSON(w, http.StatusOK, s.recordView(r, updated))
}

func (s *Server) setDiscoveredStatus(status string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		rec, err := s.Store.Get(ctx, model.CollDiscovered, r.PathValue("id"))
		if err != nil {
			storeErr(w, err)
			return
		}
		cur := str(rec.Data["status"])
		if status == "rejected" && cur != "pending" {
			writeErr(w, http.StatusBadRequest, "only pending items can be rejected")
			return
		}
		if status == "pending" && cur != "rejected" {
			writeErr(w, http.StatusBadRequest, "only rejected items can be reopened")
			return
		}
		rec.Data["status"] = status
		if status == "pending" {
			if cand, ok := s.findCandidate(ctx, str(rec.Data["type"]), matchesOf(rec)); ok {
				rec.Data["proposal"], rec.Data["candidateId"], rec.Data["candidateName"] = "link", cand.ID, str(cand.Data["name"])
			} else {
				rec.Data["proposal"] = "create"
			}
		}
		u, err := s.Store.Update(ctx, model.CollDiscovered, rec.ID, rec.Data, 0, s.reviewActor(r))
		if err != nil {
			storeErr(w, err)
			return
		}
		action := "reject"
		if status == "pending" {
			action = "reopen"
		}
		s.audit(r, action, model.CollDiscovered, rec.ID, str(rec.Data["name"]), nil, map[string]any{"source": rec.Data["source"]})
		writeJSON(w, http.StatusOK, s.recordView(r, u))
	}
}

func matchesOf(rec store.Doc) []ingestMatch {
	var out []ingestMatch
	_ = remarshal(rec.Data["match"], &out)
	return out
}

// resolveChanges accepts or dismisses conflicting discovered values.
func (s *Server) resolveChanges(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Accept  []string `json:"accept"`
		Dismiss []string `json:"dismiss"`
	}
	if !readJSON(w, r, &b, 0) {
		return
	}
	ctx := r.Context()
	rec, err := s.Store.Get(ctx, model.CollDiscovered, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	typ, fsID := str(rec.Data["type"]), str(rec.Data["factSheetId"])
	fs, err := s.Store.Get(ctx, typ, fsID)
	if err != nil {
		storeErr(w, err)
		return
	}
	conflicts, _ := rec.Data["conflicts"].(map[string]any)
	dismissed, _ := rec.Data["dismissed"].(map[string]any)
	if dismissed == nil {
		dismissed = map[string]any{}
	}
	var accepted []string
	for _, f := range b.Accept {
		c, ok := conflicts[f].(map[string]any)
		if !ok {
			continue
		}
		fs.Data[f] = c["discovered"]
		accepted = append(accepted, f)
		delete(conflicts, f)
		delete(dismissed, f)
	}
	for _, f := range b.Dismiss {
		if c, ok := conflicts[f].(map[string]any); ok {
			dismissed[f] = c["discovered"]
			delete(conflicts, f)
		}
	}
	if len(accepted) > 0 {
		if _, err := cleanData(fs.Data); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		syncLifecycle(typ, fs.Data)
		if _, err := s.Store.Update(ctx, typ, fsID, fs.Data, 0, s.reviewActor(r)); err != nil {
			storeErr(w, err)
			return
		}
		s.markFields(ctx, typ, fsID, accepted, "discovered", str(rec.Data["source"]), s.reviewActor(r))
	}
	rec.Data["conflicts"] = conflicts
	rec.Data["dismissed"] = dismissed
	u, err := s.Store.Update(ctx, model.CollDiscovered, rec.ID, rec.Data, 0, s.reviewActor(r))
	if err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "review_changes", typ, fsID, str(fs.Data["name"]), accepted, map[string]any{"source": rec.Data["source"], "dismissed": b.Dismiss})
	writeJSON(w, http.StatusOK, s.recordView(r, u))
}

func (s *Server) bulkDiscovered(w http.ResponseWriter, r *http.Request) {
	var b struct {
		IDs    []string `json:"ids"`
		Action string   `json:"action"` // approve | reject
	}
	if !readJSON(w, r, &b, 0) {
		return
	}
	if len(b.IDs) > 1000 || (b.Action != "approve" && b.Action != "reject") {
		writeErr(w, http.StatusBadRequest, "send up to 1000 ids with action approve or reject")
		return
	}
	ctx := r.Context()
	done, failed := 0, []string{}
	for _, id := range b.IDs {
		rec, err := s.Store.Get(ctx, model.CollDiscovered, id)
		if err != nil || str(rec.Data["status"]) != "pending" {
			continue
		}
		if b.Action == "approve" {
			if _, err := s.approveRecord(ctx, rec, "", "", s.reviewActor(r)); err != nil {
				failed = append(failed, str(rec.Data["name"])+": "+err.Error())
				continue
			}
		} else {
			rec.Data["status"] = "rejected"
			if _, err := s.Store.Update(ctx, model.CollDiscovered, id, rec.Data, 0, s.reviewActor(r)); err != nil {
				continue
			}
		}
		done++
	}
	s.audit(r, "bulk_"+b.Action, model.CollDiscovered, "", "", nil, map[string]any{"count": done})
	writeJSON(w, http.StatusOK, map[string]any{"done": done, "failed": failed})
}

func (s *Server) listSources(w http.ResponseWriter, r *http.Request) {
	docs, err := store.ListAll(r.Context(), s.Store, model.CollSources, store.ListOptions{Sort: "name"})
	if err != nil {
		storeErr(w, err)
		return
	}
	out := []map[string]any{}
	for _, d := range docs {
		out = append(out, d.Data)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) putSource(w http.ResponseWriter, r *http.Request) {
	var b struct {
		DisplayName         string              `json:"displayName"`
		AutoApprove         map[string]string   `json:"autoApprove"`
		AuthoritativeFields map[string][]string `json:"authoritativeFields"`
	}
	if !readJSON(w, r, &b, 0) {
		return
	}
	ctx := r.Context()
	name := r.PathValue("name")
	d, err := s.Store.Get(ctx, model.CollSources, name)
	if err != nil {
		storeErr(w, err)
		return
	}
	known, _ := s.typeKeys(ctx)
	auto := map[string]any{}
	for t, mode := range b.AutoApprove {
		if !slices.Contains(known, t) || (mode != "never" && mode != "matched" && mode != "all") {
			writeErr(w, http.StatusBadRequest, "auto-approve must be never, matched or all for a known type")
			return
		}
		if mode != "never" {
			auto[t] = mode
		}
	}
	authf := map[string]any{}
	for t, fields := range b.AuthoritativeFields {
		if !slices.Contains(known, t) {
			writeErr(w, http.StatusBadRequest, "unknown type "+t)
			return
		}
		for _, f := range fields {
			if !store.ValidField(f) {
				writeErr(w, http.StatusBadRequest, "invalid field "+f)
				return
			}
		}
		if len(fields) > 0 {
			authf[t] = fields
		}
	}
	if dn := strings.TrimSpace(b.DisplayName); dn != "" {
		d.Data["displayName"] = dn
	}
	d.Data["autoApprove"] = auto
	d.Data["authoritativeFields"] = authf
	d.Data["updatedAt"] = time.Now().UTC().Format(time.RFC3339)
	if _, err := s.Store.Update(ctx, model.CollSources, name, d.Data, 0, principal(r).UserID); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "update", model.CollSources, name, name, []string{"autoApprove", "authoritativeFields"}, nil)
	writeJSON(w, http.StatusOK, d.Data)
}

// discoveryRoutes are the routes of this component (see modules.go).
func (s *Server) discoveryRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/ingest/{source}", need(auth.PermIngest, s.ingest))
	mux.HandleFunc("GET /api/discovery/summary", need(auth.PermReview, s.discoverySummary))
	mux.HandleFunc("GET /api/discovery/setup", need(auth.PermReview, s.getJourney))
	mux.HandleFunc("PUT /api/discovery/setup", need(auth.PermCollectors, s.putJourney))
	mux.HandleFunc("GET /api/discovery/items", need(auth.PermReview, s.listDiscovered))
	mux.HandleFunc("GET /api/discovery/items/{id}", need(auth.PermReview, s.getDiscovered))
	mux.HandleFunc("POST /api/discovery/items/{id}/approve", need(auth.PermReview, s.approveDiscovered))
	mux.HandleFunc("POST /api/discovery/items/{id}/reject", need(auth.PermReview, s.setDiscoveredStatus("rejected")))
	mux.HandleFunc("POST /api/discovery/items/{id}/reopen", need(auth.PermReview, s.setDiscoveredStatus("pending")))
	mux.HandleFunc("POST /api/discovery/items/{id}/changes", need(auth.PermReview, s.resolveChanges))
	mux.HandleFunc("POST /api/discovery/bulk", need(auth.PermReview, s.bulkDiscovered))
	mux.HandleFunc("GET /api/discovery/sources", need(auth.PermReview, s.listSources))
	mux.HandleFunc("PUT /api/discovery/sources/{name}", need(auth.PermReview, s.putSource))
	mux.HandleFunc("GET /api/discovery/items/{id}/profile", need(auth.PermReview, s.discoveredProfile))
	mux.HandleFunc("POST /api/discovery/items/{id}/split", need(auth.PermReview, s.splitDiscovered))
	mux.HandleFunc("GET /api/discovery/trust", need(auth.PermReview, s.getTrust))
	mux.HandleFunc("PUT /api/discovery/trust", need(auth.PermReview, s.putTrust))
	mux.HandleFunc("GET /api/fs/{type}/{id}/sources", need(auth.PermInventoryRead, s.factSheetSources))
}
