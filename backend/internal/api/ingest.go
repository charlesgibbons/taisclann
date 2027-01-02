package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Discovery ingestion.
//
// Collectors POST batches of discovered items to /api/ingest/{source}. Nothing
// discovered reaches the register without approval: each item becomes a
// "discovered record" that a reviewer approves (create a new fact sheet, or
// link to an existing one), rejects, or leaves pending. Once approved, later
// runs keep the fact sheet up to date, field by field, subject to provenance:
//
//   - a field discovery set before, or an empty field, is updated;
//   - a field a person set (or imported) is NOT overwritten unless the source
//     is configured as authoritative for that field; instead the difference is
//     queued as a change to review.
//
// Relations between discovered items are created once both ends are approved.

var sourceRe = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,40}$`)

type ingestMatch struct {
	Field string `json:"field"`
	Value string `json:"value"`
}

type ingestRelation struct {
	Type   string `json:"type"`
	ToType string `json:"toType"`
	ToKey  string `json:"toKey,omitempty"`
	// ToMatch, in place of ToKey, points at whatever the identifiers find:
	// first an approved item from the same source, then a fact sheet. Probes
	// use it for the servers they connect to: {"field":"ipAddress",...}.
	ToMatch []ingestMatch `json:"toMatch,omitempty"`
	// Via says what carries the dependency, such as "5432/tcp".
	Via string `json:"via,omitempty"`
}

type ingestItem struct {
	Type      string           `json:"type"`
	Key       string           `json:"key"`
	Data      map[string]any   `json:"data"`
	Match     []ingestMatch    `json:"match"`
	Relations []ingestRelation `json:"relations"`
}

type ingestRequest struct {
	RunID string       `json:"runId"`
	Items []ingestItem `json:"items"`
	// Complete marks the end of a full run for the listed types: approved
	// items of those types not seen in any batch with this RunID are flagged
	// as missing. Send it on the last batch only.
	Complete bool     `json:"complete"`
	Types    []string `json:"types"`
	// Description of the source, shown to reviewers (first run only).
	SourceName string `json:"sourceName"`
	// KeyPrefix narrows a complete run to the items whose keys are the
	// prefix or start with it and a colon: one host of many that share a
	// source, as probes do.
	KeyPrefix string `json:"keyPrefix"`
	// Warnings are the sender's notes about the run (probes only).
	Warnings []string `json:"warnings"`
}

type ingestResult struct {
	RunID      string   `json:"runId"`
	Received   int      `json:"received"`
	New        int      `json:"new"`        // new records queued for review
	Updated    int      `json:"updated"`    // approved fact sheets updated
	Unchanged  int      `json:"unchanged"`  // seen, nothing to do
	Conflicts  int      `json:"conflicts"`  // changes queued because a person set the field
	Rejected   int      `json:"rejected"`   // items a reviewer rejected earlier
	Relations  int      `json:"relations"`  // relations created
	Missing    int      `json:"missing"`    // approved items not seen in a complete run
	AutoLinked int      `json:"autoLinked"` // approved automatically by source settings
	Errors     []string `json:"errors"`
}

const maxIngestItems = 5000

func recordID(source, typ, key string) string {
	h := sha256.Sum256([]byte(source + "\x00" + typ + "\x00" + key))
	return hex.EncodeToString(h[:16])
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func isEmpty(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(t) == ""
	case []any:
		return len(t) == 0
	}
	return false
}

func toAnyMap(v any) map[string]any {
	m := map[string]any{}
	_ = remarshal(v, &m)
	return m
}

// ensureSource creates the source on first use and returns its settings.
func (s *Server) ensureSource(ctx context.Context, name, display string) (store.Doc, error) {
	d, err := s.Store.Get(ctx, model.CollSources, name)
	if err == nil {
		return d, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return d, err
	}
	if display == "" {
		display = name
	}
	return s.Store.Create(ctx, model.CollSources, name, map[string]any{
		"name": name, "displayName": display,
		// Nothing is approved automatically until a reviewer says so.
		"autoApprove":         map[string]any{},
		"authoritativeFields": map[string]any{},
	}, "system")
}

func sourceAuthoritative(src store.Doc, typ, field string) bool {
	m, _ := src.Data["authoritativeFields"].(map[string]any)
	return slices.Contains(strSlice(m[typ]), field)
}

func sourceAutoApprove(src store.Doc, typ string) string {
	m, _ := src.Data["autoApprove"].(map[string]any)
	switch v := str(m[typ]); v {
	case "matched", "all":
		return v
	}
	return "never"
}

// findCandidate returns the single existing fact sheet matching the first
// identifier that matches exactly one fact sheet.
func (s *Server) findCandidate(ctx context.Context, typ string, match []ingestMatch) (store.Doc, bool) {
	for _, m := range match {
		if !store.ValidField(m.Field) || strings.TrimSpace(m.Value) == "" {
			continue
		}
		docs, total, err := s.Store.List(ctx, typ, store.ListOptions{Filter: map[string]string{m.Field: m.Value}, Limit: 2})
		if err == nil && total == 1 {
			return docs[0], true
		}
		if m.Field == "name" && total == 0 {
			// Names often differ only in case.
			all, _ := store.ListAll(ctx, s.Store, typ, store.ListOptions{Query: m.Value})
			var hit []store.Doc
			for _, d := range all {
				if strings.EqualFold(str(d.Data["name"]), m.Value) {
					hit = append(hit, d)
				}
			}
			if len(hit) == 1 {
				return hit[0], true
			}
		}
		if m.Field == "name" && typ == "organisation" && total == 0 {
			// Discovery reports departments by the name other systems use,
			// such as "HR"; an organisation can list those names.
			if d, ok := s.organisationByDepartment(ctx, m.Value); ok {
				return d, true
			}
		}
	}
	return store.Doc{}, false
}

// organisationByDepartment finds the one organisation whose department names
// include this name, ignoring case.
func (s *Server) organisationByDepartment(ctx context.Context, name string) (store.Doc, bool) {
	all, err := store.ListAll(ctx, s.Store, "organisation", store.ListOptions{})
	if err != nil {
		return store.Doc{}, false
	}
	var hit []store.Doc
	for _, d := range all {
		for _, n := range listValues(d.Data["departmentNames"]) {
			if strings.EqualFold(strings.TrimSpace(n), strings.TrimSpace(name)) {
				hit = append(hit, d)
				break
			}
		}
	}
	if len(hit) == 1 {
		return hit[0], true
	}
	return store.Doc{}, false
}

func (s *Server) ingest(w http.ResponseWriter, r *http.Request) {
	source := r.PathValue("source")
	if !sourceRe.MatchString(source) {
		writeErr(w, http.StatusBadRequest, "source names are 2-41 lowercase letters, digits, - or _")
		return
	}
	var req ingestRequest
	if !readJSON(w, r, &req, 32<<20) {
		return
	}
	p := principal(r)
	if p.CollectorID != "" {
		// Collector agents may only send items for their own connections.
		src, err := s.Store.Get(r.Context(), model.CollSources, source)
		if err != nil || str(src.Data["collectorId"]) != p.CollectorID {
			writeErr(w, http.StatusForbidden, "this collector does not run the connection "+source)
			return
		}
		s.touchCollector(r.Context(), p.CollectorID, nil)
	}
	if p.ProbeID != "" {
		if err := checkProbeBatch(p, source, req); err != nil {
			writeErr(w, http.StatusForbidden, err.Error())
			return
		}
	}
	res, code, err := s.ingestBatch(r.Context(), source, req)
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	if p.ProbeID != "" {
		s.touchProbe(r.Context(), p.ProbeID, req, res)
	}
	s.audit(r, "ingest", model.CollDiscovered, "", source, nil, map[string]any{
		"runId": res.RunID, "received": res.Received, "new": res.New, "updated": res.Updated,
		"conflicts": res.Conflicts, "relations": res.Relations, "missing": res.Missing, "errors": len(res.Errors)})
	writeJSON(w, http.StatusOK, res)
}

// ingestBatch processes one batch for a source. It is used by the ingest API
// and by connections Taisclann runs itself.
func (s *Server) ingestBatch(ctx context.Context, source string, req ingestRequest) (ingestResult, int, error) {
	if len(req.Items) > maxIngestItems {
		return ingestResult{}, http.StatusRequestEntityTooLarge, fmt.Errorf("send at most %d items per request", maxIngestItems)
	}
	known, err := s.typeKeys(ctx)
	if err != nil {
		return ingestResult{}, http.StatusInternalServerError, err
	}
	for _, t := range req.Types {
		if !slices.Contains(known, t) {
			return ingestResult{}, http.StatusBadRequest, errors.New("unknown type in types: " + t)
		}
	}
	src, err := s.ensureSource(ctx, source, req.SourceName)
	if err != nil {
		return ingestResult{}, http.StatusInternalServerError, err
	}
	if req.RunID == "" {
		req.RunID = time.Now().UTC().Format("20060102T150405Z") + "-" + auth.RandomToken(4)
	}
	if len(req.RunID) > 80 {
		req.RunID = req.RunID[:80]
	}
	now := time.Now().UTC().Format(time.RFC3339)
	res := ingestResult{RunID: req.RunID, Received: len(req.Items), Errors: []string{}}
	addErr := func(format string, a ...any) {
		if len(res.Errors) < 100 {
			res.Errors = append(res.Errors, fmt.Sprintf(format, a...))
		}
	}
	seen := map[string]bool{}
	actor := "discovery:" + source
	env := s.newEnvResolver(ctx, src)
	byType := map[string]int{}

	for i, it := range req.Items {
		if !slices.Contains(known, it.Type) {
			addErr("item %d: unknown type %q", i, it.Type)
			continue
		}
		it.Key = strings.TrimSpace(it.Key)
		if it.Key == "" || len(it.Key) > 300 {
			addErr("item %d: key is required (at most 300 characters)", i)
			continue
		}
		data, err := cleanData(it.Data)
		if err != nil {
			addErr("item %d (%s): %v", i, it.Key, err)
			continue
		}
		if len(it.Match) > 10 || len(it.Relations) > 500 {
			addErr("item %d (%s): too many match rules or relations", i, it.Key)
			continue
		}
		rels := []ingestRelation{}
		for _, rel := range it.Relations {
			if _, err := s.Store.Get(ctx, model.CollRelationTypes, rel.Type); err != nil || !slices.Contains(known, rel.ToType) || (rel.ToKey == "" && !validToMatch(rel.ToMatch)) {
				addErr("item %d (%s): invalid relation %q to %s", i, it.Key, rel.Type, rel.ToType)
				continue
			}
			if rel.ToKey != "" {
				rel.ToMatch = nil
			}
			rel.Via = truncate(rel.Via, 200)
			rels = append(rels, rel)
		}
		id := recordID(source, it.Type, it.Key)
		if seen[id] {
			continue
		}
		seen[id] = true
		byType[it.Type]++
		envID, envName, envKnown := env.resolve(it.Type, data)
		if envKnown && env.typeHasField(it.Type) && isEmpty(data["environment"]) {
			data["environment"] = envID
		}

		rec, err := s.Store.Get(ctx, model.CollDiscovered, id)
		if errors.Is(err, store.ErrNotFound) {
			rd := map[string]any{
				"source": source, "type": it.Type, "key": it.Key, "name": data["name"], "data": data,
				"match": toAnySlice(it.Match), "relations": toAnySlice(rels), "status": "pending",
				"firstSeen": now, "lastSeen": now, "lastRun": req.RunID,
			}
			env.annotate(rd, envID, envName, envKnown)
			recordHistory(rd, data, now)
			cand, ok := s.findCandidate(ctx, it.Type, it.Match)
			rd["proposal"] = "create"
			if ok {
				rd["proposal"], rd["candidateId"], rd["candidateName"] = "link", cand.ID, str(cand.Data["name"])
			}
			rec, err = s.Store.Create(ctx, model.CollDiscovered, id, rd, actor)
			if err != nil {
				addErr("item %d (%s): %v", i, it.Key, err)
				continue
			}
			res.New++
			if mode := sourceAutoApprove(src, it.Type); mode == "all" || (mode == "matched" && ok) {
				if _, err := s.approveRecord(ctx, rec, "", "", actor); err == nil {
					res.AutoLinked++
					res.New--
				}
			}
			continue
		}
		if err != nil {
			addErr("item %d (%s): %v", i, it.Key, err)
			continue
		}

		rec.Data["data"] = data
		rec.Data["name"] = data["name"]
		rec.Data["match"] = toAnySlice(it.Match)
		rec.Data["relations"] = toAnySlice(rels)
		rec.Data["lastSeen"] = now
		rec.Data["lastRun"] = req.RunID
		delete(rec.Data, "missingSince")
		env.annotate(rec.Data, envID, envName, envKnown)
		recordHistory(rec.Data, data, now)

		switch str(rec.Data["status"]) {
		case "rejected":
			res.Rejected++
			_, _ = s.Store.Update(ctx, model.CollDiscovered, id, rec.Data, 0, actor)
		case "pending":
			if cand, ok := s.findCandidate(ctx, it.Type, it.Match); ok {
				rec.Data["proposal"], rec.Data["candidateId"], rec.Data["candidateName"] = "link", cand.ID, str(cand.Data["name"])
			} else {
				rec.Data["proposal"] = "create"
				delete(rec.Data, "candidateId")
				delete(rec.Data, "candidateName")
			}
			_, _ = s.Store.Update(ctx, model.CollDiscovered, id, rec.Data, 0, actor)
			res.Unchanged++
		case "approved":
			changed, conflicts, err := s.applyDiscovered(ctx, &rec, src, actor)
			if errors.Is(err, store.ErrNotFound) {
				// The fact sheet was deleted: queue the item again.
				rec.Data["status"], rec.Data["proposal"] = "pending", "create"
				delete(rec.Data, "factSheetId")
				res.New++
			} else if err != nil {
				addErr("item %d (%s): %v", i, it.Key, err)
			} else {
				if changed > 0 {
					res.Updated++
				} else {
					res.Unchanged++
				}
				res.Conflicts += conflicts
			}
			_, _ = s.Store.Update(ctx, model.CollDiscovered, id, rec.Data, 0, actor)
		}
	}

	res.Relations = s.resolveRelations(ctx, source, actor)

	var warnings []string
	if req.Complete && len(req.Types) > 0 {
		all, _ := store.ListAll(ctx, s.Store, model.CollDiscovered, store.ListOptions{Filter: map[string]string{"source": source}})
		recs := all
		if req.KeyPrefix != "" {
			recs = nil
			for _, rec := range all {
				if k := str(rec.Data["key"]); k == req.KeyPrefix || strings.HasPrefix(k, req.KeyPrefix+":") {
					recs = append(recs, rec)
				}
			}
		}
		// Guard against a broken run (an API change, a lost permission)
		// flagging the whole estate as missing: compare with the last
		// complete run, per type.
		seenNow := map[string]int{}
		for _, rec := range recs {
			if seen[rec.ID] || str(rec.Data["lastRun"]) == req.RunID {
				seenNow[str(rec.Data["type"])]++
			}
		}
		prev, _ := src.Data["lastCompleteCounts"].(map[string]any)
		scopes, _ := src.Data["scopeCounts"].(map[string]any)
		if req.KeyPrefix != "" {
			prev, _ = scopes[req.KeyPrefix].(map[string]any)
		}
		counts := map[string]any{}
		for k, v := range prev {
			counts[k] = v
		}
		// One type far below its last count means the run itself is
		// unreliable (usually a lost permission), so nothing from it is
		// flagged as missing, even for types too small to judge, and the
		// counts to compare with stay those of the last good run.
		suspect := false
		for _, t := range req.Types {
			before, _ := prev[t].(float64)
			now := float64(seenNow[t])
			if (before >= 10 && now < before*0.7) || (before >= 4 && now <= before/2) {
				suspect = true
				warnings = append(warnings, fmt.Sprintf("%s: %d seen, against %d last time.", t, seenNow[t], int(before)))
			}
		}
		if suspect {
			warnings = append(warnings, "Nothing from this run was flagged as no longer seen; check the source before the next run.")
		} else {
			for _, t := range req.Types {
				counts[t] = float64(seenNow[t])
			}
			if req.KeyPrefix != "" {
				if scopes == nil {
					scopes = map[string]any{}
				}
				scopes[req.KeyPrefix] = counts
				src.Data["scopeCounts"] = scopes
			} else {
				src.Data["lastCompleteCounts"] = counts
			}
		}
		for _, rec := range recs {
			// Seen in this request or an earlier batch of the same run.
			if suspect || seen[rec.ID] || str(rec.Data["lastRun"]) == req.RunID || !slices.Contains(req.Types, str(rec.Data["type"])) || str(rec.Data["status"]) != "approved" {
				continue
			}
			if str(rec.Data["missingSince"]) == "" {
				rec.Data["missingSince"] = now
				_, _ = s.Store.Update(ctx, model.CollDiscovered, rec.ID, rec.Data, 0, actor)
			}
			res.Missing++
		}
	}

	src.Data["lastRunAt"] = now
	src.Data["lastRunId"] = req.RunID
	src.Data["lastResult"] = toAnyMap(res)
	if _, err := s.Store.Update(ctx, model.CollSources, source, src.Data, 0, actor); err != nil {
		// A concurrent settings change: retry once on the current version.
		if cur, err2 := s.Store.Get(ctx, model.CollSources, source); err2 == nil {
			for _, k := range []string{"lastRunAt", "lastRunId", "lastResult", "lastCompleteCounts"} {
				cur.Data[k] = src.Data[k]
			}
			// Other hosts' counts may have changed meanwhile: keep them.
			if mine, ok := src.Data["scopeCounts"].(map[string]any); ok && req.KeyPrefix != "" {
				theirs, _ := cur.Data["scopeCounts"].(map[string]any)
				if theirs == nil {
					theirs = map[string]any{}
				}
				if c, ok := mine[req.KeyPrefix]; ok {
					theirs[req.KeyPrefix] = c
				}
				cur.Data["scopeCounts"] = theirs
			}
			_, _ = s.Store.Update(ctx, model.CollSources, source, cur.Data, 0, actor)
		}
	}
	s.recordRunBatch(ctx, source, req.RunID, res, byType, req.Complete, warnings)
	if res.New > 0 || res.Conflicts > 0 {
		n, c := res.New, res.Conflicts
		s.emit(ctx, "review.waiting", "", func() map[string]any {
			return map[string]any{"source": source, "new": n, "conflicts": c,
				"link": strings.TrimRight(s.Cfg.PublicURL, "/") + "/discovery"}
		})
	}
	return res, http.StatusOK, nil
}

// recordHistory keeps a short daily history of usage numbers, for the
// application profile's trend.
func recordHistory(rec map[string]any, data map[string]any, now string) {
	v, ok := data["activeUsers"].(float64)
	if !ok {
		return
	}
	day := now[:10]
	hist, _ := rec["history"].(map[string]any)
	if hist == nil {
		hist = map[string]any{}
	}
	list, _ := hist["activeUsers"].([]any)
	if n := len(list); n > 0 {
		if last, _ := list[n-1].(map[string]any); str(last["date"]) == day {
			list = list[:n-1]
		}
	}
	list = append(list, map[string]any{"date": day, "value": v})
	if len(list) > 120 {
		list = list[len(list)-120:]
	}
	hist["activeUsers"] = list
	rec["history"] = hist
}

func toAnySlice(v any) []any {
	out := []any{}
	_ = remarshal(v, &out)
	return out
}

// applyDiscovered brings an approved record's fact sheet up to date. It
// returns how many fields changed and how many conflicts were queued.
func (s *Server) applyDiscovered(ctx context.Context, rec *store.Doc, src store.Doc, actor string) (int, int, error) {
	typ, fsID := str(rec.Data["type"]), str(rec.Data["factSheetId"])
	source := str(rec.Data["source"])
	fs, err := s.Store.Get(ctx, typ, fsID)
	if err != nil {
		return 0, 0, err
	}
	prov := s.loadProvenance(ctx, typ, fsID)
	trust := s.loadTrust(ctx)
	disc, _ := rec.Data["data"].(map[string]any)
	conflicts, _ := rec.Data["conflicts"].(map[string]any)
	if conflicts == nil {
		conflicts = map[string]any{}
	}
	dismissed, _ := rec.Data["dismissed"].(map[string]any)

	var changedFields []string
	newConflicts := 0
	keys := make([]string, 0, len(disc))
	for k := range disc {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := disc[k]
		cur, has := fs.Data[k]
		if has && jsonEqual(cur, v) {
			delete(conflicts, k)
			continue
		}
		p, hasProv := prov[k]
		ours := hasProv && p.Kind == "discovered" && p.Source == source
		// A value set by a person, an import or another discovery source
		// is not overwritten: the difference is queued for review, unless
		// this source is trusted for the field. So two sources that
		// disagree do not overwrite each other on every run.
		// When another discovery source set the value and the trust order
		// names both, the one trusted first wins, with nothing to review.
		decided, wins := false, false
		if hasProv && p.Kind == "discovered" && !ours {
			decided, wins = trust.outranks(typ, k, source, p.Source)
		}
		switch {
		case decided && !wins:
			delete(conflicts, k)
			continue
		case isEmpty(cur) || ours || sourceAuthoritative(src, typ, k) || (decided && wins):
			fs.Data[k] = v
			changedFields = append(changedFields, k)
			delete(conflicts, k)
		default:
			if d, ok := dismissed[k]; ok && jsonEqual(d, v) {
				continue // a reviewer already chose to keep the current value
			}
			if old, ok := conflicts[k].(map[string]any); !ok || !jsonEqual(old["discovered"], v) {
				newConflicts++
			}
			c := map[string]any{"current": cur, "discovered": v}
			if hasProv {
				c["currentKind"], c["currentSource"] = p.Kind, p.Source
			}
			conflicts[k] = c
		}
	}
	rec.Data["conflicts"] = conflicts
	if len(changedFields) == 0 {
		return 0, newConflicts, nil
	}
	if _, err := cleanData(fs.Data); err != nil {
		return 0, newConflicts, err
	}
	syncLifecycle(typ, fs.Data)
	if _, err := s.Store.Update(ctx, typ, fsID, fs.Data, 0, actor); err != nil {
		return 0, newConflicts, err
	}
	s.markFields(ctx, typ, fsID, changedFields, "discovered", source, "")
	return len(changedFields), newConflicts, nil
}

// approveRecord creates or links the fact sheet for a discovered record.
// targetID overrides the proposed link target; action "create" forces a new fact sheet.
func (s *Server) approveRecord(ctx context.Context, rec store.Doc, action, targetID, actor string) (store.Doc, error) {
	typ := str(rec.Data["type"])
	source := str(rec.Data["source"])
	src, err := s.ensureSource(ctx, source, "")
	if err != nil {
		return rec, err
	}
	if action == "" {
		action = str(rec.Data["proposal"])
		// The proposal was made when the item arrived. Since then another
		// approval (say, the same server from another source) may have
		// created a matching fact sheet: link to it rather than make a
		// duplicate. A reviewer who explicitly chooses "create" still can.
		if action == "create" {
			if cand, ok := s.findCandidate(ctx, typ, matchesOf(rec)); ok {
				action, targetID = "link", cand.ID
			}
		}
	}
	if targetID == "" && action == "link" {
		targetID = str(rec.Data["candidateId"])
	}
	disc, _ := rec.Data["data"].(map[string]any)
	switch action {
	case "link":
		if _, err := s.Store.Get(ctx, typ, targetID); err != nil {
			return rec, errors.New("the fact sheet to link to no longer exists")
		}
		rec.Data["factSheetId"] = targetID
		rec.Data["status"] = "approved"
		if _, _, err := s.applyDiscovered(ctx, &rec, src, actor); err != nil {
			return rec, err
		}
	case "create":
		data, err := cleanData(cloneMap(disc))
		if err != nil {
			return rec, err
		}
		syncLifecycle(typ, data)
		fs, err := s.Store.Create(ctx, typ, "", data, actor)
		if err != nil {
			return rec, err
		}
		s.markFields(ctx, typ, fs.ID, keys(data), "discovered", source, "")
		rec.Data["factSheetId"] = fs.ID
		rec.Data["status"] = "approved"
	default:
		return rec, errors.New("action must be create or link")
	}
	rec.Data["approvedAt"] = time.Now().UTC().Format(time.RFC3339)
	rec.Data["approvedBy"] = actor
	delete(rec.Data, "proposal")
	delete(rec.Data, "candidateId")
	delete(rec.Data, "candidateName")
	updated, err := s.Store.Update(ctx, model.CollDiscovered, rec.ID, rec.Data, 0, actor)
	if err != nil {
		return rec, err
	}
	s.resolveRelations(ctx, source, actor)
	return updated, nil
}

func cloneMap(m map[string]any) map[string]any {
	out := map[string]any{}
	_ = remarshal(m, &out)
	return out
}

// resolveRelations creates relations between approved records of a source.
func validToMatch(ms []ingestMatch) bool {
	if len(ms) == 0 || len(ms) > 3 {
		return false
	}
	for _, m := range ms {
		if !store.ValidField(m.Field) || strings.TrimSpace(m.Value) == "" || len(m.Value) > 300 {
			return false
		}
	}
	return true
}

// listValues reads a field as one or more values: "10.0.0.5, 10.1.0.5".
func listValues(v any) []string {
	switch t := v.(type) {
	case string:
		var out []string
		for _, f := range strings.FieldsFunc(t, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == ' ' }) {
			out = append(out, strings.ToLower(f))
		}
		return out
	case []any:
		var out []string
		for _, x := range t {
			out = append(out, strings.ToLower(str(x)))
		}
		return out
	case float64:
		return []string{strconv.FormatFloat(t, 'f', -1, 64)}
	}
	return nil
}

// resolveRelations creates relations whose two ends are approved fact sheets.
func (s *Server) resolveRelations(ctx context.Context, source, actor string) int {
	recs, err := store.ListAll(ctx, s.Store, model.CollDiscovered, store.ListOptions{Filter: map[string]string{"source": source, "status": "approved"}})
	if err != nil {
		return 0
	}
	byID := map[string]store.Doc{}
	for _, r := range recs {
		byID[r.ID] = r
	}
	// Approved items by type, field and value, for toMatch.
	type fk struct{ typ, field, value string }
	var byField map[fk]string // -> fact sheet ID, or "" when ambiguous
	index := func() {
		byField = map[fk]string{}
		for _, r := range recs {
			fs, typ := str(r.Data["factSheetId"]), str(r.Data["type"])
			data, _ := r.Data["data"].(map[string]any)
			for f, v := range data {
				vals := listValues(v)
				if f == "ipAddress" {
					vals = append(vals, listValues(data["ipAddresses"])...)
				}
				for _, val := range vals {
					k := fk{typ, f, val}
					if prev, ok := byField[k]; ok && prev != fs {
						byField[k] = ""
					} else {
						byField[k] = fs
					}
				}
			}
		}
	}
	lookup := map[fk]string{}
	matchTarget := func(toType string, ms []ingestMatch) string {
		if byField == nil {
			index()
		}
		for _, m := range ms {
			k := fk{toType, m.Field, strings.ToLower(strings.TrimSpace(m.Value))}
			if fs, ok := byField[k]; ok {
				if fs != "" {
					return fs
				}
				continue // more than one item has it
			}
			if fs, ok := lookup[k]; ok {
				if fs != "" {
					return fs
				}
				continue
			}
			docs, total, err := s.Store.List(ctx, toType, store.ListOptions{Filter: map[string]string{m.Field: strings.TrimSpace(m.Value)}, Limit: 2})
			if err == nil && total == 1 {
				lookup[k] = docs[0].ID
				return docs[0].ID
			}
			lookup[k] = ""
		}
		return ""
	}
	created := 0
	for _, r := range recs {
		rels, _ := r.Data["relations"].([]any)
		for _, x := range rels {
			m, _ := x.(map[string]any)
			fromType, from := str(r.Data["type"]), str(r.Data["factSheetId"])
			toType, to := str(m["toType"]), ""
			inferred := false
			if key := str(m["toKey"]); key != "" {
				target, ok := byID[recordID(source, toType, key)]
				if !ok {
					continue // the other end is not approved yet
				}
				toType, to = str(target.Data["type"]), str(target.Data["factSheetId"])
			} else {
				var ms []ingestMatch
				_ = remarshal(m["toMatch"], &ms)
				if !validToMatch(ms) {
					continue
				}
				to, inferred = matchTarget(toType, ms), true
			}
			if from == "" || to == "" || (fromType == toType && from == to) {
				continue
			}
			dup, _, _ := s.Store.List(ctx, model.CollRelations, store.ListOptions{Limit: 1, Filter: map[string]string{
				"from": from, "fromType": fromType, "to": to, "toType": toType, "type": str(m["type"])}})
			if len(dup) > 0 {
				continue
			}
			rel := map[string]any{
				"fromType": fromType, "from": from, "toType": toType, "to": to, "type": str(m["type"]),
				"source": source, "discovered": true,
			}
			if v := str(m["via"]); v != "" {
				rel["via"] = v
			}
			if inferred {
				rel["inferred"] = true
			}
			if _, err := s.Store.Create(ctx, model.CollRelations, "", rel, actor); err == nil {
				created++
			}
		}
	}
	return created
}
