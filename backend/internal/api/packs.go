package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/packs"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Starter packs: built-in demo estates and baselines. Installing one creates
// its records and relations, adds its fields to the metamodel and renames the
// organisation tree's levels, and keeps a note of all of it in the "_pack"
// collection. Removing it takes away what it made, but by default only the
// records nobody has changed and nothing else links to.

// installedPack is the note kept for each installed pack.
type installedPack struct {
	Key             string              `json:"key"`
	Name            string              `json:"name"`
	Kind            string              `json:"kind"`
	Version         int                 `json:"version"`
	InstalledAt     string              `json:"installedAt"`
	InstalledBy     string              `json:"installedBy"`
	InstalledByName string              `json:"installedByName"`
	Records         []packRecordRef     `json:"records"`
	Matched         []packRecordRef     `json:"matched"`
	Relations       []packRelationRef   `json:"relations"`
	FieldsAdded     map[string][]string `json:"fieldsAdded"`
	LevelsBefore    []string            `json:"levelsBefore,omitempty"`
	LevelsAfter     []string            `json:"levelsAfter,omitempty"`
}

type packRecordRef struct {
	Ref     string `json:"ref"`
	Type    string `json:"type"`
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version int    `json:"version"`
	// Hash is of the fields as installed, without the lifecycle status,
	// which Taisclann itself updates as dates pass.
	Hash string `json:"hash,omitempty"`
}

// contentHash fingerprints a record's fields, leaving out the lifecycle
// status that RefreshLifecycles keeps up to date.
func contentHash(data map[string]any) string {
	c := make(map[string]any, len(data))
	for k, v := range data {
		if k != "lifecycle" {
			c[k] = v
		}
	}
	b, _ := json.Marshal(c) // maps marshal with sorted keys
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

type packRelationRef struct {
	ID      string `json:"id"`
	Version int    `json:"version"`
}

func (s *Server) installedPack(ctx context.Context, key string) (*installedPack, error) {
	d, err := s.Store.Get(ctx, model.CollPacks, key)
	if err != nil {
		return nil, err
	}
	var ip installedPack
	if err := remarshal(d.Data, &ip); err != nil {
		return nil, err
	}
	return &ip, nil
}

func packSummary(p *packs.Pack) map[string]any {
	counts := p.Counts()
	return map[string]any{"key": p.Key, "name": p.Name, "kind": p.Kind, "sector": p.Sector, "version": p.Version,
		"summary": p.Summary, "counts": counts, "records": len(p.Records), "relations": len(p.Relations())}
}

func installedView(ip *installedPack) map[string]any {
	if ip == nil {
		return nil
	}
	return map[string]any{"at": ip.InstalledAt, "by": ip.InstalledByName, "version": ip.Version,
		"records": len(ip.Records), "matched": len(ip.Matched), "relations": len(ip.Relations)}
}

func (s *Server) listPacks(w http.ResponseWriter, r *http.Request) {
	all, err := packs.All()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]map[string]any, 0, len(all))
	for _, p := range all {
		v := packSummary(p)
		ip, err := s.installedPack(r.Context(), p.Key)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			storeErr(w, err)
			return
		}
		v["installed"] = installedView(ip)
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, out)
}

// existingNames maps each type's lower-cased names to record IDs.
func (s *Server) existingNames(ctx context.Context, types []string) (map[string]map[string]string, error) {
	out := map[string]map[string]string{}
	for _, t := range types {
		docs, err := store.ListAll(ctx, s.Store, t, store.ListOptions{})
		if err != nil {
			return nil, err
		}
		m := map[string]string{}
		for _, d := range docs {
			if n := strings.ToLower(strings.TrimSpace(str(d.Data["name"]))); n != "" {
				m[n] = d.ID
			}
		}
		out[t] = m
	}
	return out, nil
}

func packTypes(p *packs.Pack) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range p.Records {
		if !seen[r.Type] {
			seen[r.Type] = true
			out = append(out, r.Type)
		}
	}
	sort.Strings(out)
	return out
}

// fieldKeys lists the keys of a fact sheet type's fields.
func fieldKeys(d store.Doc) map[string]bool {
	out := map[string]bool{}
	fs, _ := d.Data["fields"].([]any)
	for _, f := range fs {
		if m, ok := f.(map[string]any); ok {
			out[str(m["key"])] = true
		}
	}
	return out
}

// levelOptions gives the organisation type's level names, if it has the field.
func levelOptions(d store.Doc) []string {
	fs, _ := d.Data["fields"].([]any)
	for _, f := range fs {
		if m, ok := f.(map[string]any); ok && str(m["key"]) == "level" {
			return strSlice(m["options"])
		}
	}
	return nil
}

func (s *Server) previewPack(w http.ResponseWriter, r *http.Request) {
	p, err := packs.Get(r.PathValue("key"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	ctx := r.Context()
	v := packSummary(p)
	v["description"], v["problems"], v["organisationLevels"] = p.Description, p.Problems, p.OrganisationLevels
	ip, err := s.installedPack(ctx, p.Key)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		storeErr(w, err)
		return
	}
	v["installed"] = installedView(ip)

	// Fields it would add, and types this instance no longer has.
	add := map[string][]map[string]string{}
	var missingTypes []string
	for _, t := range packTypes(p) {
		if _, err := s.Store.Get(ctx, model.CollFactSheetTypes, t); errors.Is(err, store.ErrNotFound) {
			missingTypes = append(missingTypes, t)
		}
	}
	for t, fs := range p.Fields {
		d, err := s.Store.Get(ctx, model.CollFactSheetTypes, t)
		if err != nil {
			continue
		}
		have := fieldKeys(d)
		for _, f := range fs {
			if !have[f.Key] {
				add[t] = append(add[t], map[string]string{"key": f.Key, "label": f.Label})
			}
		}
	}
	v["fieldsToAdd"], v["missingTypes"] = add, missingTypes
	if d, err := s.Store.Get(ctx, model.CollFactSheetTypes, "organisation"); err == nil {
		v["currentLevels"] = levelOptions(d)
	}

	// Records that share a name with one already here are not added again:
	// the pack links to the existing one instead.
	names, err := s.existingNames(ctx, packTypes(p))
	if err != nil {
		storeErr(w, err)
		return
	}
	clashes := []map[string]string{}
	for _, rec := range p.Records {
		if names[rec.Type][strings.ToLower(str(rec.Data["name"]))] != "" {
			clashes = append(clashes, map[string]string{"type": rec.Type, "name": str(rec.Data["name"])})
		}
	}
	v["clashes"] = clashes
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) installPack(w http.ResponseWriter, r *http.Request) {
	pr := principal(r)
	if !pr.Perms.Has(auth.PermMetamodel) || !pr.Perms.Has(auth.PermInventoryWrite) {
		writeErr(w, http.StatusForbidden, "installing a starter pack needs permission to change the metamodel and the inventory")
		return
	}
	p, err := packs.Get(r.PathValue("key"))
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	s.packMu.Lock()
	defer s.packMu.Unlock()
	ctx := r.Context()
	if _, err := s.Store.Get(ctx, model.CollPacks, p.Key); err == nil {
		writeErr(w, http.StatusConflict, p.Name+" is already installed. Remove it first to install it again.")
		return
	}
	for _, t := range packTypes(p) {
		if _, err := s.Store.Get(ctx, model.CollFactSheetTypes, t); err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("this pack needs the %q fact sheet type, which this instance no longer has", t))
			return
		}
	}
	ip := &installedPack{Key: p.Key, Name: p.Name, Kind: p.Kind, Version: p.Version,
		InstalledAt: time.Now().UTC().Format(time.RFC3339), InstalledBy: pr.UserID, InstalledByName: pr.Name,
		Records: []packRecordRef{}, Matched: []packRecordRef{}, Relations: []packRelationRef{}, FieldsAdded: map[string][]string{}}

	undo := func() {
		for _, rel := range ip.Relations {
			_ = s.Store.Delete(ctx, model.CollRelations, rel.ID)
		}
		for _, rec := range ip.Records {
			_ = s.Store.Delete(ctx, rec.Type, rec.ID)
			s.deleteProvenance(ctx, rec.Type, rec.ID)
		}
	}
	fail := func(err error) {
		undo()
		storeErr(w, err)
	}

	// 1. The metamodel: new fields and the tree's level names.
	if err := s.addPackFields(ctx, p, ip, pr.UserID); err != nil {
		fail(err)
		return
	}

	// 2. Records.
	names, err := s.existingNames(ctx, packTypes(p))
	if err != nil {
		fail(err)
		return
	}
	now := time.Now()
	ids := map[string][2]string{} // ref -> type, id
	for _, rec := range p.Records {
		name := str(rec.Data["name"])
		if id := names[rec.Type][strings.ToLower(name)]; id != "" {
			ids[rec.Ref] = [2]string{rec.Type, id}
			ip.Matched = append(ip.Matched, packRecordRef{Ref: rec.Ref, Type: rec.Type, ID: id, Name: name})
			continue
		}
		data, err := cleanData(packs.Resolve(rec.Data, now))
		if err != nil {
			fail(fmt.Errorf("%w: %s: %v", store.ErrBadField, rec.Ref, err))
			return
		}
		syncLifecycle(rec.Type, data)
		d, err := s.Store.Create(ctx, rec.Type, "", data, pr.UserID)
		if err != nil {
			fail(err)
			return
		}
		s.markFields(ctx, rec.Type, d.ID, keys(d.Data), "pack", p.Name, pr.UserID)
		ids[rec.Ref] = [2]string{rec.Type, d.ID}
		ip.Records = append(ip.Records, packRecordRef{Ref: rec.Ref, Type: rec.Type, ID: d.ID, Name: name, Version: d.Version, Hash: contentHash(d.Data)})
	}

	// 3. Relations, unless the same one is already there.
	for _, rel := range p.Relations() {
		from, to := ids[rel.From], ids[rel.To]
		filter := map[string]string{"fromType": from[0], "from": from[1], "toType": to[0], "to": to[1], "type": rel.Type}
		if existing, _, err := s.Store.List(ctx, model.CollRelations, store.ListOptions{Filter: filter, Limit: 1}); err == nil && len(existing) > 0 {
			continue
		}
		d, err := s.Store.Create(ctx, model.CollRelations, "", map[string]any{"fromType": from[0], "from": from[1], "toType": to[0], "to": to[1],
			"type": rel.Type, "description": ""}, pr.UserID)
		if err != nil {
			fail(err)
			return
		}
		ip.Relations = append(ip.Relations, packRelationRef{ID: d.ID, Version: d.Version})
	}

	data := map[string]any{}
	if err := remarshal(ip, &data); err != nil {
		fail(err)
		return
	}
	if _, err := s.Store.Create(ctx, model.CollPacks, p.Key, data, pr.UserID); err != nil {
		fail(err)
		return
	}
	s.audit(r, "install", model.CollPacks, p.Key, p.Name, nil, map[string]any{"records": len(ip.Records), "matched": len(ip.Matched), "relations": len(ip.Relations)})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "records": len(ip.Records), "matched": len(ip.Matched),
		"relations": len(ip.Relations), "fieldsAdded": ip.FieldsAdded, "levels": ip.LevelsAfter})
}

// addPackFields adds the pack's fields to fact sheet types that lack them,
// and sets the organisation tree's level names.
func (s *Server) addPackFields(ctx context.Context, p *packs.Pack, ip *installedPack, actor string) error {
	types := make([]string, 0, len(p.Fields)+1)
	for t := range p.Fields {
		types = append(types, t)
	}
	if len(p.OrganisationLevels) > 0 && !slices.Contains(types, "organisation") {
		types = append(types, "organisation")
	}
	sort.Strings(types)
	for _, t := range types {
		d, err := s.Store.Get(ctx, model.CollFactSheetTypes, t)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		fields, _ := d.Data["fields"].([]any)
		have := fieldKeys(d)
		changed := false
		for _, f := range p.Fields[t] {
			if have[f.Key] {
				continue
			}
			m := map[string]any{}
			if err := remarshal(f, &m); err != nil {
				return err
			}
			fields = append(fields, m)
			have[f.Key] = true
			ip.FieldsAdded[t] = append(ip.FieldsAdded[t], f.Key)
			changed = true
		}
		if t == "organisation" && len(p.OrganisationLevels) > 0 {
			if !have["level"] {
				m := map[string]any{}
				_ = remarshal(model.OrganisationTreeFields()[0], &m)
				fields = append(fields, m)
				ip.FieldsAdded[t] = append(ip.FieldsAdded[t], "level")
			}
			for _, f := range fields {
				if m, ok := f.(map[string]any); ok && str(m["key"]) == "level" {
					ip.LevelsBefore = strSlice(m["options"])
					m["options"] = p.OrganisationLevels
					m["type"] = "select"
				}
			}
			ip.LevelsAfter = p.OrganisationLevels
			changed = true
		}
		if changed {
			d.Data["fields"] = fields
			if _, err := s.Store.Update(ctx, model.CollFactSheetTypes, t, d.Data, 0, actor); err != nil {
				return err
			}
		}
	}
	return nil
}

// packRemoval works out what removing a pack would take away.
type packRemoval struct {
	remove    []packRecordRef // records to delete
	changed   []packRecordRef // kept: changed since the pack made them
	linked    []packRecordRef // kept: other records link to them
	gone      int             // already deleted by someone
	relations []string        // pack relations to delete
	others    []string        // other relations to delete (everything mode)
}

func (s *Server) planRemoval(ctx context.Context, ip *installedPack, everything bool) (packRemoval, error) {
	var pl packRemoval
	ours := map[string]bool{}
	for _, rel := range ip.Relations {
		ours[rel.ID] = true
	}
	removing := map[string]bool{}
	for _, rec := range ip.Records {
		d, err := s.Store.Get(ctx, rec.Type, rec.ID)
		if errors.Is(err, store.ErrNotFound) {
			pl.gone++
			continue
		}
		if err != nil {
			return pl, err
		}
		rec.Name = str(d.Data["name"])
		rels, err := s.relationsOf(ctx, rec.Type, rec.ID)
		if err != nil {
			return pl, err
		}
		var foreign []string
		for _, rv := range rels {
			if !ours[rv.ID] {
				foreign = append(foreign, rv.ID)
			}
		}
		switch {
		case everything:
			pl.remove = append(pl.remove, rec)
			pl.others = append(pl.others, foreign...)
		case d.Version != rec.Version && (rec.Hash == "" || contentHash(d.Data) != rec.Hash):
			pl.changed = append(pl.changed, rec)
			continue
		case len(foreign) > 0:
			pl.linked = append(pl.linked, rec)
			continue
		default:
			pl.remove = append(pl.remove, rec)
		}
		removing[rec.Type+"|"+rec.ID] = true
	}
	// A pack relation goes if it is unchanged, or if either end goes.
	for _, ref := range ip.Relations {
		d, err := s.Store.Get(ctx, model.CollRelations, ref.ID)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return pl, err
		}
		endGoes := removing[str(d.Data["fromType"])+"|"+str(d.Data["from"])] || removing[str(d.Data["toType"])+"|"+str(d.Data["to"])]
		if endGoes || d.Version == ref.Version || everything {
			pl.relations = append(pl.relations, ref.ID)
		}
	}
	slices.Sort(pl.others)
	pl.others = slices.Compact(pl.others)
	return pl, nil
}

func refsView(refs []packRecordRef) []map[string]string {
	out := make([]map[string]string, 0, len(refs))
	for _, r := range refs {
		out = append(out, map[string]string{"type": r.Type, "id": r.ID, "name": r.Name})
	}
	return out
}

func countByType(refs []packRecordRef) map[string]int {
	out := map[string]int{}
	for _, r := range refs {
		out[r.Type]++
	}
	return out
}

// GET /api/packs/{key}/removal?everything=true
func (s *Server) previewRemoval(w http.ResponseWriter, r *http.Request) {
	ip, err := s.installedPack(r.Context(), r.PathValue("key"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "that pack is not installed")
			return
		}
		storeErr(w, err)
		return
	}
	pl, err := s.planRemoval(r.Context(), ip, r.URL.Query().Get("everything") == "true")
	if err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"remove": len(pl.remove), "removeByType": countByType(pl.remove),
		"changed": refsView(pl.changed), "linked": refsView(pl.linked), "gone": pl.gone,
		"relations": len(pl.relations) + len(pl.others), "matched": len(ip.Matched),
		"levelsBefore": ip.LevelsBefore, "fieldsAdded": ip.FieldsAdded})
}

func (s *Server) removePack(w http.ResponseWriter, r *http.Request) {
	pr := principal(r)
	if !pr.Perms.Has(auth.PermMetamodel) || !pr.Perms.Has(auth.PermInventoryDelete) {
		writeErr(w, http.StatusForbidden, "removing a starter pack needs permission to change the metamodel and delete from the inventory")
		return
	}
	var b struct {
		Everything bool `json:"everything"`
	}
	if !readJSON(w, r, &b, 0) {
		return
	}
	s.packMu.Lock()
	defer s.packMu.Unlock()
	ctx := r.Context()
	key := r.PathValue("key")
	ip, err := s.installedPack(ctx, key)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "that pack is not installed")
			return
		}
		storeErr(w, err)
		return
	}
	pl, err := s.planRemoval(ctx, ip, b.Everything)
	if err != nil {
		storeErr(w, err)
		return
	}
	for _, id := range append(pl.relations, pl.others...) {
		if err := s.Store.Delete(ctx, model.CollRelations, id); err != nil && !errors.Is(err, store.ErrNotFound) {
			storeErr(w, err)
			return
		}
	}
	for _, rec := range pl.remove {
		if err := s.Store.Delete(ctx, rec.Type, rec.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			storeErr(w, err)
			return
		}
		s.deleteProvenance(ctx, rec.Type, rec.ID)
		// Discovered items that matched a demo record go back to the review
		// queue, rather than being rejected as a manual delete would.
		links, _ := store.ListAll(ctx, s.Store, model.CollDiscovered, store.ListOptions{Filter: map[string]string{"factSheetId": rec.ID, "type": rec.Type}})
		for _, d := range links {
			delete(d.Data, "factSheetId")
			d.Data["status"] = "pending"
			_, _ = s.Store.Update(ctx, model.CollDiscovered, d.ID, d.Data, 0, pr.UserID)
		}
	}
	kept := len(pl.changed) + len(pl.linked)
	fieldsRemoved, levelsRestored := s.removePackFields(ctx, ip, kept == 0, pr.UserID)
	if kept == 0 {
		if err := s.Store.Delete(ctx, model.CollPacks, key); err != nil {
			storeErr(w, err)
			return
		}
	} else {
		// Keep the note for what is left, so a later removal can finish.
		var left []packRecordRef
		left = append(left, pl.changed...)
		left = append(left, pl.linked...)
		ip.Records = left
		gone := map[string]bool{}
		for _, id := range pl.relations {
			gone[id] = true
		}
		var leftRels []packRelationRef
		for _, ref := range ip.Relations {
			if !gone[ref.ID] {
				leftRels = append(leftRels, ref)
			}
		}
		ip.Relations = leftRels
		data := map[string]any{}
		_ = remarshal(ip, &data)
		if _, err := s.Store.Update(ctx, model.CollPacks, key, data, 0, pr.UserID); err != nil {
			storeErr(w, err)
			return
		}
	}
	s.audit(r, "remove", model.CollPacks, key, ip.Name, nil, map[string]any{"records": len(pl.remove), "kept": kept,
		"relations": len(pl.relations) + len(pl.others), "everything": b.Everything})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "removed": len(pl.remove), "relations": len(pl.relations) + len(pl.others),
		"changed": refsView(pl.changed), "linked": refsView(pl.linked), "fieldsRemoved": fieldsRemoved, "levelsRestored": levelsRestored})
}

// removePackFields takes away fields the pack added that no record still
// uses, and puts the tree's level names back if nobody has renamed them since.
func (s *Server) removePackFields(ctx context.Context, ip *installedPack, restoreLevels bool, actor string) (map[string][]string, bool) {
	removed := map[string][]string{}
	restored := false
	types := make([]string, 0, len(ip.FieldsAdded)+1)
	for t := range ip.FieldsAdded {
		types = append(types, t)
	}
	if len(ip.LevelsAfter) > 0 && !slices.Contains(types, "organisation") {
		types = append(types, "organisation")
	}
	for _, t := range types {
		d, err := s.Store.Get(ctx, model.CollFactSheetTypes, t)
		if err != nil {
			continue
		}
		docs, _ := store.ListAll(ctx, s.Store, t, store.ListOptions{})
		used := func(k string) bool {
			for _, doc := range docs {
				if !isEmpty(doc.Data[k]) {
					return true
				}
			}
			return false
		}
		fields, _ := d.Data["fields"].([]any)
		var kept []any
		changed := false
		for _, f := range fields {
			m, ok := f.(map[string]any)
			k := str(m["key"])
			if ok && slices.Contains(ip.FieldsAdded[t], k) && !used(k) {
				removed[t] = append(removed[t], k)
				changed = true
				continue
			}
			if ok && restoreLevels && t == "organisation" && k == "level" && len(ip.LevelsAfter) > 0 && slices.Equal(strSlice(m["options"]), ip.LevelsAfter) {
				before := ip.LevelsBefore
				if len(before) == 0 {
					before = model.OrganisationLevels
				}
				m["options"] = before
				restored, changed = true, true
			}
			kept = append(kept, f)
		}
		if changed {
			d.Data["fields"] = kept
			_, _ = s.Store.Update(ctx, model.CollFactSheetTypes, t, d.Data, 0, actor)
		}
	}
	return removed, restored
}

// packRoutes are the routes of this component (see modules.go).
func (s *Server) packRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/packs", need(auth.PermSettings, s.listPacks))
	mux.HandleFunc("GET /api/packs/{key}", need(auth.PermSettings, s.previewPack))
	mux.HandleFunc("POST /api/packs/{key}/install", need(auth.PermSettings, s.installPack))
	mux.HandleFunc("GET /api/packs/{key}/removal", need(auth.PermSettings, s.previewRemoval))
	mux.HandleFunc("POST /api/packs/{key}/remove", need(auth.PermSettings, s.removePack))
}
