package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/charlesgibbons/taisclann/backend/internal/analysis"
	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/graph"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

const maxDocBytes = 256 << 10

// factSheetTypes returns the metamodel's type documents ordered for display.
func (s *Server) factSheetTypes(ctx context.Context) ([]map[string]any, error) {
	docs, err := store.ListAll(ctx, s.Store, model.CollFactSheetTypes, store.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(docs))
	for _, d := range docs {
		out = append(out, d.Data)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, _ := out[i]["order"].(float64)
		b, _ := out[j]["order"].(float64)
		if a != b {
			return a < b
		}
		return str(out[i]["key"]) < str(out[j]["key"])
	})
	return out, nil
}

func (s *Server) typeKeys(ctx context.Context) ([]string, error) {
	types, err := s.factSheetTypes(ctx)
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(types))
	for _, t := range types {
		keys = append(keys, str(t["key"]))
	}
	return keys, nil
}

// knownType checks the type exists in the metamodel. Documents themselves
// are free-form; only the type must be declared so the UI can show it.
func (s *Server) knownType(w http.ResponseWriter, r *http.Request) (string, bool) {
	typ := r.PathValue("type")
	if !store.ValidCollection(typ) || store.IsSystemCollection(typ) || typ == model.CollRelations {
		writeErr(w, http.StatusBadRequest, "invalid fact sheet type")
		return "", false
	}
	if _, err := s.Store.Get(r.Context(), model.CollFactSheetTypes, typ); err != nil {
		writeErr(w, http.StatusNotFound, "unknown fact sheet type "+typ+"; add it to the metamodel first")
		return "", false
	}
	return typ, true
}

func (s *Server) listFactSheets(w http.ResponseWriter, r *http.Request) {
	typ, ok := s.knownType(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	opts := store.ListOptions{Query: q.Get("q"), Limit: queryInt(r, "limit", 100, 1000),
		Offset: queryInt(r, "offset", 0, 1<<30), Sort: q.Get("sort"), Filter: map[string]string{}}
	for k, v := range q {
		if strings.HasPrefix(k, "f.") && len(v) > 0 {
			opts.Filter[strings.TrimPrefix(k, "f.")] = v[0]
		}
	}
	docs, total, err := s.readStore(r).List(r.Context(), typ, opts)
	if err != nil {
		storeErr(w, err)
		return
	}
	if docs == nil {
		docs = []store.Doc{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": docs, "total": total})
}

type docBody struct {
	Data    map[string]any `json:"data"`
	Version int            `json:"version"`
}

// cleanData validates a free-form document. The only rules are that it is an
// object with a non-empty name and sensible keys and size.
func cleanData(data map[string]any) (map[string]any, error) {
	if data == nil {
		return nil, errors.New("data must be a JSON object")
	}
	name, _ := data["name"].(string)
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("every fact sheet needs a name")
	}
	if len(name) > 300 {
		return nil, errors.New("name is too long")
	}
	data["name"] = name
	for k := range data {
		if !store.ValidField(k) {
			return nil, fmt.Errorf("attribute name %q must start with a letter and use only letters, digits and underscores", k)
		}
	}
	b, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	if len(b) > maxDocBytes {
		return nil, fmt.Errorf("fact sheet is larger than %d KB", maxDocBytes>>10)
	}
	return data, nil
}

func (s *Server) createFactSheet(w http.ResponseWriter, r *http.Request) {
	typ, ok := s.knownType(w, r)
	if !ok {
		return
	}
	var body docBody
	if !readJSON(w, r, &body, 0) {
		return
	}
	data, err := cleanData(body.Data)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	syncLifecycle(typ, data)
	p := principal(r)
	d, err := s.Store.Create(r.Context(), typ, "", data, p.UserID)
	if err != nil {
		storeErr(w, err)
		return
	}
	s.markFields(r.Context(), typ, d.ID, keys(d.Data), "manual", "", p.UserID)
	s.audit(r, "create", typ, d.ID, str(d.Data["name"]), keys(d.Data), nil)
	writeJSON(w, http.StatusCreated, s.maskDoc(r, d))
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

type relationView struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	Direction   string `json:"direction"` // "out" or "in"
	OtherType   string `json:"otherType"`
	OtherID     string `json:"otherId"`
	OtherName   string `json:"otherName"`
	Description string `json:"description,omitempty"`
	Source      string `json:"source,omitempty"`
	// RedundancyGroup, and whether the relation type can have one.
	RedundancyGroup string `json:"redundancyGroup,omitempty"`
	CanBeRedundant  bool   `json:"canBeRedundant,omitempty"`
}

func (s *Server) relationsOf(ctx context.Context, typ, id string) ([]relationView, error) {
	var out []relationView
	for _, dir := range []string{"out", "in"} {
		filter := map[string]string{"from": id, "fromType": typ}
		if dir == "in" {
			filter = map[string]string{"to": id, "toType": typ}
		}
		docs, err := store.ListAll(ctx, s.Store, model.CollRelations, store.ListOptions{Filter: filter})
		if err != nil {
			return nil, err
		}
		for _, d := range docs {
			ot, oid := str(d.Data["toType"]), str(d.Data["to"])
			if dir == "in" {
				ot, oid = str(d.Data["fromType"]), str(d.Data["from"])
			}
			name := oid
			if od, err := s.Store.Get(ctx, ot, oid); err == nil {
				name = str(od.Data["name"])
			}
			out = append(out, relationView{ID: d.ID, Type: str(d.Data["type"]), Direction: dir,
				OtherType: ot, OtherID: oid, OtherName: name, Description: str(d.Data["description"]), Source: str(d.Data["source"]),
				RedundancyGroup: str(d.Data["redundancyGroup"]), CanBeRedundant: impactUp[str(d.Data["type"])] == "toFrom"})
		}
	}
	if out == nil {
		out = []relationView{}
	}
	return out, nil
}

func (s *Server) getFactSheet(w http.ResponseWriter, r *http.Request) {
	typ, ok := s.knownType(w, r)
	if !ok {
		return
	}
	d, err := s.readStore(r).Get(r.Context(), typ, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	rels, err := s.relationsOf(r.Context(), typ, d.ID)
	if err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"doc": d, "relations": rels,
		"provenance": s.loadProvenance(r.Context(), typ, d.ID), "discovery": s.discoveryLinks(r.Context(), typ, d.ID)})
}

func (s *Server) updateFactSheet(w http.ResponseWriter, r *http.Request) {
	typ, ok := s.knownType(w, r)
	if !ok {
		return
	}
	var body docBody
	if !readJSON(w, r, &body, 0) {
		return
	}
	data, err := cleanData(body.Data)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	syncLifecycle(typ, data)
	id := r.PathValue("id")
	before, err := s.Store.Get(r.Context(), typ, id)
	if err != nil {
		storeErr(w, err)
		return
	}
	// A value shown as [restricted] was not changed by whoever could not see it.
	store.KeepRestricted(data, before.Data)
	d, err := s.Store.Update(r.Context(), typ, id, data, body.Version, principal(r).UserID)
	if err != nil {
		storeErr(w, err)
		return
	}
	changed := changedFields(before.Data, d.Data)
	var set []string
	for _, f := range changed {
		if _, ok := d.Data[f]; ok && f != "lifecycle" {
			set = append(set, f)
		}
	}
	s.markFields(r.Context(), typ, id, set, "manual", "", principal(r).UserID)
	s.dropFields(r.Context(), typ, id, d.Data)
	s.audit(r, "update", typ, id, str(d.Data["name"]), changed, nil)
	writeJSON(w, http.StatusOK, s.maskDoc(r, d))
}

func (s *Server) deleteFactSheet(w http.ResponseWriter, r *http.Request) {
	typ, ok := s.knownType(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	d, err := s.Store.Get(r.Context(), typ, id)
	if err != nil {
		storeErr(w, err)
		return
	}
	rels, err := s.relationsOf(r.Context(), typ, id)
	if err != nil {
		storeErr(w, err)
		return
	}
	for _, rel := range rels {
		_ = s.Store.Delete(r.Context(), model.CollRelations, rel.ID)
	}
	if err := s.Store.Delete(r.Context(), typ, id); err != nil {
		storeErr(w, err)
		return
	}
	s.deleteProvenance(r.Context(), typ, id)
	if links, _ := store.ListAll(r.Context(), s.Store, model.CollDiscovered, store.ListOptions{Filter: map[string]string{"factSheetId": id, "type": typ}}); len(links) > 0 {
		// Discovered items linked to a deleted fact sheet are rejected, so the
		// next run does not bring them straight back.
		for _, rec := range links {
			rec.Data["status"] = "rejected"
			delete(rec.Data, "factSheetId")
			_, _ = s.Store.Update(r.Context(), model.CollDiscovered, rec.ID, rec.Data, 0, principal(r).UserID)
		}
	}
	s.audit(r, "delete", typ, id, str(d.Data["name"]), nil, map[string]any{"relationsRemoved": len(rels)})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "relationsRemoved": len(rels)})
}

type relationBody struct {
	FromType    string `json:"fromType"`
	From        string `json:"from"`
	ToType      string `json:"toType"`
	To          string `json:"to"`
	Type        string `json:"type"`
	Description string `json:"description"`
	// RedundancyGroup: relations of one type from one record in the same
	// group mean it needs one of them (intent.go).
	RedundancyGroup string `json:"redundancyGroup"`
}

func (s *Server) createRelation(w http.ResponseWriter, r *http.Request) {
	var b relationBody
	if !readJSON(w, r, &b, 0) {
		return
	}
	ctx := r.Context()
	if _, err := s.Store.Get(ctx, model.CollRelationTypes, b.Type); err != nil {
		writeErr(w, http.StatusBadRequest, "unknown relation type")
		return
	}
	if b.FromType == b.ToType && b.From == b.To {
		writeErr(w, http.StatusBadRequest, "a fact sheet cannot relate to itself")
		return
	}
	var names [2]string
	for i, end := range [][2]string{{b.FromType, b.From}, {b.ToType, b.To}} {
		if !store.ValidCollection(end[0]) || store.IsSystemCollection(end[0]) || end[0] == model.CollRelations {
			writeErr(w, http.StatusBadRequest, "invalid fact sheet type")
			return
		}
		d, err := s.Store.Get(ctx, end[0], end[1])
		if err != nil {
			writeErr(w, http.StatusBadRequest, "both ends of a relation must exist")
			return
		}
		names[i] = str(d.Data["name"])
	}
	existing, _, err := s.Store.List(ctx, model.CollRelations, store.ListOptions{Limit: 1, Filter: map[string]string{
		"from": b.From, "fromType": b.FromType, "to": b.To, "toType": b.ToType, "type": b.Type}})
	if err != nil {
		storeErr(w, err)
		return
	}
	if len(existing) > 0 {
		writeErr(w, http.StatusConflict, "that relation already exists")
		return
	}
	if strings.TrimSpace(b.RedundancyGroup) != "" && impactUp[b.Type] != "toFrom" {
		writeErr(w, http.StatusBadRequest, "only relations that say what a record needs (runs on, depends on, hosted in, connects through and the like) can be redundant")
		return
	}
	if len(b.Description) > 2000 || len(b.RedundancyGroup) > 60 {
		writeErr(w, http.StatusBadRequest, "description or redundancy group is too long")
		return
	}
	d, err := s.Store.Create(ctx, model.CollRelations, "", map[string]any{
		"fromType": b.FromType, "from": b.From, "toType": b.ToType, "to": b.To,
		"type": b.Type, "description": b.Description, "redundancyGroup": strings.TrimSpace(b.RedundancyGroup),
	}, principal(r).UserID)
	if err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "create", model.CollRelations, d.ID, names[0]+" → "+names[1], nil, map[string]any{"relationType": b.Type})
	writeJSON(w, http.StatusCreated, d)
}

func (s *Server) deleteRelation(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	d, err := s.Store.Get(r.Context(), model.CollRelations, id)
	if err != nil {
		storeErr(w, err)
		return
	}
	if err := s.Store.Delete(r.Context(), model.CollRelations, id); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "delete", model.CollRelations, id, "", nil, map[string]any{"relationType": str(d.Data["type"])})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) search(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) < 2 {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	only := r.URL.Query().Get("type")
	types, err := s.typeKeys(r.Context())
	if err != nil {
		storeErr(w, err)
		return
	}
	type hit struct {
		Type string `json:"type"`
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	hits := []hit{}
	for _, t := range types {
		if only != "" && t != only {
			continue
		}
		docs, _, err := s.readStore(r).List(r.Context(), t, store.ListOptions{Query: q, Limit: 8, Sort: "name"})
		if err != nil {
			storeErr(w, err)
			return
		}
		for _, d := range docs {
			hits = append(hits, hit{t, d.ID, str(d.Data["name"])})
		}
	}
	writeJSON(w, http.StatusOK, hits)
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	counts, err := s.Store.Collections(ctx)
	if err != nil {
		storeErr(w, err)
		return
	}
	types, err := s.typeKeys(ctx)
	if err != nil {
		storeErr(w, err)
		return
	}
	byType := map[string]int{}
	for _, t := range types {
		byType[t] = counts[t]
	}
	dist := func(typ, field string) map[string]int {
		out := map[string]int{}
		docs, _ := store.ListAll(ctx, s.Store, typ, store.ListOptions{})
		for _, d := range docs {
			v := str(d.Data[field])
			if v == "" {
				v = "Not set"
			}
			out[v]++
		}
		return out
	}
	resp := map[string]any{
		"byType":                 byType,
		"relations":              counts[model.CollRelations],
		"applicationCriticality": dist("application", "criticality"),
		"applicationLifecycle":   dist("application", "lifecycle"),
	}
	p := principal(r)
	if p.Perms.Has(auth.PermFindings) {
		f, err := analysis.Hygiene{}.Run(ctx, s.Store)
		f = append(f, s.alertFindings(ctx)...)
		f = append(f, s.checkFindings(ctx)...)
		if err == nil {
			sev := map[string]int{}
			for _, x := range f {
				sev[string(x.Severity)]++
			}
			resp["findings"] = sev
		}
	}
	recent, _, _ := s.Store.List(ctx, model.CollAudit, store.ListOptions{Limit: 12})
	var changes []map[string]any
	for _, d := range recent {
		a := str(d.Data["action"])
		if a == "create" || a == "update" || a == "delete" {
			if c := str(d.Data["collection"]); !store.IsSystemCollection(c) {
				changes = append(changes, map[string]any{"at": d.Data["at"], "action": a, "collection": c,
					"docId": d.Data["docId"], "docName": d.Data["docName"], "actorName": d.Data["actorName"]})
			}
		}
	}
	resp["recentChanges"] = changes
	writeJSON(w, http.StatusOK, resp)
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (s *Server) getGraph(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	types, err := s.typeKeys(r.Context())
	if err != nil {
		storeErr(w, err)
		return
	}
	opts := graph.Options{Depth: queryInt(r, "depth", 2, 6), Direction: q.Get("direction"),
		Types: splitList(q.Get("types")), Relations: splitList(q.Get("relations")), MaxNodes: 1500}
	if root := q.Get("root"); root != "" {
		parts := strings.SplitN(root, "/", 2)
		if len(parts) != 2 || !store.ValidCollection(parts[0]) || store.IsSystemCollection(parts[0]) {
			writeErr(w, http.StatusBadRequest, "root must be <type>/<id>")
			return
		}
		opts.RootType, opts.RootID = parts[0], parts[1]
	}
	g, err := graph.Build(r.Context(), s.Store, types, opts)
	if err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, g)
}

var tokenRe = regexp.MustCompile(`\{(app|env|role|site|nn|nnn)\}`)

func slug(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	var b strings.Builder
	for _, c := range v {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			b.WriteRune(c)
		case c == '-' || c == ' ' || c == '_':
			b.WriteRune('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

// suggestName applies an environment's naming pattern and returns the next
// unused hostname and its fully qualified name.
func (s *Server) suggestName(w http.ResponseWriter, r *http.Request) {
	var b struct {
		EnvironmentID string `json:"environmentId"`
		App           string `json:"app"`
		Role          string `json:"role"`
		Site          string `json:"site"`
	}
	if !readJSON(w, r, &b, 0) {
		return
	}
	env, err := s.Store.Get(r.Context(), "environment", b.EnvironmentID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "choose an environment")
		return
	}
	pattern := str(env.Data["namingPattern"])
	if pattern == "" {
		pattern = "{app}-{env}-{role}{nn}"
	}
	code := str(env.Data["code"])
	if code == "" {
		code = slug(str(env.Data["name"]))
	}
	existing := map[string]bool{}
	servers, err := store.ListAll(r.Context(), s.Store, "server", store.ListOptions{})
	if err != nil {
		storeErr(w, err)
		return
	}
	for _, d := range servers {
		existing[strings.ToLower(str(d.Data["name"]))] = true
	}
	render := func(n int) string {
		return strings.Trim(tokenRe.ReplaceAllStringFunc(pattern, func(t string) string {
			switch t {
			case "{app}":
				return slug(b.App)
			case "{env}":
				return slug(code)
			case "{role}":
				return slug(b.Role)
			case "{site}":
				return slug(b.Site)
			case "{nn}":
				return fmt.Sprintf("%02d", n)
			case "{nnn}":
				return fmt.Sprintf("%03d", n)
			}
			return t
		}), "-")
	}
	numbered := strings.Contains(pattern, "{nn}") || strings.Contains(pattern, "{nnn}")
	name := render(1)
	if numbered {
		for n := 1; n < 1000; n++ {
			if name = render(n); !existing[name] {
				break
			}
		}
	}
	fqdn := name
	if suffix := strings.Trim(str(env.Data["dnsSuffix"]), "."); suffix != "" {
		fqdn = name + "." + suffix
	}
	writeJSON(w, http.StatusOK, map[string]any{"hostname": name, "fqdn": fqdn, "pattern": pattern,
		"inUse": existing[name], "environment": str(env.Data["name"])})
}

func (s *Server) findings(w http.ResponseWriter, r *http.Request) {
	f, err := s.findingsFor(r.Context())
	if err != nil {
		storeErr(w, err)
		return
	}
	if f == nil {
		f = []analysis.Finding{}
	}
	if r.URL.Query().Get("impact") != "true" {
		writeJSON(w, http.StatusOK, f)
		return
	}
	// With impact: what depends on each finding's record, ranked by stake.
	g, err := s.loadIntentGraph(r.Context())
	if err != nil {
		storeErr(w, err)
		return
	}
	type withImpact struct {
		analysis.Finding
		Impact      map[string]any   `json:"impact,omitempty"`
		Stake       int              `json:"stake"`
		Tickets     []map[string]any `json:"tickets,omitempty"`
		TimesOpened int              `json:"timesOpened,omitempty"`
	}
	tickets, opened := s.ticketsByFinding(r.Context()), s.findingHistory(r.Context())
	names := func(refs []intentRef, n int) []string {
		out := []string{}
		for _, r := range refs {
			if len(out) == n {
				break
			}
			out = append(out, r.Name)
		}
		return out
	}
	out := make([]withImpact, 0, len(f))
	for _, x := range f {
		wi := withImpact{Finding: x, Tickets: tickets[x.ID], TimesOpened: opened[x.ID]}
		if im, ok := g.impactOf(x.Type, x.DocID, 8); ok {
			wi.Stake = im.Stake
			wi.Impact = map[string]any{"applications": names(im.Applications, 5), "applicationCount": len(im.Applications),
				"capabilities": names(im.Capabilities, 3), "organisations": names(im.Organisations, 4), "organisationCount": len(im.Organisations),
				"highestCriticality": im.Criticality, "specialCategoryData": im.SpecialData}
		}
		out = append(out, wi)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Stake != out[j].Stake {
			return out[i].Stake > out[j].Stake
		}
		return severityRank[string(out[i].Severity)] > severityRank[string(out[j].Severity)]
	})
	writeJSON(w, http.StatusOK, out)
}

// PUT /api/relations/{id}: change a relation's description or redundancy
// group (its ends and type stay; delete and add it again to change them).
func (s *Server) updateRelation(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Description     *string `json:"description"`
		RedundancyGroup *string `json:"redundancyGroup"`
	}
	if !readJSON(w, r, &b, 0) {
		return
	}
	ctx := r.Context()
	d, err := s.Store.Get(ctx, model.CollRelations, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	var fields []string
	if b.Description != nil {
		if len(*b.Description) > 2000 {
			writeErr(w, http.StatusBadRequest, "description is too long")
			return
		}
		d.Data["description"] = *b.Description
		fields = append(fields, "description")
	}
	if b.RedundancyGroup != nil {
		g := strings.TrimSpace(*b.RedundancyGroup)
		if len(g) > 60 {
			writeErr(w, http.StatusBadRequest, "the redundancy group is too long")
			return
		}
		if g != "" && impactUp[str(d.Data["type"])] != "toFrom" {
			writeErr(w, http.StatusBadRequest, "only relations that say what a record needs (runs on, depends on, hosted in, connects through and the like) can be redundant")
			return
		}
		d.Data["redundancyGroup"] = g
		fields = append(fields, "redundancyGroup")
	}
	nd, err := s.Store.Update(ctx, model.CollRelations, d.ID, d.Data, 0, principal(r).UserID)
	if err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "update", model.CollRelations, d.ID, str(d.Data["type"]), fields, nil)
	writeJSON(w, http.StatusOK, nd)
}
