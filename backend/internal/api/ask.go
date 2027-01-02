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

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
)

// Ask: questions about the estate, answered from the intent graph, in the
// web app. The questions are the MCP server's read-only tools, so the app
// and AI assistants give the same answers from the same code; no AI model
// is involved and nothing leaves Taisclann.
//
//	GET  /api/ask           the questions this user may ask, and the finding rules
//	POST /api/ask/{tool}    ask one, with the tool's arguments

// askable are the tools the Ask page offers, in its order.
var askable = []string{"impact", "depends_on", "explain", "who_owns", "findings", "organisation", "estate_query"}

func (s *Server) askTools(p *Principal) []mcpTool {
	byName := map[string]mcpTool{}
	for _, t := range s.mcpToolsOn() {
		byName[t.Name] = t
	}
	var out []mcpTool
	for _, n := range askable {
		if t, ok := byName[n]; ok && p.Perms.Has(t.perm) {
			out = append(out, t)
		}
	}
	return out
}

func (s *Server) askMeta(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	type q struct {
		Name        string `json:"name"`
		Title       string `json:"title"`
		Description string `json:"description"`
	}
	qs := []q{}
	for _, t := range s.askTools(p) {
		qs = append(qs, q{t.Name, t.Title, t.Description})
	}
	rules := []map[string]any{}
	if p.Perms.Has(auth.PermFindings) {
		found, err := s.findingsFor(r.Context())
		if err != nil {
			storeErr(w, err)
			return
		}
		count, title := map[string]int{}, map[string]string{}
		for _, f := range found {
			count[f.Rule]++
			if title[f.Rule] == "" {
				title[f.Rule] = f.Title
			}
		}
		for rule, n := range count {
			rules = append(rules, map[string]any{"rule": rule, "title": title[rule], "open": n})
		}
		sort.Slice(rules, func(i, j int) bool { return rules[i]["title"].(string) < rules[j]["title"].(string) })
	}
	writeJSON(w, http.StatusOK, map[string]any{"questions": qs, "findingRules": rules})
}

func (s *Server) askOne(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	name := r.PathValue("tool")
	var tool *mcpTool
	for _, t := range s.askTools(p) {
		if t.Name == name {
			tool = &t
			break
		}
	}
	if tool == nil {
		writeErr(w, http.StatusNotFound, "no such question, or you may not ask it")
		return
	}
	args := map[string]any{}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(&args); err != nil {
		writeErr(w, http.StatusBadRequest, "send the question's details as JSON")
		return
	}
	out, err := tool.run(r.Context(), s, p, args)
	if err != nil {
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- estate_query ------------------------------------------------------------

// A condition on a field of the records depended on.
type estateCond struct {
	Field string `json:"field"`
	Op    string `json:"op"` // equals, contains, startsWith, matches, empty, notEmpty
	Value string `json:"value"`
}

var estateOps = map[string]bool{"equals": true, "notEquals": true, "contains": true, "startsWith": true, "matches": true, "empty": true, "notEmpty": true}

func (c estateCond) test(v any) (bool, error) {
	sv := strings.TrimSpace(fmt.Sprint(v))
	if v == nil {
		sv = ""
	}
	if list, ok := v.([]any); ok {
		parts := make([]string, 0, len(list))
		for _, x := range list {
			parts = append(parts, fmt.Sprint(x))
		}
		sv = strings.Join(parts, "\n")
	}
	want := strings.TrimSpace(c.Value)
	switch c.Op {
	case "equals":
		return strings.EqualFold(sv, want), nil
	case "notEquals":
		return !strings.EqualFold(sv, want), nil
	case "contains":
		return strings.Contains(strings.ToLower(sv), strings.ToLower(want)), nil
	case "startsWith":
		return strings.HasPrefix(strings.ToLower(sv), strings.ToLower(want)), nil
	case "matches":
		re, err := regexp.Compile("(?i)" + want)
		if err != nil {
			return false, fmt.Errorf("the pattern %q is not valid: %v", want, err)
		}
		return re.MatchString(sv), nil
	case "empty":
		return sv == "", nil
	case "notEmpty":
		return sv != "", nil
	}
	return false, fmt.Errorf("unknown comparison %q", c.Op)
}

var estateFindTypes = map[string]bool{"application": true, "saas": true, "business_capability": true, "organisation": true, "server": true, "database": true}

func estateQueryTool() mcpTool {
	cond := map[string]any{"type": "object", "properties": map[string]any{
		"field": map[string]any{"type": "string", "description": "A field key of the records depended on, such as os, osVersion, lifecycle, technicalOwner"},
		"op":    map[string]any{"type": "string", "enum": []string{"equals", "notEquals", "contains", "startsWith", "matches", "empty", "notEmpty"}},
		"value": map[string]any{"type": "string"},
	}, "required": []string{"field", "op"}}
	return mcpTool{Name: "estate_query", Title: "Which of them depend on something", perm: auth.PermInventoryRead,
		Description: "Across the whole estate: which applications (or capabilities, organisations, servers, databases) depend, directly or through others, on records that match conditions or have an open finding. For example: C1 applications that depend on a server running Windows Server 2012, or on anything with an exploited vulnerability, within one division. Each answer says through what.",
		InputSchema: obj(map[string]any{
			"find":          map[string]any{"type": "string", "enum": []string{"application", "saas", "business_capability", "organisation", "server", "database"}, "description": "What to list (default application)"},
			"criticality":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Only these criticalities, such as [\"C1\", \"C2\"]"},
			"dependsOnType": map[string]any{"type": "string", "description": "The type of the records depended on, such as server, database, network_device, supplier; any type if empty"},
			"where":         map[string]any{"type": "array", "items": cond, "description": "Conditions the records depended on must all meet"},
			"finding":       map[string]any{"type": "string", "description": "Only records depended on that have this open finding, such as os-unsupported or kev-exploited (needs findings:read)"},
			"organisation":  map[string]any{"type": "string", "description": "Only answers that this organisation, or a level below it, relies on (name or id)"},
			"depth":         map[string]any{"type": "integer", "minimum": 1, "maximum": 12},
			"limit":         map[string]any{"type": "integer", "minimum": 1, "maximum": 500},
		}), Annotations: readOnly("Which of them depend on something"), run: estateQuery}
}

type estateBecause struct {
	Record intentRef    `json:"record"`
	Path   []intentStep `json:"path"`
	Notes  []string     `json:"findings,omitempty"`
}

type estateHit struct {
	intentRef
	Because []estateBecause `json:"because"`
	More    int             `json:"more,omitempty"`
}

func estateQuery(ctx context.Context, s *Server, p *Principal, a map[string]any) (any, error) {
	find := argStr(a, "find")
	if find == "" {
		find = "application"
	}
	if !estateFindTypes[find] {
		return nil, fmt.Errorf("find is one of application, saas, business_capability, organisation, server or database")
	}
	var conds []estateCond
	if raw, ok := a["where"]; ok && raw != nil {
		b, _ := json.Marshal(raw)
		if err := json.Unmarshal(b, &conds); err != nil {
			return nil, errors.New("where is a list of {field, op, value}")
		}
	}
	for _, c := range conds {
		if c.Field == "" || !estateOps[c.Op] {
			return nil, fmt.Errorf("each condition needs a field and one of: equals, notEquals, contains, startsWith, matches, empty, notEmpty")
		}
		if _, err := c.test(""); err != nil {
			return nil, err
		}
		// Conditions on a sensitive field would reveal it, one guess at a time.
		if !p.Perms.Has(auth.PermSensitive) {
			if s.anySensitive(c.Field) {
				return nil, fmt.Errorf("%s is a sensitive field, which you cannot search", c.Field)
			}
		}
	}
	depType, rule := argStr(a, "dependsOnType"), argStr(a, "finding")
	if len(conds) == 0 && rule == "" && depType == "" {
		return nil, errors.New("say what they should depend on: a type, conditions or a finding")
	}
	var crits []string
	if raw, ok := a["criticality"].([]any); ok {
		for _, c := range raw {
			if s := strings.TrimSpace(fmt.Sprint(c)); s != "" {
				crits = append(crits, strings.ToUpper(s[:2]))
			}
		}
	}
	depth := argInt(a, "depth", 8, 12)
	limit := argInt(a, "limit", 100, 500)

	g, err := s.loadIntentGraph(ctx)
	if err != nil {
		return nil, err
	}

	// The records depended on: of the type, meeting every condition, with
	// the finding.
	withFinding := map[string][]string{}
	if rule != "" {
		if p != nil && !p.Perms.Has(auth.PermFindings) {
			return nil, errors.New("asking about findings needs the findings:read permission")
		}
		found, err := s.findingsFor(ctx)
		if err != nil {
			return nil, err
		}
		for _, f := range found {
			if f.Rule == rule {
				k := nodeKey(f.Type, f.DocID)
				withFinding[k] = append(withFinding[k], f.Title)
			}
		}
	}
	var matched []string
	for k, n := range g.nodes {
		if depType != "" && n.Type != depType {
			continue
		}
		if rule != "" && withFinding[k] == nil {
			continue
		}
		ok := true
		for _, c := range conds {
			if hit, _ := c.test(n.Data[c.Field]); !hit {
				ok = false
				break
			}
		}
		if ok {
			matched = append(matched, k)
		}
	}
	sort.Strings(matched)

	// Within an organisation: what it or its levels below rely on.
	var orgKey string
	var within map[string]bool
	if o := argStr(a, "organisation"); o != "" {
		n, err := resolveRecord(g, map[string]any{"type": "organisation", "name": o})
		if err != nil {
			if n2 := g.nodes[nodeKey("organisation", o)]; n2 != nil {
				n, err = n2, nil
			}
		}
		if err != nil {
			return nil, err
		}
		orgKey = nodeKey(n.Type, n.ID)
		within = map[string]bool{orgKey: true}
		for changed := true; changed; {
			changed = false
			for k, edges := range g.up {
				if within[k] || g.nodes[k].Type != "organisation" {
					continue
				}
				for _, e := range edges {
					if e.rel == "part_of" && within[e.to] {
						within[k], changed = true, true
					}
				}
			}
		}
	}
	reaches := map[string]bool{} // memo: does this record's impact reach the organisation?
	reachesOrg := func(k string) bool {
		if within == nil {
			return true
		}
		if v, ok := reaches[k]; ok {
			return v
		}
		order, _, _ := walk(g.up, k, depth)
		in := within[k]
		for _, x := range order {
			in = in || within[x]
		}
		reaches[k] = in
		return in
	}

	// Walk up from each match to the records of the kind asked for.
	hits := map[string]*estateHit{}
	for _, m := range matched {
		order, prev, via := walk(g.up, m, depth)
		for _, k := range order {
			n := g.nodes[k]
			if n.Type != find {
				continue
			}
			if len(crits) > 0 {
				c := strings.ToUpper(str(n.Data["criticality"]))
				ok := false
				for _, want := range crits {
					ok = ok || strings.HasPrefix(c, want)
				}
				if !ok {
					continue
				}
			}
			if !reachesOrg(k) {
				continue
			}
			h := hits[k]
			if h == nil {
				h = &estateHit{intentRef: g.ref(k)}
				hits[k] = h
			}
			if len(h.Because) >= 5 {
				h.More++
				continue
			}
			// The path from what it depends on up to the answer, as it reads:
			// "dc-01 runs PAS, which supports Patient administration".
			up := g.path(prev, via, k, true)
			h.Because = append(h.Because, estateBecause{Record: g.ref(m), Path: up, Notes: withFinding[m]})
		}
	}
	list := make([]*estateHit, 0, len(hits))
	for _, h := range hits {
		list = append(list, h)
	}
	sort.Slice(list, func(i, j int) bool {
		ci, cj := critRank(list[i].Criticality), critRank(list[j].Criticality)
		if ci != cj {
			return ci > cj
		}
		ni, nj := len(list[i].Because)+list[i].More, len(list[j].Because)+list[j].More
		if ni != nj {
			return ni > nj
		}
		return list[i].Name < list[j].Name
	})
	total := len(list)
	if len(list) > limit {
		list = list[:limit]
	}
	return map[string]any{"results": list, "total": total, "matchedDependencies": len(matched)}, nil
}

// askRoutes are part of the core: the Ask page.
func (s *Server) askRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/ask", need(auth.PermInventoryRead, s.askMeta))
	mux.HandleFunc("POST /api/ask/{tool}", need(auth.PermInventoryRead, s.askOne))
}
