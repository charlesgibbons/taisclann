package api

import (
	"context"
	"net/http"
	"sort"
	"strings"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// The intent graph: Taisclann's records joined by what each one is for. A
// server runs applications; applications are used by divisions and support
// capabilities; divisions are part of the organisation. Walking it upwards
// from any record shows what depends on it and why it exists; walking it
// downwards shows what it needs. Findings, webhooks and the MCP server all
// use it to say what is at stake.

// impactUp lists, for each relation type, whether trouble with the relation's
// "to" end reaches its "from" end (toFrom) or the other way round (fromTo).
// Relation types not listed (deployed in, resolves to, builds, member of,
// backed up by) carry no impact.
var impactUp = map[string]string{
	"runs_on":             "toFrom", // the server fails, the application stops
	"hosted_in":           "toFrom",
	"depends_on":          "toFrom",
	"connects_through":    "toFrom",
	"authenticates_via":   "toFrom",
	"licensed_by":         "toFrom",
	"supported_by":        "toFrom",
	"reads_from":          "toFrom", // the application fails, the interface reading it stops
	"used_by":             "fromTo", // the application fails, its users lose it
	"supports_capability": "fromTo",
	"part_of":             "fromTo",
	"sends_data_to":       "fromTo",
	"writes_to":           "fromTo",
}

// intentTypes are where a walk upwards ends: what a record is ultimately for.
var intentTypes = map[string]bool{"business_capability": true, "organisation": true}

type gNode struct {
	Type string
	ID   string
	Data map[string]any
}

func (n *gNode) name() string { return str(n.Data["name"]) }

type gEdge struct {
	to  string // node key
	rel string // relation type
	fwd bool   // true when the walk follows the relation's direction
	// redundant: the dependent needs one of several records joined by
	// relations of this type in the same redundancy group, so losing this
	// one puts it at risk rather than stopping it.
	redundant bool
	group     string
}

type intentGraph struct {
	nodes map[string]*gNode
	up    map[string][]gEdge // impact: from a node to what it affects
	down  map[string][]gEdge // dependencies: from a node to what it needs
}

func nodeKey(typ, id string) string { return typ + "|" + id }

// loadIntentGraph reads every fact sheet and relation. An estate of tens of
// thousands of records loads in well under a second.
func (s *Server) loadIntentGraph(ctx context.Context) (*intentGraph, error) {
	g := &intentGraph{nodes: map[string]*gNode{}, up: map[string][]gEdge{}, down: map[string][]gEdge{}}
	types, err := store.ListAll(ctx, s.Store, model.CollFactSheetTypes, store.ListOptions{})
	if err != nil {
		return nil, err
	}
	for _, t := range types {
		docs, err := store.ListAll(ctx, s.Store, t.ID, store.ListOptions{})
		if err != nil {
			return nil, err
		}
		for _, d := range docs {
			g.nodes[nodeKey(t.ID, d.ID)] = &gNode{Type: t.ID, ID: d.ID, Data: d.Data}
		}
	}
	rels, err := store.ListAll(ctx, s.Store, model.CollRelations, store.ListOptions{})
	if err != nil {
		return nil, err
	}
	// Redundancy groups: an application that runs on two servers in group
	// "web" needs one of them. A group of one is no redundancy.
	groupSize := map[string]int{}
	groupKey := func(r store.Doc) string {
		grp := strings.TrimSpace(str(r.Data["redundancyGroup"]))
		if grp == "" || impactUp[str(r.Data["type"])] != "toFrom" {
			return ""
		}
		return nodeKey(str(r.Data["fromType"]), str(r.Data["from"])) + "|" + str(r.Data["type"]) + "|" + grp
	}
	for _, r := range rels {
		if k := groupKey(r); k != "" {
			groupSize[k]++
		}
	}
	for _, r := range rels {
		from, to := nodeKey(str(r.Data["fromType"]), str(r.Data["from"])), nodeKey(str(r.Data["toType"]), str(r.Data["to"]))
		if g.nodes[from] == nil || g.nodes[to] == nil {
			continue
		}
		typ := str(r.Data["type"])
		switch impactUp[typ] {
		case "toFrom":
			k := groupKey(r)
			red := k != "" && groupSize[k] > 1
			grp := strings.TrimSpace(str(r.Data["redundancyGroup"]))
			g.up[to] = append(g.up[to], gEdge{to: from, rel: typ, fwd: false, redundant: red, group: grp})
			g.down[from] = append(g.down[from], gEdge{to: to, rel: typ, fwd: true, redundant: red, group: grp})
		case "fromTo":
			g.up[from] = append(g.up[from], gEdge{to: to, rel: typ, fwd: true})
			g.down[to] = append(g.down[to], gEdge{to: from, rel: typ, fwd: false})
		}
	}
	return g, nil
}

// intentRef is one record in an answer.
type intentRef struct {
	Type           string `json:"type"`
	ID             string `json:"id"`
	Name           string `json:"name"`
	Criticality    string `json:"criticality,omitempty"`
	Level          string `json:"level,omitempty"`
	Classification string `json:"dataClassification,omitempty"`
}

func (g *intentGraph) ref(key string) intentRef {
	n := g.nodes[key]
	return intentRef{Type: n.Type, ID: n.ID, Name: n.name(), Criticality: str(n.Data["criticality"]),
		Level: str(n.Data["level"]), Classification: str(n.Data["dataClassification"])}
}

// intentStep is one hop of a path, with the relation that joins it to the
// step before, as it reads: "PACS runs on pacs-prd-db01".
type intentStep struct {
	intentRef
	Via string `json:"via,omitempty"`
}

// Impact is what a record affects, with the paths that explain why.
type Impact struct {
	Record        intentRef      `json:"record"`
	Applications  []intentRef    `json:"applications"`
	Capabilities  []intentRef    `json:"capabilities"`
	Organisations []intentRef    `json:"organisations"`
	Other         []intentRef    `json:"other,omitempty"`
	Paths         [][]intentStep `json:"paths"`
	// AtRisk are records that need one of several, this among them: they
	// keep working while another is up, but with no spare.
	AtRisk         []intentRef `json:"atRisk"`
	Criticality    string      `json:"highestCriticality,omitempty"`
	SpecialData    bool        `json:"specialCategoryData"`
	Owners         []string    `json:"owners,omitempty"`
	Stake          int         `json:"stake"` // 0-10: how much depends on it
	TruncatedPaths bool        `json:"truncatedPaths,omitempty"`
}

func critRank(c string) int {
	switch {
	case strings.HasPrefix(c, "C1"):
		return 4
	case strings.HasPrefix(c, "C2"):
		return 3
	case strings.HasPrefix(c, "C3"):
		return 2
	case strings.HasPrefix(c, "C4"):
		return 1
	}
	return 0
}

var ownerFields = []string{"informationAssetOwner", "businessOwner", "dataOwner", "technicalOwner"}

// walk follows edges breadth first from start, up to depth hops, and
// returns the keys reached with the edge that first reached each.
func walk(edges map[string][]gEdge, start string, depth int) ([]string, map[string]string, map[string]gEdge) {
	return walkIf(edges, start, depth, nil)
}

// walkIf is walk along the edges that keep says to follow (nil: all).
func walkIf(edges map[string][]gEdge, start string, depth int, keep func(gEdge) bool) ([]string, map[string]string, map[string]gEdge) {
	prev := map[string]string{start: ""}
	via := map[string]gEdge{}
	order := []string{}
	frontier := []string{start}
	for d := 0; d < depth && len(frontier) > 0; d++ {
		var next []string
		for _, k := range frontier {
			for _, e := range edges[k] {
				if keep != nil && !keep(e) {
					continue
				}
				if _, seen := prev[e.to]; seen {
					continue
				}
				prev[e.to] = k
				via[e.to] = e
				order = append(order, e.to)
				next = append(next, e.to)
			}
		}
		frontier = next
	}
	return order, prev, via
}

func (g *intentGraph) path(prev map[string]string, via map[string]gEdge, end string, up bool) []intentStep {
	var keys []string
	for k := end; k != ""; k = prev[k] {
		keys = append(keys, k)
	}
	// keys runs end → start; give it start → end.
	steps := make([]intentStep, 0, len(keys))
	for i := len(keys) - 1; i >= 0; i-- {
		st := intentStep{intentRef: g.ref(keys[i])}
		if i < len(keys)-1 {
			e := via[keys[i]]
			st.Via = relationPhrase(e, up)
		}
		steps = append(steps, st)
	}
	return steps
}

// relationPhrase says how a step joins the one before it, read along the
// walk: "runs here", "uses it", "supports".
func relationPhrase(e gEdge, up bool) string {
	labels := map[string][2]string{ // relation: {read forwards, read backwards}
		"runs_on": {"runs on", "runs"}, "hosted_in": {"is hosted in", "hosts"}, "depends_on": {"depends on", "is depended on by"},
		"connects_through": {"connects through", "carries traffic for"}, "authenticates_via": {"authenticates via", "authenticates"},
		"licensed_by": {"is licensed by", "licenses"}, "supported_by": {"is supported by", "supports"},
		"reads_from": {"reads from", "is read by"}, "used_by": {"is used by", "uses"},
		"supports_capability": {"supports", "is supported by"}, "part_of": {"is part of", "includes"},
		"sends_data_to": {"sends data to", "receives data from"}, "writes_to": {"writes to", "is written by"},
	}
	l := labels[e.rel]
	if e.fwd {
		return l[0]
	}
	return l[1]
}

// impactOf works out what depends on the record, to depth hops.
func (g *intentGraph) impactOf(typ, id string, depth int) (Impact, bool) {
	start := nodeKey(typ, id)
	if g.nodes[start] == nil {
		return Impact{}, false
	}
	// Affected: reached without passing a redundant relation. At risk:
	// reached only through one (another member of its group still works).
	order, prev, via := walkIf(g.up, start, depth, func(e gEdge) bool { return !e.redundant })
	im := Impact{Record: g.ref(start), Applications: []intentRef{}, Capabilities: []intentRef{}, Organisations: []intentRef{}, Paths: [][]intentStep{}, AtRisk: []intentRef{}}
	affected := map[string]bool{start: true}
	for _, k := range order {
		affected[k] = true
	}
	all, _, _ := walk(g.up, start, depth)
	for _, k := range all {
		if !affected[k] && !intentTypes[g.nodes[k].Type] {
			im.AtRisk = append(im.AtRisk, g.ref(k))
		}
	}
	owners := map[string]bool{}
	best := 0
	consider := func(k string) {
		n := g.nodes[k]
		if c := str(n.Data["criticality"]); critRank(c) > best {
			best, im.Criticality = critRank(c), c
		}
		if strings.EqualFold(str(n.Data["dataClassification"]), "Special category") {
			im.SpecialData = true
		}
		for _, f := range ownerFields {
			if o := strings.TrimSpace(str(n.Data[f])); o != "" && !strings.EqualFold(o, "unknown") {
				owners[o] = true
			}
		}
	}
	consider(start)
	for _, k := range order {
		n := g.nodes[k]
		r := g.ref(k)
		switch n.Type {
		case "application", "saas":
			im.Applications = append(im.Applications, r)
			consider(k)
		case "business_capability":
			im.Capabilities = append(im.Capabilities, r)
		case "organisation":
			im.Organisations = append(im.Organisations, r)
		default:
			im.Other = append(im.Other, r)
			consider(k)
		}
	}
	// One path to each "why" end: a capability or organisation the walk goes
	// no further from, such as the trust at the top of the tree. The path
	// passes through the divisions and capabilities on the way.
	parentOf := map[string]bool{}
	for _, k := range order {
		parentOf[prev[k]] = true
	}
	for _, k := range order {
		if !intentTypes[g.nodes[k].Type] || parentOf[k] {
			continue
		}
		if len(im.Paths) >= 25 {
			im.TruncatedPaths = true
			break
		}
		im.Paths = append(im.Paths, g.path(prev, via, k, true))
	}
	for o := range owners {
		im.Owners = append(im.Owners, o)
	}
	sort.Strings(im.Owners)
	im.Stake = best * 2
	if im.SpecialData {
		im.Stake++
	}
	if len(im.Applications) >= 5 {
		im.Stake++
	}
	// With nothing stopped but something left with no spare, a little.
	if im.Stake == 0 && len(im.AtRisk) > 0 {
		im.Stake = 1
	}
	if im.Stake > 10 {
		im.Stake = 10
	}
	return im, true
}

// Dependencies is what a record needs to work.
type Dependencies struct {
	Record intentRef      `json:"record"`
	Needs  []intentRef    `json:"needs"`
	Paths  [][]intentStep `json:"paths"`
	// OneOf lists where a record needs one of several: the record, the
	// relation, the group and its members.
	OneOf []oneOf `json:"oneOf"`
}

type oneOf struct {
	Record   intentRef   `json:"record"`
	Relation string      `json:"relation"`
	Group    string      `json:"group"`
	Members  []intentRef `json:"members"`
}

func (g *intentGraph) dependenciesOf(typ, id string, depth int) (Dependencies, bool) {
	start := nodeKey(typ, id)
	if g.nodes[start] == nil {
		return Dependencies{}, false
	}
	order, prev, via := walk(g.down, start, depth)
	out := Dependencies{Record: g.ref(start), Needs: []intentRef{}, Paths: [][]intentStep{}, OneOf: []oneOf{}}
	leaf := map[string]bool{}
	for _, k := range append([]string{start}, order...) {
		byGroup := map[string]*oneOf{}
		var keys []string
		for _, e := range g.down[k] {
			if !e.redundant {
				continue
			}
			gk := e.rel + "|" + e.group
			if byGroup[gk] == nil {
				byGroup[gk] = &oneOf{Record: g.ref(k), Relation: e.rel, Group: e.group}
				keys = append(keys, gk)
			}
			byGroup[gk].Members = append(byGroup[gk].Members, g.ref(e.to))
		}
		for _, gk := range keys {
			out.OneOf = append(out.OneOf, *byGroup[gk])
		}
	}
	for _, k := range order {
		out.Needs = append(out.Needs, g.ref(k))
		leaf[k] = len(g.down[k]) == 0
	}
	for _, k := range order {
		if leaf[k] && len(out.Paths) < 25 {
			out.Paths = append(out.Paths, g.path(prev, via, k, false))
		}
	}
	return out, true
}

// GET /api/intent/{type}/{id}: what the record affects and what it needs.
func (s *Server) intentOf(w http.ResponseWriter, r *http.Request) {
	g, err := s.loadIntentGraph(r.Context())
	if err != nil {
		storeErr(w, err)
		return
	}
	im, ok := g.impactOf(r.PathValue("type"), r.PathValue("id"), 8)
	if !ok {
		writeErr(w, http.StatusNotFound, "no such record")
		return
	}
	deps, _ := g.dependenciesOf(r.PathValue("type"), r.PathValue("id"), 8)
	writeJSON(w, http.StatusOK, map[string]any{"impact": im, "dependencies": deps})
}
