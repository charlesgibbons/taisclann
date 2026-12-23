// Package reports builds the LeanIX-style reports: the business capability
// map, the application × organisation matrix, the lifecycle roadmap and
// technology risk over time.
package reports

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

const dateLayout = "2006-01-02"

func str(v any) string { s, _ := v.(string); return s }

// PhaseDate is the start of one lifecycle phase.
type PhaseDate struct {
	Phase string    `json:"phase"`
	Start time.Time `json:"start"`
}

// PhaseDates returns the lifecycle phases that have dates, in order. A
// server or device's "supportEnd" stands in for end of life when no end of
// life date is set.
func PhaseDates(data map[string]any) []PhaseDate {
	var out []PhaseDate
	for i, f := range model.LifecycleDateFields {
		v := str(data[f])
		if f == "lifecycleEndOfLife" && v == "" {
			v = str(data["supportEnd"])
		}
		if t, err := time.Parse(dateLayout, v); err == nil {
			out = append(out, PhaseDate{Phase: model.LifecyclePhases[i], Start: t})
		}
	}
	// Dates entered out of order are sorted by date, keeping phase order on ties.
	sort.SliceStable(out, func(i, j int) bool { return out[i].Start.Before(out[j].Start) })
	// End of life is final: ignore any phase dated after it.
	for i, pd := range out {
		if pd.Phase == "End of life" {
			return out[:i+1]
		}
	}
	return out
}

// PhaseAt returns the lifecycle phase on date t: the latest phase whose start
// date has passed. Without any dates it returns the recorded status when t is
// today, and "" otherwise (unknown).
func PhaseAt(data map[string]any, t time.Time, isToday bool) string {
	dates := PhaseDates(data)
	if len(dates) == 0 {
		if isToday {
			return str(data["lifecycle"])
		}
		return ""
	}
	phase := ""
	for _, d := range dates {
		if !d.Start.After(t) {
			phase = d.Phase
		}
	}
	return phase
}

// CurrentPhase is PhaseAt for today.
func CurrentPhase(data map[string]any) string { return PhaseAt(data, today(), true) }

func today() time.Time {
	n := time.Now().UTC()
	return time.Date(n.Year(), n.Month(), n.Day(), 0, 0, 0, 0, time.UTC)
}

func risky(phase string) bool { return phase == "Phase out" || phase == "End of life" }

// ---------- capability map ----------

type AppRef struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Criticality string `json:"criticality,omitempty"`
	Phase       string `json:"phase,omitempty"`
}

type Capability struct {
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	Level    int            `json:"level"`
	Apps     []AppRef       `json:"apps"`     // supporting this capability directly
	AppCount int            `json:"appCount"` // distinct apps here and below
	Risky    int            `json:"risky"`    // of those, in phase out or end of life today
	Phases   map[string]int `json:"phases"`   // apps here and below by current phase
	Children []*Capability  `json:"children"`
}

type graphData struct {
	rels []store.Doc
	docs map[string]map[string]store.Doc // type -> id -> doc
}

func load(ctx context.Context, s store.Store, types ...string) (*graphData, error) {
	g := &graphData{docs: map[string]map[string]store.Doc{}}
	for _, t := range types {
		docs, err := store.ListAll(ctx, s, t, store.ListOptions{})
		if err != nil {
			return nil, err
		}
		g.docs[t] = map[string]store.Doc{}
		for _, d := range docs {
			g.docs[t][d.ID] = d
		}
	}
	rels, err := store.ListAll(ctx, s, model.CollRelations, store.ListOptions{})
	if err != nil {
		return nil, err
	}
	g.rels = rels
	return g, nil
}

func appRef(d store.Doc) AppRef {
	return AppRef{ID: d.ID, Name: str(d.Data["name"]), Criticality: str(d.Data["criticality"]), Phase: CurrentPhase(d.Data)}
}

// CapabilityMap returns the capability tree (parents via "is part of") with
// the applications that support each capability.
func CapabilityMap(ctx context.Context, s store.Store) ([]*Capability, error) {
	g, err := load(ctx, s, "business_capability", "application")
	if err != nil {
		return nil, err
	}
	caps := map[string]*Capability{}
	for id, d := range g.docs["business_capability"] {
		caps[id] = &Capability{ID: id, Name: str(d.Data["name"]), Apps: []AppRef{}, Phases: map[string]int{}, Children: []*Capability{}}
	}
	parent := map[string]string{}
	for _, r := range g.rels {
		ft, tt, typ := str(r.Data["fromType"]), str(r.Data["toType"]), str(r.Data["type"])
		from, to := str(r.Data["from"]), str(r.Data["to"])
		switch {
		case typ == "part_of" && ft == "business_capability" && tt == "business_capability" && caps[from] != nil && caps[to] != nil:
			if _, has := parent[from]; !has && !createsCycle(parent, from, to) {
				parent[from] = to
			}
		case typ == "supports_capability" && ft == "application" && tt == "business_capability" && caps[to] != nil:
			if a, ok := g.docs["application"][from]; ok {
				caps[to].Apps = append(caps[to].Apps, appRef(a))
			}
		}
	}
	var roots []*Capability
	for id, c := range caps {
		if p, ok := parent[id]; ok {
			caps[p].Children = append(caps[p].Children, c)
		} else {
			roots = append(roots, c)
		}
	}
	var finish func(c *Capability, level int) map[string]AppRef
	finish = func(c *Capability, level int) map[string]AppRef {
		c.Level = level
		all := map[string]AppRef{}
		for _, a := range c.Apps {
			all[a.ID] = a
		}
		sortCaps(c.Children)
		for _, ch := range c.Children {
			for id, a := range finish(ch, level+1) {
				all[id] = a
			}
		}
		slices.SortFunc(c.Apps, func(a, b AppRef) int { return strings.Compare(a.Name, b.Name) })
		c.AppCount = len(all)
		for _, a := range all {
			p := a.Phase
			if p == "" {
				p = "Not set"
			}
			c.Phases[p]++
			if risky(a.Phase) {
				c.Risky++
			}
		}
		return all
	}
	sortCaps(roots)
	for _, r := range roots {
		finish(r, 1)
	}
	if roots == nil {
		roots = []*Capability{}
	}
	return roots, nil
}

func createsCycle(parent map[string]string, child, newParent string) bool {
	for p, i := newParent, 0; p != "" && i < 100; i++ {
		if p == child {
			return true
		}
		p = parent[p]
	}
	return false
}

func sortCaps(cs []*Capability) {
	slices.SortFunc(cs, func(a, b *Capability) int { return strings.Compare(a.Name, b.Name) })
}

// ---------- application × organisation ----------

type OrgRef struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind,omitempty"`
	ParentID string `json:"parentId,omitempty"`
	Depth    int    `json:"depth"`
}

type Cell struct {
	AppID     string `json:"appId"`
	OrgID     string `json:"orgId"`
	Uses      bool   `json:"uses"`
	Owns      bool   `json:"owns"`
	Inherited bool   `json:"inherited"` // only through a child organisation
}

type Matrix struct {
	Orgs  []OrgRef `json:"orgs"`
	Apps  []AppRef `json:"apps"`
	Cells []Cell   `json:"cells"`
}

// AppOrgMatrix shows which organisations use and own which applications.
// With rollup, a parent organisation inherits its children's usage.
func AppOrgMatrix(ctx context.Context, s store.Store, kind string, rollup bool) (Matrix, error) {
	g, err := load(ctx, s, "organisation", "application")
	if err != nil {
		return Matrix{}, err
	}
	parent := map[string]string{}
	type key struct{ app, org string }
	direct := map[key]*Cell{}
	for _, r := range g.rels {
		ft, tt, typ := str(r.Data["fromType"]), str(r.Data["toType"]), str(r.Data["type"])
		from, to := str(r.Data["from"]), str(r.Data["to"])
		if typ == "part_of" && ft == "organisation" && tt == "organisation" {
			if _, ok := g.docs["organisation"][to]; ok && !createsCycle(parent, from, to) {
				parent[from] = to
			}
		}
		if (typ == "used_by" || typ == "owned_by") && ft == "application" && tt == "organisation" {
			if _, ok := g.docs["application"][from]; !ok {
				continue
			}
			if _, ok := g.docs["organisation"][to]; !ok {
				continue
			}
			k := key{from, to}
			if direct[k] == nil {
				direct[k] = &Cell{AppID: from, OrgID: to}
			}
			if typ == "used_by" {
				direct[k].Uses = true
			} else {
				direct[k].Owns = true
			}
		}
	}

	cells := map[key]*Cell{}
	for k, c := range direct {
		cc := *c
		cells[k] = &cc
	}
	if rollup {
		for k, c := range direct {
			for p, i := parent[k.org], 0; p != "" && i < 100; p, i = parent[p], i+1 {
				pk := key{k.app, p}
				if cells[pk] == nil {
					cells[pk] = &Cell{AppID: k.app, OrgID: p, Inherited: true}
				}
				if cells[pk].Inherited {
					cells[pk].Uses = cells[pk].Uses || c.Uses
					cells[pk].Owns = cells[pk].Owns || c.Owns
				}
			}
		}
	}

	// Organisations in tree order.
	children := map[string][]string{}
	var rootIDs []string
	for id := range g.docs["organisation"] {
		if p, ok := parent[id]; ok {
			children[p] = append(children[p], id)
		} else {
			rootIDs = append(rootIDs, id)
		}
	}
	byName := func(ids []string) {
		slices.SortFunc(ids, func(a, b string) int {
			return strings.Compare(str(g.docs["organisation"][a].Data["name"]), str(g.docs["organisation"][b].Data["name"]))
		})
	}
	m := Matrix{Orgs: []OrgRef{}, Apps: []AppRef{}, Cells: []Cell{}}
	include := map[string]bool{}
	var walk func(id string, depth int)
	walk = func(id string, depth int) {
		d := g.docs["organisation"][id]
		k := str(d.Data["kind"])
		if kind == "" || k == kind {
			m.Orgs = append(m.Orgs, OrgRef{ID: id, Name: str(d.Data["name"]), Kind: k, ParentID: parent[id], Depth: depth})
			include[id] = true
		}
		byName(children[id])
		for _, c := range children[id] {
			walk(c, depth+1)
		}
	}
	byName(rootIDs)
	for _, r := range rootIDs {
		walk(r, 0)
	}
	for k, c := range cells {
		if include[k.org] {
			m.Cells = append(m.Cells, *c)
		}
	}
	// Every application is listed, so ones with no organisation stand out.
	for _, d := range g.docs["application"] {
		m.Apps = append(m.Apps, appRef(d))
	}
	slices.SortFunc(m.Apps, func(a, b AppRef) int { return strings.Compare(a.Name, b.Name) })
	return m, nil
}

// ---------- lifecycle roadmap ----------

type Segment struct {
	Phase string `json:"phase"`
	Start string `json:"start"`
	End   string `json:"end"` // exclusive; equals the window end when open-ended
}

type RoadmapItem struct {
	Type        string    `json:"type"`
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Criticality string    `json:"criticality,omitempty"`
	Current     string    `json:"current,omitempty"`
	Segments    []Segment `json:"segments"`
}

type Roadmap struct {
	From    string        `json:"from"`
	To      string        `json:"to"`
	Today   string        `json:"today"`
	Items   []RoadmapItem `json:"items"`
	Undated int           `json:"undated"`
}

// BuildRoadmap lists each fact sheet's lifecycle phases inside the window.
func BuildRoadmap(ctx context.Context, s store.Store, types []string, from, to time.Time) (Roadmap, error) {
	rm := Roadmap{From: from.Format(dateLayout), To: to.Format(dateLayout), Today: today().Format(dateLayout), Items: []RoadmapItem{}}
	for _, t := range types {
		docs, err := store.ListAll(ctx, s, t, store.ListOptions{Sort: "name"})
		if err != nil {
			return rm, err
		}
		for _, d := range docs {
			dates := PhaseDates(d.Data)
			if len(dates) == 0 {
				rm.Undated++
				continue
			}
			it := RoadmapItem{Type: t, ID: d.ID, Name: str(d.Data["name"]), Criticality: str(d.Data["criticality"]), Current: CurrentPhase(d.Data), Segments: []Segment{}}
			for i, pd := range dates {
				end := to
				if i+1 < len(dates) {
					end = dates[i+1].Start
				}
				if pd.Phase == "End of life" {
					end = to // end of life continues to the edge of the window
				}
				if !end.After(from) || !pd.Start.Before(to) {
					continue
				}
				start := pd.Start
				if start.Before(from) {
					start = from
				}
				if end.After(to) {
					end = to
				}
				it.Segments = append(it.Segments, Segment{Phase: pd.Phase, Start: start.Format(dateLayout), End: end.Format(dateLayout)})
			}
			if len(it.Segments) > 0 {
				rm.Items = append(rm.Items, it)
			}
		}
	}
	// Business-critical first, then by when end of life arrives.
	eol := func(it RoadmapItem) string {
		for _, sg := range it.Segments {
			if sg.Phase == "End of life" {
				return sg.Start
			}
		}
		return "9999"
	}
	sort.SliceStable(rm.Items, func(i, j int) bool {
		a, b := rm.Items[i], rm.Items[j]
		if a.Type != b.Type {
			return slices.Index(types, a.Type) < slices.Index(types, b.Type)
		}
		if ea, eb := eol(a), eol(b); ea != eb {
			return ea < eb
		}
		return a.Name < b.Name
	})
	return rm, nil
}

// ---------- technology risk over time ----------

// TechTypes are the technology fact sheets whose end of life puts applications at risk.
var TechTypes = []string{"server", "database", "network_device"}

var dependencyRelations = []string{"runs_on", "hosted_in", "reads_from", "writes_to", "depends_on", "connects_through"}

type Period struct {
	Date    string         `json:"date"`
	Label   string         `json:"label"`
	ByPhase map[string]int `json:"byPhase"` // technology items by phase on that date
	Undated int            `json:"undated"`
	// Applications that depend (directly or indirectly) on technology that
	// is at end of life on that date, by criticality.
	AppsAtRisk map[string]int `json:"appsAtRisk"`
	AtRisk     int            `json:"atRisk"`
}

type RiskItem struct {
	AppID       string `json:"appId"`
	AppName     string `json:"appName"`
	Criticality string `json:"criticality,omitempty"`
	TechType    string `json:"techType"`
	TechID      string `json:"techId"`
	TechName    string `json:"techName"`
	EndOfLife   string `json:"endOfLife"`
}

type TechRisk struct {
	Periods []Period   `json:"periods"`
	Risks   []RiskItem `json:"risks"` // each app's earliest end-of-life dependency
}

func quarterStart(t time.Time) time.Time {
	m := ((int(t.Month())-1)/3)*3 + 1
	return time.Date(t.Year(), time.Month(m), 1, 0, 0, 0, 0, time.UTC)
}

// BuildTechRisk samples technology lifecycles at the start of each quarter.
func BuildTechRisk(ctx context.Context, s store.Store, from, to time.Time) (TechRisk, error) {
	g, err := load(ctx, s, append([]string{"application"}, TechTypes...)...)
	if err != nil {
		return TechRisk{}, err
	}
	// Outgoing dependency edges, keyed "type/id".
	out := map[string][]string{}
	for _, r := range g.rels {
		if slices.Contains(dependencyRelations, str(r.Data["type"])) {
			k := str(r.Data["fromType"]) + "/" + str(r.Data["from"])
			out[k] = append(out[k], str(r.Data["toType"])+"/"+str(r.Data["to"]))
		}
	}
	// Each application's technology dependencies, up to three hops.
	deps := map[string][]string{}
	for id := range g.docs["application"] {
		seen := map[string]bool{}
		frontier := []string{"application/" + id}
		for hop := 0; hop < 3 && len(frontier) > 0; hop++ {
			var next []string
			for _, k := range frontier {
				for _, t := range out[k] {
					if !seen[t] {
						seen[t] = true
						next = append(next, t)
					}
				}
			}
			frontier = next
		}
		for k := range seen {
			if typ, _, _ := strings.Cut(k, "/"); slices.Contains(TechTypes, typ) {
				deps[id] = append(deps[id], k)
			}
		}
	}
	techDoc := func(k string) (string, store.Doc, bool) {
		typ, id, _ := strings.Cut(k, "/")
		d, ok := g.docs[typ][id]
		return typ, d, ok
	}

	var tr TechRisk
	for q := quarterStart(from); !q.After(to); q = q.AddDate(0, 3, 0) {
		p := Period{Date: q.Format(dateLayout), Label: q.Format("Jan 2006"), ByPhase: map[string]int{}, AppsAtRisk: map[string]int{}}
		isToday := q.Equal(quarterStart(today()))
		for _, t := range TechTypes {
			for _, d := range g.docs[t] {
				ph := PhaseAt(d.Data, q, isToday)
				if ph == "" {
					p.Undated++
					continue
				}
				p.ByPhase[ph]++
			}
		}
		for id, a := range g.docs["application"] {
			for _, k := range deps[id] {
				if _, d, ok := techDoc(k); ok && PhaseAt(d.Data, q, false) == "End of life" {
					c := str(a.Data["criticality"])
					if c == "" {
						c = "Not set"
					}
					p.AppsAtRisk[c]++
					p.AtRisk++
					break
				}
			}
		}
		tr.Periods = append(tr.Periods, p)
	}
	for id, a := range g.docs["application"] {
		var best *RiskItem
		for _, k := range deps[id] {
			typ, d, ok := techDoc(k)
			if !ok {
				continue
			}
			for _, pd := range PhaseDates(d.Data) {
				if pd.Phase != "End of life" || pd.Start.After(to) {
					continue
				}
				e := pd.Start.Format(dateLayout)
				if best == nil || e < best.EndOfLife {
					best = &RiskItem{AppID: id, AppName: str(a.Data["name"]), Criticality: str(a.Data["criticality"]),
						TechType: typ, TechID: d.ID, TechName: str(d.Data["name"]), EndOfLife: e}
				}
			}
		}
		if best != nil {
			tr.Risks = append(tr.Risks, *best)
		}
	}
	slices.SortFunc(tr.Risks, func(a, b RiskItem) int {
		if c := strings.Compare(a.EndOfLife, b.EndOfLife); c != 0 {
			return c
		}
		return strings.Compare(a.Criticality, b.Criticality)
	})
	if tr.Risks == nil {
		tr.Risks = []RiskItem{}
	}
	return tr, nil
}
