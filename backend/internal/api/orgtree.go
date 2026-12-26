package api

import (
	"net/http"
	"sort"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// orgNode is one organisation in the tree.
type orgNode struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Level           string   `json:"level,omitempty"`
	Kind            string   `json:"kind,omitempty"`
	Head            string   `json:"head,omitempty"`
	Code            string   `json:"code,omitempty"`
	Headcount       float64  `json:"headcount,omitempty"`
	DepartmentNames []string `json:"departmentNames,omitempty"`
	Parent          string   `json:"parent,omitempty"`
	Uses            int      `json:"uses"` // applications and SaaS "used by" it
	Owns            int      `json:"owns"` // applications and SaaS "owned by" it
}

// organisationTree returns every organisation with its parent ("is part
// of" another organisation) and how many applications each uses and owns, so
// the web app can draw the tree with its levels.
func (s *Server) organisationTree(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	docs, err := store.ListAll(ctx, s.Store, "organisation", store.ListOptions{})
	if err != nil {
		storeErr(w, err)
		return
	}
	nodes := map[string]*orgNode{}
	for _, d := range docs {
		hc, _ := d.Data["headcount"].(float64)
		nodes[d.ID] = &orgNode{ID: d.ID, Name: str(d.Data["name"]), Level: str(d.Data["level"]), Kind: str(d.Data["kind"]),
			Head: str(d.Data["head"]), Code: str(d.Data["code"]), Headcount: hc, DepartmentNames: listValues(d.Data["departmentNames"])}
	}
	rels, err := store.ListAll(ctx, s.Store, model.CollRelations, store.ListOptions{})
	if err != nil {
		storeErr(w, err)
		return
	}
	for _, rel := range rels {
		ft, from, tt, to, typ := str(rel.Data["fromType"]), str(rel.Data["from"]), str(rel.Data["toType"]), str(rel.Data["to"]), str(rel.Data["type"])
		switch {
		case typ == "part_of" && ft == "organisation" && tt == "organisation":
			if n := nodes[from]; n != nil && nodes[to] != nil && n.Parent == "" && !s.wouldLoop(nodes, from, to) {
				n.Parent = to
			}
		case tt == "organisation" && (ft == "application" || ft == "saas"):
			if n := nodes[to]; n != nil {
				if typ == "used_by" {
					n.Uses++
				} else if typ == "owned_by" {
					n.Owns++
				}
			}
		}
	}
	out := make([]*orgNode, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	var levels []string
	if d, err := s.Store.Get(ctx, model.CollFactSheetTypes, "organisation"); err == nil {
		levels = levelOptions(d)
	}
	if levels == nil {
		levels = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"levels": levels, "nodes": out})
}

// wouldLoop reports whether making parent the parent of child closes a loop.
func (s *Server) wouldLoop(nodes map[string]*orgNode, child, parent string) bool {
	for at, steps := parent, 0; at != "" && steps < 1000; steps++ {
		if at == child {
			return true
		}
		n := nodes[at]
		if n == nil {
			return false
		}
		at = n.Parent
	}
	return false
}
