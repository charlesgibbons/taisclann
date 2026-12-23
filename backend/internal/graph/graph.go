// Package graph builds dependency graphs from fact sheets and relation documents.
package graph

import (
	"context"
	"slices"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

type Node struct {
	ID          string `json:"id"` // "<type>/<docID>"
	DocID       string `json:"docId"`
	Type        string `json:"type"`
	Name        string `json:"name"`
	Criticality string `json:"criticality,omitempty"`
	Lifecycle   string `json:"lifecycle,omitempty"`
}

type Edge struct {
	ID          string `json:"id"`
	From        string `json:"from"`
	To          string `json:"to"`
	Type        string `json:"type"`
	Description string `json:"description,omitempty"`
}

type Graph struct {
	Nodes     []Node `json:"nodes"`
	Edges     []Edge `json:"edges"`
	Truncated bool   `json:"truncated"`
}

type Options struct {
	RootType  string
	RootID    string
	Depth     int
	Direction string   // "out", "in" or "both"
	Types     []string // restrict node types (empty = all)
	Relations []string // restrict relation types (empty = all)
	MaxNodes  int
}

// NodeKey is the graph identifier for a fact sheet.
func NodeKey(typ, id string) string { return typ + "/" + id }

func str(v any) string { s, _ := v.(string); return s }

// RelationEdge converts a relation document into an edge.
func RelationEdge(d store.Doc) Edge {
	return Edge{ID: d.ID,
		From:        NodeKey(str(d.Data["fromType"]), str(d.Data["from"])),
		To:          NodeKey(str(d.Data["toType"]), str(d.Data["to"])),
		Type:        str(d.Data["type"]),
		Description: str(d.Data["description"])}
}

// Build returns the graph described by opts.
func Build(ctx context.Context, s store.Store, factSheetTypes []string, opts Options) (Graph, error) {
	if opts.MaxNodes <= 0 {
		opts.MaxNodes = 1500
	}
	if opts.Depth <= 0 {
		opts.Depth = 2
	}
	rels, err := store.ListAll(ctx, s, model.CollRelations, store.ListOptions{})
	if err != nil {
		return Graph{}, err
	}
	var edges []Edge
	for _, d := range rels {
		e := RelationEdge(d)
		if len(opts.Relations) > 0 && !slices.Contains(opts.Relations, e.Type) {
			continue
		}
		edges = append(edges, e)
	}

	typeAllowed := func(t string) bool { return len(opts.Types) == 0 || slices.Contains(opts.Types, t) }
	nodes := map[string]Node{}
	g := Graph{}

	load := func(key string) (Node, bool) {
		if n, ok := nodes[key]; ok {
			return n, true
		}
		for i := 0; i < len(key); i++ {
			if key[i] == '/' {
				typ, id := key[:i], key[i+1:]
				if !typeAllowed(typ) {
					return Node{}, false
				}
				d, err := s.Get(ctx, typ, id)
				if err != nil {
					return Node{}, false
				}
				n := toNode(typ, d)
				nodes[key] = n
				return n, true
			}
		}
		return Node{}, false
	}

	if opts.RootID == "" {
		// Whole estate, filtered by type.
		for _, typ := range factSheetTypes {
			if !typeAllowed(typ) {
				continue
			}
			docs, err := store.ListAll(ctx, s, typ, store.ListOptions{})
			if err != nil {
				return Graph{}, err
			}
			for _, d := range docs {
				if len(nodes) >= opts.MaxNodes {
					g.Truncated = true
					break
				}
				nodes[NodeKey(typ, d.ID)] = toNode(typ, d)
			}
		}
		for _, e := range edges {
			_, a := nodes[e.From]
			_, b := nodes[e.To]
			if a && b {
				g.Edges = append(g.Edges, e)
			}
		}
	} else {
		root := NodeKey(opts.RootType, opts.RootID)
		saved := opts.Types
		opts.Types = nil // the root is always shown
		if _, ok := load(root); !ok {
			return Graph{}, store.ErrNotFound
		}
		opts.Types = saved
		frontier := []string{root}
		seenEdge := map[string]bool{}
		for depth := 0; depth < opts.Depth && len(frontier) > 0; depth++ {
			var next []string
			for _, key := range frontier {
				for _, e := range edges {
					var other string
					switch {
					case e.From == key && opts.Direction != "in":
						other = e.To
					case e.To == key && opts.Direction != "out":
						other = e.From
					default:
						continue
					}
					if seenEdge[e.ID] {
						continue
					}
					_, known := nodes[other]
					if !known && len(nodes) >= opts.MaxNodes {
						g.Truncated = true
						continue
					}
					if _, ok := load(other); !ok {
						continue
					}
					seenEdge[e.ID] = true
					g.Edges = append(g.Edges, e)
					if !known {
						next = append(next, other)
					}
				}
			}
			frontier = next
		}
	}
	for _, n := range nodes {
		g.Nodes = append(g.Nodes, n)
	}
	slices.SortFunc(g.Nodes, func(a, b Node) int {
		if a.Type != b.Type {
			if a.Type < b.Type {
				return -1
			}
			return 1
		}
		if a.Name < b.Name {
			return -1
		}
		if a.Name > b.Name {
			return 1
		}
		return 0
	})
	if g.Nodes == nil {
		g.Nodes = []Node{}
	}
	if g.Edges == nil {
		g.Edges = []Edge{}
	}
	return g, nil
}

func toNode(typ string, d store.Doc) Node {
	name := str(d.Data["name"])
	if name == "" {
		name = d.ID
	}
	return Node{ID: NodeKey(typ, d.ID), DocID: d.ID, Type: typ, Name: name,
		Criticality: str(d.Data["criticality"]), Lifecycle: str(d.Data["lifecycle"])}
}
