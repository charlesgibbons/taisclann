package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/charlesgibbons/taisclann/backend/internal/analysis"
	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/intel"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Taisclann's MCP server: AI assistants (Claude, ChatGPT, Copilot Studio,
// n8n's AI agent) connect to /api/mcp with an API token and ask about the
// estate. Every answer carries intent: the path from a record up to the
// capabilities, divisions and services that depend on it. The tools only
// read, except propose, which puts a suggestion in the review queue for a
// person to approve, never straight into the register.
//
// It speaks MCP's Streamable HTTP transport without sessions: each POST holds
// one JSON-RPC message and gets one JSON answer.

var mcpVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26"}

const mcpInstructions = `Taisclann is a register of an organisation's IT estate: applications, servers, databases, interfaces, cloud accounts, suppliers, business capabilities and the organisation tree, joined by relations. Start with search to find a record, then explain to see what it is for, impact for what depends on it, and depends_on for what it needs. findings lists risks ranked by what is at stake. Records are identified by type and id; you may also give a name. Answers come from the register as people and discovery sources have recorded it: say so when it matters. propose only suggests a change for a person to review.`

type mcpTool struct {
	Name        string         `json:"name"`
	Title       string         `json:"title"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations"`
	perm        auth.Permission
	run         func(ctx context.Context, s *Server, p *Principal, args map[string]any) (any, error)
}

func obj(props map[string]any, required ...string) map[string]any {
	o := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		o["required"] = required
	}
	return o
}

var recordProps = map[string]any{
	"type": map[string]any{"type": "string", "description": "Fact sheet type, such as application, server, database, organisation, business_capability"},
	"id":   map[string]any{"type": "string", "description": "The record's id, from search"},
	"name": map[string]any{"type": "string", "description": "The record's name, if you have no id"},
}

func withProps(base map[string]any, extra map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func readOnly(title string) map[string]any {
	return map[string]any{"title": title, "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}
}

// mcpToolsOn leaves out tools whose module is off: propose needs the review
// queue, findings the security feeds' rules do not.
func (s *Server) mcpToolsOn() []mcpTool {
	var out []mcpTool
	for _, t := range mcpTools() {
		if t.Name == "propose" && !s.ModuleOn("discovery") {
			continue
		}
		out = append(out, t)
	}
	return out
}

func mcpTools() []mcpTool {
	depth := map[string]any{"depth": map[string]any{"type": "integer", "minimum": 1, "maximum": 12, "description": "How many hops to follow (default 8)"}}
	return []mcpTool{
		{Name: "search", Title: "Search the register", perm: auth.PermInventoryRead,
			Description: "Find records by name or code across every type. Returns type, id and name for use with the other tools.",
			InputSchema: obj(map[string]any{
				"query": map[string]any{"type": "string", "description": "Words in the name, code or description"},
				"type":  map[string]any{"type": "string", "description": "Only this fact sheet type"},
				"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 100},
			}, "query"), Annotations: readOnly("Search the register"), run: mcpSearch},
		{Name: "explain", Title: "Explain what a record is for", perm: auth.PermInventoryRead,
			Description: "A record's details, owners and open findings, and the paths from it up to the capabilities, divisions and services that depend on it: why it exists and what is at stake.",
			InputSchema: obj(recordProps), Annotations: readOnly("Explain what a record is for"), run: mcpExplain},
		{Name: "impact", Title: "What depends on a record", perm: auth.PermInventoryRead,
			Description: "Everything affected if this record fails or is changed: applications, capabilities and organisations, with the highest criticality, whether special category data is involved, the owners to contact, and a stake score from 0 to 10.",
			InputSchema: obj(withProps(recordProps, depth)), Annotations: readOnly("What depends on a record"), run: mcpImpact},
		{Name: "depends_on", Title: "What a record needs", perm: auth.PermInventoryRead,
			Description: "Everything this record needs to work, down to servers, networks and suppliers, with the paths.",
			InputSchema: obj(withProps(recordProps, depth)), Annotations: readOnly("What a record needs"), run: mcpDependsOn},
		{Name: "findings", Title: "Risks, ranked by what is at stake", perm: auth.PermFindings,
			Description: "Open findings (unsupported systems, exploited vulnerabilities, missing owners, contracts ending and more), each with what depends on the record, ranked by stake and then severity.",
			InputSchema: obj(map[string]any{
				"minSeverity":  map[string]any{"type": "string", "enum": []string{"info", "low", "medium", "high"}},
				"organisation": map[string]any{"type": "string", "description": "Only findings whose impact reaches this organisation (name or id)"},
				"rule":         map[string]any{"type": "string", "description": "Only this rule, such as os-unsupported"},
				"limit":        map[string]any{"type": "integer", "minimum": 1, "maximum": 200},
			}), Annotations: readOnly("Risks, ranked by what is at stake"), run: mcpFindings},
		{Name: "who_owns", Title: "Who owns it", perm: auth.PermInventoryRead,
			Description: "The people and teams accountable for a record and for what depends on it: business, technical, data and information asset owners, and owning organisations.",
			InputSchema: obj(recordProps), Annotations: readOnly("Who owns it"), run: mcpWhoOwns},
		{Name: "organisation", Title: "A part of the organisation", perm: auth.PermInventoryRead,
			Description: "An organisation's place in the tree, what sits below it, the applications it uses and owns (including those of the levels below), and the open findings that reach it.",
			InputSchema: obj(map[string]any{
				"id":   map[string]any{"type": "string"},
				"name": map[string]any{"type": "string", "description": "Such as a division, directorate, department or team"},
			}), Annotations: readOnly("A part of the organisation"), run: mcpOrganisation},
		{Name: "provenance", Title: "Where the facts came from", perm: auth.PermInventoryRead,
			Description: "For each field of a record, who or what last set it (a person, an import, a discovery source) and when, and the discovery sources that report the record.",
			InputSchema: obj(recordProps), Annotations: readOnly("Where the facts came from"), run: mcpProvenance},
		estateQueryTool(),
		{Name: "propose", Title: "Suggest a record or change for review", perm: auth.PermIngest,
			Description: "Suggest a new record, or new values for an existing one, with a reason. It goes to Taisclann's review queue for a person to approve; nothing changes in the register until they do.",
			InputSchema: obj(map[string]any{
				"type":   map[string]any{"type": "string"},
				"name":   map[string]any{"type": "string"},
				"fields": map[string]any{"type": "object", "description": "Field values, by field key, such as {\"technicalOwner\": \"Clinical Systems Team\"}"},
				"relations": map[string]any{"type": "array", "items": obj(map[string]any{
					"type":   map[string]any{"type": "string", "description": "Relation type, such as runs_on, used_by, depends_on"},
					"toType": map[string]any{"type": "string"},
					"toName": map[string]any{"type": "string"},
				}, "type", "toType", "toName")},
				"reason": map[string]any{"type": "string", "description": "Why, for the reviewer"},
			}, "type", "name", "reason"),
			Annotations: map[string]any{"title": "Suggest a record or change for review", "readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false},
			run:         mcpPropose},
	}
}

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func rpcResult(w http.ResponseWriter, id json.RawMessage, result any) {
	writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func rpcError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	if id == nil {
		id = json.RawMessage("null")
	}
	writeJSON(w, http.StatusOK, map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg}})
}

// originAllowed refuses browsers on other sites (DNS rebinding): a request
// with an Origin must come from Taisclann's own address.
func (s *Server) originAllowed(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	ou, err := url.Parse(o)
	pu, err2 := url.Parse(s.Cfg.PublicURL)
	return err == nil && err2 == nil && strings.EqualFold(ou.Host, pu.Host)
}

func (s *Server) mcpHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeErr(w, http.StatusMethodNotAllowed, "this MCP server answers POST requests only, with no event stream")
		return
	}
	if !s.originAllowed(r) {
		writeErr(w, http.StatusForbidden, "requests from other web sites are refused")
		return
	}
	p := principal(r)
	if p == nil || p.TokenID == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="taisclann"`)
		writeErr(w, http.StatusUnauthorized, "connect with an API token: Authorization: Bearer tcat_…")
		return
	}
	if !p.Perms.Has(auth.PermInventoryRead) {
		writeErr(w, http.StatusForbidden, "this token cannot read the register (it needs inventory:read)")
		return
	}
	var msg rpcMsg
	if !readJSON(w, r, &msg, 1<<20) {
		return
	}
	if msg.JSONRPC != "2.0" || msg.Method == "" {
		rpcError(w, msg.ID, -32600, "not a JSON-RPC 2.0 request")
		return
	}
	if msg.ID == nil { // a notification, such as notifications/initialized
		w.WriteHeader(http.StatusAccepted)
		return
	}
	switch msg.Method {
	case "initialize":
		var params struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(msg.Params, &params)
		v := mcpVersions[1]
		if slices.Contains(mcpVersions, params.ProtocolVersion) {
			v = params.ProtocolVersion
		}
		rpcResult(w, msg.ID, map[string]any{"protocolVersion": v,
			"capabilities": map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":   map[string]any{"name": "taisclann", "title": "Taisclann", "version": Version},
			"instructions": mcpInstructions})
	case "ping":
		rpcResult(w, msg.ID, map[string]any{})
	case "tools/list":
		var list []mcpTool
		for _, t := range s.mcpToolsOn() {
			if p.Perms.Has(t.perm) {
				list = append(list, t)
			}
		}
		rpcResult(w, msg.ID, map[string]any{"tools": list})
	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(msg.Params, &params); err != nil {
			rpcError(w, msg.ID, -32602, "params need a tool name and arguments")
			return
		}
		var tool *mcpTool
		for _, t := range s.mcpToolsOn() {
			if t.Name == params.Name {
				tool = &t
				break
			}
		}
		if tool == nil {
			rpcError(w, msg.ID, -32602, "no tool called "+params.Name)
			return
		}
		if !p.Perms.Has(tool.perm) {
			rpcResult(w, msg.ID, toolText(fmt.Sprintf("This token may not use %s: it needs the %s permission.", tool.Name, tool.perm), true))
			return
		}
		if params.Arguments == nil {
			params.Arguments = map[string]any{}
		}
		out, err := tool.run(r.Context(), s, p, params.Arguments)
		s.audit(r, "mcp_call", "_mcp", "", tool.Name, nil, map[string]any{"arguments": params.Arguments, "ok": err == nil})
		if err != nil {
			rpcResult(w, msg.ID, toolText(err.Error(), true))
			return
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		var structured any
		_ = json.Unmarshal(b, &structured)
		res := map[string]any{"content": []any{map[string]any{"type": "text", "text": string(b)}}, "isError": false}
		if m, ok := structured.(map[string]any); ok {
			res["structuredContent"] = m
		}
		rpcResult(w, msg.ID, res)
	default:
		rpcError(w, msg.ID, -32601, "this server has no method "+msg.Method)
	}
}

func toolText(text string, isErr bool) map[string]any {
	return map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}, "isError": isErr}
}

func argStr(a map[string]any, k string) string { return strings.TrimSpace(str(a[k])) }

func argInt(a map[string]any, k string, def, max int) int {
	if v, ok := a[k].(float64); ok && v >= 1 {
		if int(v) > max {
			return max
		}
		return int(v)
	}
	return def
}

// resolve finds the record the arguments name: by type and id, or by name.
func resolveRecord(g *intentGraph, a map[string]any) (*gNode, error) {
	typ, id, name := argStr(a, "type"), argStr(a, "id"), argStr(a, "name")
	if id != "" {
		if typ != "" {
			if n := g.nodes[nodeKey(typ, id)]; n != nil {
				return n, nil
			}
		}
		for _, n := range g.nodes {
			if n.ID == id && (typ == "" || n.Type == typ) {
				return n, nil
			}
		}
		return nil, fmt.Errorf("no record with id %s", id)
	}
	if name == "" {
		return nil, errors.New("give the record's id (from search) or its name")
	}
	var exact, partial []*gNode
	for _, n := range g.nodes {
		if typ != "" && n.Type != typ {
			continue
		}
		switch {
		case strings.EqualFold(n.name(), name):
			exact = append(exact, n)
		case strings.Contains(strings.ToLower(n.name()), strings.ToLower(name)):
			partial = append(partial, n)
		}
	}
	hits := exact
	if len(hits) == 0 {
		hits = partial
	}
	if len(hits) == 1 {
		return hits[0], nil
	}
	if len(hits) == 0 {
		return nil, fmt.Errorf("nothing is called %q: try search", name)
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].name() < hits[j].name() })
	var opts []string
	for i, h := range hits {
		if i == 10 {
			break
		}
		opts = append(opts, fmt.Sprintf("%s %s (id %s)", h.Type, h.name(), h.ID))
	}
	return nil, fmt.Errorf("%d records match %q; give the type and id of one: %s", len(hits), name, strings.Join(opts, "; "))
}

func mcpSearch(ctx context.Context, s *Server, _ *Principal, a map[string]any) (any, error) {
	q := strings.ToLower(argStr(a, "query"))
	if len(q) < 2 {
		return nil, errors.New("give at least two letters to search for")
	}
	g, err := s.loadIntentGraph(ctx)
	if err != nil {
		return nil, err
	}
	typ := argStr(a, "type")
	limit := argInt(a, "limit", 20, 100)
	type hit struct {
		intentRef
		Score int `json:"-"`
	}
	var hits []hit
	for k, n := range g.nodes {
		if typ != "" && n.Type != typ {
			continue
		}
		name := strings.ToLower(n.name())
		score := 0
		switch {
		case name == q:
			score = 3
		case strings.HasPrefix(name, q):
			score = 2
		case strings.Contains(name, q):
			score = 1
		case strings.Contains(strings.ToLower(str(n.Data["code"])+" "+str(n.Data["description"])), q):
			score = 0
		default:
			continue
		}
		hits = append(hits, hit{g.ref(k), score})
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].Name < hits[j].Name
	})
	out := []intentRef{}
	for i, h := range hits {
		if i == limit {
			break
		}
		out = append(out, h.intentRef)
	}
	return map[string]any{"results": out, "total": len(hits)}, nil
}

// summary keeps a record's useful fields for an answer.
func summary(n *gNode) map[string]any {
	out := map[string]any{"type": n.Type, "id": n.ID}
	for k, v := range n.Data {
		if isEmpty(v) || k == "history" {
			continue
		}
		out[k] = v
	}
	return out
}

func (s *Server) findingsFor(ctx context.Context) ([]analysis.Finding, error) {
	snap, err := intel.LoadEnabled(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	f, err := analysis.Hygiene{Intel: snap}.Run(ctx, s.Store)
	if err != nil {
		return nil, err
	}
	f = append(f, s.alertFindings(ctx)...)
	return append(f, s.checkFindings(ctx)...), nil
}

func mcpExplain(ctx context.Context, s *Server, p *Principal, a map[string]any) (any, error) {
	g, err := s.loadIntentGraph(ctx)
	if err != nil {
		return nil, err
	}
	n, err := resolveRecord(g, a)
	if err != nil {
		return nil, err
	}
	im, _ := g.impactOf(n.Type, n.ID, 8)
	deps, _ := g.dependenciesOf(n.Type, n.ID, 3)
	var found []analysis.Finding
	if p == nil || p.Perms.Has(auth.PermFindings) {
		if found, err = s.findingsFor(ctx); err != nil {
			return nil, err
		}
	}
	open := []map[string]any{}
	for _, f := range found {
		if f.DocID == n.ID && f.Type == n.Type {
			open = append(open, map[string]any{"rule": f.Rule, "severity": f.Severity, "title": f.Title, "detail": f.Detail})
		}
	}
	rec := summary(n)
	if !p.Perms.Has(auth.PermSensitive) {
		for k := range s.sensitiveFields(n.Type) {
			if _, ok := rec[k]; ok {
				rec[k] = store.Restricted
			}
		}
	}
	return map[string]any{"record": rec, "whyItExists": im.Paths, "affects": map[string]any{
		"applications": im.Applications, "capabilities": im.Capabilities, "organisations": im.Organisations, "atRisk": im.AtRisk},
		"needsOneOf":         deps.OneOf,
		"highestCriticality": im.Criticality, "specialCategoryData": im.SpecialData, "stake": im.Stake, "owners": im.Owners,
		"needs": deps.Needs, "openFindings": open, "link": s.link(n.Type, n.ID)}, nil
}

func mcpImpact(ctx context.Context, s *Server, _ *Principal, a map[string]any) (any, error) {
	g, err := s.loadIntentGraph(ctx)
	if err != nil {
		return nil, err
	}
	n, err := resolveRecord(g, a)
	if err != nil {
		return nil, err
	}
	im, _ := g.impactOf(n.Type, n.ID, argInt(a, "depth", 8, 12))
	return im, nil
}

func mcpDependsOn(ctx context.Context, s *Server, _ *Principal, a map[string]any) (any, error) {
	g, err := s.loadIntentGraph(ctx)
	if err != nil {
		return nil, err
	}
	n, err := resolveRecord(g, a)
	if err != nil {
		return nil, err
	}
	d, _ := g.dependenciesOf(n.Type, n.ID, argInt(a, "depth", 8, 12))
	return d, nil
}

// rankedFindings gives findings with their impact, ranked by stake, then
// severity.
func (s *Server) rankedFindings(ctx context.Context, g *intentGraph, minSeverity, orgID, rule string) ([]map[string]any, error) {
	found, err := s.findingsFor(ctx)
	if err != nil {
		return nil, err
	}
	type ranked struct {
		f     analysis.Finding
		im    *Impact
		stake int
	}
	var list []ranked
	for _, f := range found {
		if severityRank[string(f.Severity)] < severityRank[minSeverity] || (rule != "" && f.Rule != rule) {
			continue
		}
		var imp *Impact
		if im, ok := g.impactOf(f.Type, f.DocID, 8); ok {
			imp = &im
		}
		if orgID != "" {
			in := false
			if imp != nil {
				for _, o := range imp.Organisations {
					in = in || o.ID == orgID
				}
				in = in || (imp.Record.Type == "organisation" && imp.Record.ID == orgID)
			}
			if !in {
				continue
			}
		}
		st := 0
		if imp != nil {
			st = imp.Stake
		}
		list = append(list, ranked{f, imp, st})
	}
	sort.SliceStable(list, func(i, j int) bool {
		if list[i].stake != list[j].stake {
			return list[i].stake > list[j].stake
		}
		return severityRank[string(list[i].f.Severity)] > severityRank[string(list[j].f.Severity)]
	})
	out := []map[string]any{}
	for _, x := range list {
		m := map[string]any{"rule": x.f.Rule, "severity": x.f.Severity, "title": x.f.Title, "detail": x.f.Detail,
			"record": map[string]any{"type": x.f.Type, "id": x.f.DocID, "name": x.f.DocName}, "stake": x.stake}
		if x.im != nil {
			var apps, orgs []string
			for _, a := range x.im.Applications {
				apps = append(apps, a.Name)
			}
			for _, o := range x.im.Organisations {
				orgs = append(orgs, o.Name)
			}
			var caps []string
			for _, c := range x.im.Capabilities {
				caps = append(caps, c.Name)
			}
			m["affects"] = map[string]any{"applications": apps, "capabilities": caps, "organisations": orgs,
				"highestCriticality": x.im.Criticality, "specialCategoryData": x.im.SpecialData}
			m["owners"] = x.im.Owners
			m["link"] = s.link(x.f.Type, x.f.DocID)
		}
		out = append(out, m)
	}
	return out, nil
}

func mcpFindings(ctx context.Context, s *Server, _ *Principal, a map[string]any) (any, error) {
	g, err := s.loadIntentGraph(ctx)
	if err != nil {
		return nil, err
	}
	orgID := ""
	if o := argStr(a, "organisation"); o != "" {
		n, err := resolveRecord(g, map[string]any{"type": "organisation", "name": o, "id": ""})
		if err != nil {
			if n2 := g.nodes[nodeKey("organisation", o)]; n2 != nil {
				n, err = n2, nil
			}
		}
		if err != nil {
			return nil, err
		}
		orgID = n.ID
	}
	min := argStr(a, "minSeverity")
	if min == "" {
		min = "low"
	}
	list, err := s.rankedFindings(ctx, g, min, orgID, argStr(a, "rule"))
	if err != nil {
		return nil, err
	}
	limit := argInt(a, "limit", 25, 200)
	total := len(list)
	if len(list) > limit {
		list = list[:limit]
	}
	return map[string]any{"findings": list, "total": total}, nil
}

func mcpWhoOwns(ctx context.Context, s *Server, _ *Principal, a map[string]any) (any, error) {
	g, err := s.loadIntentGraph(ctx)
	if err != nil {
		return nil, err
	}
	n, err := resolveRecord(g, a)
	if err != nil {
		return nil, err
	}
	own := map[string]string{}
	for _, f := range ownerFields {
		if v := str(n.Data[f]); v != "" {
			own[f] = v
		}
	}
	owningOrgs := []intentRef{}
	// owned_by carries no impact, so it is not in the graph's edges.
	rels, _ := s.relationsOf(ctx, n.Type, n.ID)
	for _, rv := range rels {
		if rv.Type == "owned_by" && rv.Direction == "out" {
			if k := nodeKey(rv.OtherType, rv.OtherID); g.nodes[k] != nil {
				owningOrgs = append(owningOrgs, g.ref(k))
			}
		}
	}
	im, _ := g.impactOf(n.Type, n.ID, 8)
	return map[string]any{"record": g.ref(nodeKey(n.Type, n.ID)), "owners": own, "owningOrganisations": owningOrgs,
		"ownersOfWhatDependsOnIt": im.Owners}, nil
}

func mcpOrganisation(ctx context.Context, s *Server, p *Principal, a map[string]any) (any, error) {
	g, err := s.loadIntentGraph(ctx)
	if err != nil {
		return nil, err
	}
	n, err := resolveRecord(g, map[string]any{"type": "organisation", "id": argStr(a, "id"), "name": argStr(a, "name")})
	if err != nil {
		return nil, err
	}
	key := nodeKey(n.Type, n.ID)
	// Below it: organisations that are part of it, at any depth.
	below := map[string]bool{key: true}
	for changed := true; changed; {
		changed = false
		for k, edges := range g.up {
			if below[k] || g.nodes[k].Type != "organisation" {
				continue
			}
			for _, e := range edges {
				if e.rel == "part_of" && below[e.to] {
					below[k], changed = true, true
				}
			}
		}
	}
	var children, above []intentRef
	for _, e := range g.up[key] {
		if e.rel == "part_of" {
			above = append(above, g.ref(e.to))
		}
	}
	for k := range below {
		for _, e := range g.up[k] {
			if e.rel == "part_of" && e.to == key {
				children = append(children, g.ref(k))
			}
		}
	}
	uses := map[string]intentRef{}
	owns := map[string]intentRef{}
	rels, err := store.ListAll(ctx, s.Store, model.CollRelations, store.ListOptions{})
	if err != nil {
		return nil, err
	}
	for _, r := range rels {
		to := nodeKey(str(r.Data["toType"]), str(r.Data["to"]))
		from := nodeKey(str(r.Data["fromType"]), str(r.Data["from"]))
		if !below[to] || g.nodes[from] == nil {
			continue
		}
		switch str(r.Data["type"]) {
		case "used_by":
			uses[from] = g.ref(from)
		case "owned_by":
			owns[from] = g.ref(from)
		}
	}
	findings := []map[string]any{}
	if p == nil || p.Perms.Has(auth.PermFindings) {
		if findings, err = s.rankedFindings(ctx, g, "low", n.ID, ""); err != nil {
			return nil, err
		}
	}
	list := func(m map[string]intentRef) []intentRef {
		out := []intentRef{}
		for _, v := range m {
			out = append(out, v)
		}
		sort.Slice(out, func(i, j int) bool {
			return critRank(out[i].Criticality) > critRank(out[j].Criticality) || (critRank(out[i].Criticality) == critRank(out[j].Criticality) && out[i].Name < out[j].Name)
		})
		return out
	}
	if len(findings) > 25 {
		findings = findings[:25]
	}
	return map[string]any{"organisation": summary(n), "partOf": above, "below": children, "levelsBelow": len(below) - 1,
		"uses": list(uses), "owns": list(owns), "openFindings": findings}, nil
}

func mcpProvenance(ctx context.Context, s *Server, _ *Principal, a map[string]any) (any, error) {
	g, err := s.loadIntentGraph(ctx)
	if err != nil {
		return nil, err
	}
	n, err := resolveRecord(g, a)
	if err != nil {
		return nil, err
	}
	return map[string]any{"record": g.ref(nodeKey(n.Type, n.ID)), "fields": s.loadProvenance(ctx, n.Type, n.ID),
		"discoverySources": s.discoveryLinks(ctx, n.Type, n.ID)}, nil
}

var proposeKeyRe = regexp.MustCompile(`[^a-z0-9]+`)

func mcpPropose(ctx context.Context, s *Server, p *Principal, a map[string]any) (any, error) {
	typ, name, reason := argStr(a, "type"), argStr(a, "name"), argStr(a, "reason")
	if typ == "" || name == "" || reason == "" {
		return nil, errors.New("give a type, a name and a reason")
	}
	if _, err := s.Store.Get(ctx, model.CollFactSheetTypes, typ); err != nil {
		return nil, fmt.Errorf("there is no fact sheet type %q", typ)
	}
	fields, _ := a["fields"].(map[string]any)
	data := map[string]any{"name": name}
	for k, v := range fields {
		data[k] = v
	}
	key := strings.Trim(proposeKeyRe.ReplaceAllString(strings.ToLower(typ+"-"+name), "-"), "-")
	item := ingestItem{Type: typ, Key: key, Data: data, Match: []ingestMatch{{Field: "name", Value: name}}}
	var related []ingestItem
	if rels, ok := a["relations"].([]any); ok {
		for _, x := range rels {
			m, _ := x.(map[string]any)
			rt, tt, tn := str(m["type"]), str(m["toType"]), str(m["toName"])
			if rt == "" || tt == "" || tn == "" {
				return nil, errors.New("each relation needs a type, a toType and a toName")
			}
			tk := strings.Trim(proposeKeyRe.ReplaceAllString(strings.ToLower(tt+"-"+tn), "-"), "-")
			item.Relations = append(item.Relations, ingestRelation{Type: rt, ToType: tt, ToKey: tk})
			related = append(related, ingestItem{Type: tt, Key: tk, Data: map[string]any{"name": tn}, Match: []ingestMatch{{Field: "name", Value: tn}}})
		}
	}
	src := "mcp"
	who := p.TokenName
	if who == "" {
		who = p.Name
	}
	item.Data["proposalReason"] = reason + " (proposed through " + who + ")"
	res, _, err := s.ingestBatch(ctx, src, ingestRequest{Items: append(related, item), SourceName: "AI assistants (MCP)"})
	if err != nil {
		return nil, err
	}
	msg := "Queued for review: nothing changes in the register until a person approves it."
	if res.Updated > 0 {
		msg = "This source is set to approve its own changes, so the change was applied. Ask an administrator to turn that off for the mcp source if proposals should wait for review."
	}
	if res.New == 0 && res.Updated == 0 && res.Conflicts == 0 {
		msg = "Nothing to review: the register already says this."
	}
	return map[string]any{"result": msg, "new": res.New, "conflicts": res.Conflicts, "updated": res.Updated, "errors": res.Errors,
		"reviewQueue": strings.TrimRight(s.Cfg.PublicURL, "/") + "/discovery"}, nil
}

// mcpRoutes are the routes of this component (see modules.go).
func (s *Server) mcpRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/mcp", s.mcpHandler)
}
