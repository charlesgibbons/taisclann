package api

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/export"
	"github.com/charlesgibbons/taisclann/backend/internal/graph"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

func attachment(w http.ResponseWriter, name, contentType string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
}

func stamp() string { return time.Now().UTC().Format("20060102-1504") }

func (s *Server) exportJSON(w http.ResponseWriter, r *http.Request) {
	types, err := s.typeKeys(r.Context())
	if err != nil {
		storeErr(w, err)
		return
	}
	var buf bytes.Buffer
	if err := export.JSON(r.Context(), s.readStore(r), types, &buf); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "export", "", "", "json", nil, map[string]any{"format": "json"})
	attachment(w, "taisclann-"+stamp()+".json", "application/json")
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) exportCSV(w http.ResponseWriter, r *http.Request) {
	typ, ok := s.knownType(w, r)
	if !ok {
		return
	}
	var buf bytes.Buffer
	if err := export.CSV(r.Context(), s.readStore(r), typ, &buf); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "export", typ, "", typ, nil, map[string]any{"format": "csv"})
	attachment(w, "taisclann-"+typ+"-"+stamp()+".csv", "text/csv; charset=utf-8")
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) exportServiceNow(w http.ResponseWriter, r *http.Request) {
	var buf bytes.Buffer
	if err := export.ServiceNow(r.Context(), s.readStore(r), &buf); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "export", "", "", "servicenow", nil, map[string]any{"format": "servicenow"})
	attachment(w, "taisclann-servicenow-"+stamp()+".zip", "application/zip")
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) exportGraphML(w http.ResponseWriter, r *http.Request) {
	types, err := s.typeKeys(r.Context())
	if err != nil {
		storeErr(w, err)
		return
	}
	g, err := graph.Build(r.Context(), s.Store, types, graph.Options{MaxNodes: 100000})
	if err != nil {
		storeErr(w, err)
		return
	}
	var buf bytes.Buffer
	_ = export.GraphML(g, &buf)
	s.audit(r, "export", "", "", "graphml", nil, map[string]any{"format": "graphml"})
	attachment(w, "taisclann-graph-"+stamp()+".graphml", "application/graphml+xml")
	_, _ = w.Write(buf.Bytes())
}

type importRequest struct {
	Format  string `json:"format"` // "json" (bundle or array) or "csv"
	Type    string `json:"type"`   // target type for csv or a plain JSON array
	Content string `json:"content"`
	// Mode "upsert" updates fact sheets whose name already exists in the type;
	// "create" always adds new ones.
	Mode string `json:"mode"`
}

type importResult struct {
	Created   int      `json:"created"`
	Updated   int      `json:"updated"`
	Relations int      `json:"relations"`
	Skipped   int      `json:"skipped"`
	Errors    []string `json:"errors"`
}

// coerce turns CSV text into the metamodel's field type: numbers for number
// fields, lists for tags fields, text otherwise.
func coerce(v, fieldType string) any {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "'") && len(v) > 1 && strings.ContainsRune("=+-@", rune(v[1])) {
		v = v[1:] // undo the export's formula guard
	}
	switch fieldType {
	case "number":
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	case "tags":
		parts := strings.Split(v, ";")
		out := make([]any, 0, len(parts))
		for _, p := range parts {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	return v
}

// fieldTypes returns field key -> field type for a fact sheet type.
func (s *Server) fieldTypes(r *http.Request, typ string) map[string]string {
	out := map[string]string{}
	d, err := s.Store.Get(r.Context(), model.CollFactSheetTypes, typ)
	if err != nil {
		return out
	}
	fields, _ := d.Data["fields"].([]any)
	for _, f := range fields {
		if m, ok := f.(map[string]any); ok {
			out[str(m["key"])] = str(m["type"])
		}
	}
	return out
}

func (s *Server) importData(w http.ResponseWriter, r *http.Request) {
	var req importRequest
	if !readJSON(w, r, &req, 32<<20) {
		return
	}
	ctx := r.Context()
	actor := principal(r).UserID
	res := importResult{Errors: []string{}}
	known, err := s.typeKeys(ctx)
	if err != nil {
		storeErr(w, err)
		return
	}
	isKnown := func(t string) bool {
		for _, k := range known {
			if k == t {
				return true
			}
		}
		return false
	}
	idMap := map[string]string{} // old id -> new id, for relations in bundles

	put := func(typ string, data map[string]any, oldID string) {
		data, err := cleanData(data)
		if err != nil {
			res.Skipped++
			if len(res.Errors) < 50 {
				res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", typ, err))
			}
			return
		}
		syncLifecycle(typ, data)
		if req.Mode != "create" {
			if existing, err := store.FindOne(ctx, s.Store, typ, "name", str(data["name"])); err == nil {
				merged := existing.Data
				for k, v := range data {
					merged[k] = v
				}
				syncLifecycle(typ, merged)
				if _, err := s.Store.Update(ctx, typ, existing.ID, merged, 0, actor); err == nil {
					s.markFields(ctx, typ, existing.ID, keys(data), "import", "", actor)
					res.Updated++
					if oldID != "" {
						idMap[oldID] = existing.ID
					}
				}
				return
			}
		}
		d, err := s.Store.Create(ctx, typ, "", data, actor)
		if err != nil {
			res.Skipped++
			return
		}
		res.Created++
		s.markFields(ctx, typ, d.ID, keys(data), "import", "", actor)
		if oldID != "" {
			idMap[oldID] = d.ID
		}
	}

	switch req.Format {
	case "csv":
		if !isKnown(req.Type) {
			writeErr(w, http.StatusBadRequest, "choose a fact sheet type for the CSV")
			return
		}
		rows, err := csv.NewReader(strings.NewReader(req.Content)).ReadAll()
		if err != nil {
			writeErr(w, http.StatusBadRequest, "could not read CSV: "+err.Error())
			return
		}
		if len(rows) < 2 {
			writeErr(w, http.StatusBadRequest, "the CSV needs a header row and at least one data row")
			return
		}
		header := rows[0]
		ftypes := s.fieldTypes(r, req.Type)
		for _, row := range rows[1:] {
			data := map[string]any{}
			for i, col := range header {
				col = strings.TrimSpace(col)
				if i >= len(row) || col == "" || col == "id" || col == "updatedAt" || col == "updatedBy" {
					continue
				}
				if v := strings.TrimSpace(row[i]); v != "" {
					data[col] = coerce(v, ftypes[col])
				}
			}
			put(req.Type, data, "")
		}
	case "json":
		trimmed := strings.TrimSpace(req.Content)
		if strings.HasPrefix(trimmed, "[") {
			if !isKnown(req.Type) {
				writeErr(w, http.StatusBadRequest, "choose a fact sheet type for a JSON array")
				return
			}
			var arr []map[string]any
			if err := json.Unmarshal([]byte(trimmed), &arr); err != nil {
				writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
				return
			}
			for _, data := range arr {
				put(req.Type, data, "")
			}
			break
		}
		var b export.Bundle
		if err := json.Unmarshal([]byte(trimmed), &b); err != nil || b.Format != export.BundleFormat {
			writeErr(w, http.StatusBadRequest, "expected a Taisclann export bundle or a JSON array of fact sheets")
			return
		}
		for _, t := range b.Types {
			key := str(t["key"])
			if keyRe.MatchString(key) && key != model.CollRelations && !isKnown(key) {
				if !colourRe.MatchString(str(t["colour"])) {
					t["colour"] = "#6c757d"
				}
				if _, err := s.Store.Create(ctx, model.CollFactSheetTypes, key, t, actor); err == nil {
					known = append(known, key)
				}
			}
		}
		for _, rt := range b.Relations {
			if key := str(rt["key"]); keyRe.MatchString(key) {
				_, _ = s.Store.Create(ctx, model.CollRelationTypes, key, rt, actor)
			}
		}
		for typ, docs := range b.FactSheets {
			if !isKnown(typ) {
				res.Skipped += len(docs)
				continue
			}
			for _, d := range docs {
				put(typ, d.Data, typ+"/"+d.ID)
			}
		}
		for _, e := range b.Edges {
			ft, tt := str(e.Data["fromType"]), str(e.Data["toType"])
			from, okF := idMap[ft+"/"+str(e.Data["from"])]
			to, okT := idMap[tt+"/"+str(e.Data["to"])]
			if !okF || !okT {
				res.Skipped++
				continue
			}
			dup, _, _ := s.Store.List(ctx, model.CollRelations, store.ListOptions{Limit: 1, Filter: map[string]string{
				"from": from, "to": to, "type": str(e.Data["type"])}})
			if len(dup) > 0 {
				continue
			}
			data := map[string]any{"fromType": ft, "from": from, "toType": tt, "to": to,
				"type": str(e.Data["type"]), "description": str(e.Data["description"])}
			if _, err := s.Store.Create(ctx, model.CollRelations, "", data, actor); err == nil {
				res.Relations++
			}
		}
	default:
		writeErr(w, http.StatusBadRequest, "format must be json or csv")
		return
	}
	s.audit(r, "import", req.Type, "", req.Format, nil, map[string]any{
		"created": res.Created, "updated": res.Updated, "relations": res.Relations, "skipped": res.Skipped})
	writeJSON(w, http.StatusOK, res)
}

// transferRoutes are the routes of this component (see modules.go).
func (s *Server) transferRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/export/splunk-assets.csv", need(auth.PermExport, s.splunkAssets))
	mux.HandleFunc("GET /api/export/json", need(auth.PermExport, s.exportJSON))
	mux.HandleFunc("GET /api/export/csv/{type}", need(auth.PermExport, s.exportCSV))
	mux.HandleFunc("GET /api/export/servicenow", need(auth.PermExport, s.exportServiceNow))
	mux.HandleFunc("GET /api/export/graphml", need(auth.PermExport, s.exportGraphML))
	mux.HandleFunc("POST /api/import", need(auth.PermImport, s.importData))
}
