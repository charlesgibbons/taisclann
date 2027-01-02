package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Two-way sync with a CMDB: ServiceNow (a CMDB table) or Jira Service
// Management Assets (an object type).
//
//   - Out: when someone changes a fact sheet of the chosen type, the mapped
//     fields are written to its CI or object (found through an earlier link,
//     the pull below, or its name; created only if asked).
//   - In: every few hours the CIs or objects are read and go through
//     discovery like any other source, so reviewers, auto-approval and
//     source trust decide what reaches the register. Changes that discovery
//     makes are not sent back out, so nothing goes round in circles.
//
// The field map has one line per field, with its direction:
//
//	name <-> name              both ways
//	description -> short_description   Taisclann to the CMDB only
//	owner <- owned_by          the CMDB to Taisclann only
//
// Links between fact sheets and remote records are kept in _cmdb_link.

type cmdbField struct {
	Local, Remote string
	Push, Pull    bool
}

var mapLine = regexp.MustCompile(`^\s*([A-Za-z0-9_.]+)\s*(<->|->|<-)\s*(.+?)\s*$`)

func parseFieldMap(text, fallback string) ([]cmdbField, error) {
	if strings.TrimSpace(text) == "" {
		text = fallback
	}
	var out []cmdbField
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		m := mapLine.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("field map line %d: write it as local <-> remote, local -> remote or local <- remote", i+1)
		}
		out = append(out, cmdbField{Local: m[1], Remote: m[3], Push: m[2] != "<-", Pull: m[2] != "->"})
	}
	if !slices.ContainsFunc(out, func(f cmdbField) bool { return f.Local == "name" }) {
		return nil, errors.New("the field map needs a line for name")
	}
	return out, nil
}

// cmdbRecord is a CI or object as read from the CMDB.
type cmdbRecord struct {
	ID     string
	Values map[string]any // by remote field
}

type cmdbSystem interface {
	label() string
	list(ctx context.Context, fields []cmdbField) ([]cmdbRecord, error)
	find(ctx context.Context, name string) (string, error)
	create(ctx context.Context, values map[string]any) (string, error)
	update(ctx context.Context, id string, values map[string]any) error
	link(id string) string
}

const maxCMDBRecords = 50000

// ---- ServiceNow ---------------------------------------------------------------

type snCMDB struct {
	s *Server
	d store.Doc
	h map[string]string
}

func (c snCMDB) label() string { return "ServiceNow" }

func (c snCMDB) list(ctx context.Context, fields []cmdbField) ([]cmdbRecord, error) {
	names := []string{"sys_id"}
	for _, f := range fields {
		if f.Pull && !slices.Contains(names, f.Remote) {
			names = append(names, f.Remote)
		}
	}
	var out []cmdbRecord
	for offset := 0; offset < maxCMDBRecords; offset += 500 {
		q := url.Values{"sysparm_fields": {strings.Join(names, ",")}, "sysparm_limit": {"500"}, "sysparm_offset": {strconv.Itoa(offset)},
			"sysparm_exclude_reference_link": {"true"}, "sysparm_display_value": {"true"}}
		if f := setting(c.d, "filter"); f != "" {
			q.Set("sysparm_query", f+"^ORDERBYsys_id")
		} else {
			q.Set("sysparm_query", "ORDERBYsys_id")
		}
		var res struct {
			Result []map[string]any `json:"result"`
		}
		if _, err := c.s.post(ctx, http.MethodGet, snURL(c.d, "?"+q.Encode()), c.h, nil, &res); err != nil {
			return nil, err
		}
		for _, r := range res.Result {
			out = append(out, cmdbRecord{ID: str(r["sys_id"]), Values: r})
		}
		if len(res.Result) < 500 {
			break
		}
	}
	return out, nil
}

func (c snCMDB) find(ctx context.Context, name string) (string, error) {
	q := url.Values{"sysparm_query": {"name=" + name}, "sysparm_fields": {"sys_id"}, "sysparm_limit": {"2"}}
	var res struct {
		Result []map[string]any `json:"result"`
	}
	if _, err := c.s.post(ctx, http.MethodGet, snURL(c.d, "?"+q.Encode()), c.h, nil, &res); err != nil {
		return "", err
	}
	if len(res.Result) > 1 {
		return "", fmt.Errorf("more than one CI in %s is called %q: link it by approving it from discovery", setting(c.d, "table"), name)
	}
	if len(res.Result) == 1 {
		return str(res.Result[0]["sys_id"]), nil
	}
	return "", nil
}

func (c snCMDB) create(ctx context.Context, values map[string]any) (string, error) {
	var res struct {
		Result map[string]any `json:"result"`
	}
	if _, err := c.s.post(ctx, http.MethodPost, snURL(c.d, ""), c.h, values, &res); err != nil {
		return "", err
	}
	return str(res.Result["sys_id"]), nil
}

func (c snCMDB) update(ctx context.Context, id string, values map[string]any) error {
	_, err := c.s.post(ctx, http.MethodPatch, snURL(c.d, "/"+url.PathEscape(id)), c.h, values, nil)
	return err
}

func (c snCMDB) link(id string) string {
	return strings.TrimRight(str(c.d.Data["url"]), "/") + "/nav_to.do?uri=" + url.QueryEscape(setting(c.d, "table")+".do?sys_id="+id)
}

// ---- Jira Service Management Assets ------------------------------------------

type assetsCMDB struct {
	s         *Server
	d         store.Doc
	h         map[string]string
	base      string
	cloud     bool
	attrs     map[string]string // attribute name -> id
	labelAttr string
}

// newAssets finds the Assets API for the site: on Atlassian Cloud through the
// workspace ID, on Data Center at /rest/assets/1.0.
func (s *Server) newAssets(ctx context.Context, d store.Doc) (*assetsCMDB, error) {
	h, err := jiraSender{}.headers(d)
	if err != nil {
		return nil, err
	}
	site := strings.TrimRight(str(d.Data["url"]), "/")
	c := &assetsCMDB{s: s, d: d, h: h, cloud: setting(d, "auth") == "cloud"}
	if c.cloud {
		ws := setting(d, "workspaceId")
		if ws == "" {
			var res struct {
				Values []struct {
					WorkspaceID string `json:"workspaceId"`
				} `json:"values"`
			}
			if _, err := s.post(ctx, http.MethodGet, site+"/rest/servicedeskapi/assets/workspace", h, nil, &res); err != nil {
				return nil, fmt.Errorf("finding the Assets workspace: %w", err)
			}
			if len(res.Values) == 0 {
				return nil, errors.New("this site has no Assets workspace")
			}
			ws = res.Values[0].WorkspaceID
		}
		base := s.assetsAPI
		if base == "" {
			base = "https://api.atlassian.com"
		}
		c.base = strings.TrimRight(base, "/") + "/jsm/assets/workspace/" + url.PathEscape(ws) + "/v1"
	} else {
		c.base = site + "/rest/assets/1.0"
	}
	var attrs []struct {
		ID    any    `json:"id"`
		Name  string `json:"name"`
		Label bool   `json:"label"`
	}
	if _, err := s.post(ctx, http.MethodGet, c.base+"/objecttype/"+url.PathEscape(setting(d, "objectTypeId"))+"/attributes", h, nil, &attrs); err != nil {
		return nil, fmt.Errorf("reading the object type's attributes: %w", err)
	}
	c.attrs = map[string]string{}
	for _, a := range attrs {
		id := fmt.Sprint(a.ID)
		c.attrs[strings.ToLower(a.Name)] = id
		if a.Label {
			c.labelAttr = a.Name
		}
	}
	if c.labelAttr == "" {
		c.labelAttr = "Name"
	}
	return c, nil
}

func (c *assetsCMDB) attrID(name string) (string, error) {
	id, ok := c.attrs[strings.ToLower(name)]
	if !ok {
		return "", fmt.Errorf("the object type has no attribute %q", name)
	}
	return id, nil
}

type assetsObject struct {
	ID         any `json:"id"`
	Label      string
	Attributes []struct {
		ObjectTypeAttributeID any `json:"objectTypeAttributeId"`
		Values                []struct {
			Value        any    `json:"value"`
			DisplayValue string `json:"displayValue"`
		} `json:"objectAttributeValues"`
	} `json:"attributes"`
}

func (c *assetsCMDB) query(ctx context.Context, aql string, page int) ([]assetsObject, bool, error) {
	var res struct {
		Values        []assetsObject `json:"values"`
		ObjectEntries []assetsObject `json:"objectEntries"`
		IsLast        *bool          `json:"isLast"`
		PageSize      int            `json:"pageSize"`
	}
	const per = 100
	var err error
	if c.cloud {
		_, err = c.s.post(ctx, http.MethodPost, fmt.Sprintf("%s/object/aql?startAt=%d&maxResults=%d&includeAttributes=true", c.base, page*per, per), c.h,
			map[string]any{"qlQuery": aql}, &res)
	} else {
		q := url.Values{"qlQuery": {aql}, "page": {strconv.Itoa(page + 1)}, "resultPerPage": {strconv.Itoa(per)}, "includeAttributes": {"true"}}
		_, err = c.s.post(ctx, http.MethodGet, c.base+"/aql/objects?"+q.Encode(), c.h, nil, &res)
	}
	if err != nil {
		return nil, true, err
	}
	objs := append(res.Values, res.ObjectEntries...)
	last := len(objs) < per
	if res.IsLast != nil {
		last = *res.IsLast
	}
	return objs, last, nil
}

func (c *assetsCMDB) byID() map[string]string {
	out := map[string]string{}
	for name, id := range c.attrs {
		out[id] = name
	}
	return out
}

func (c *assetsCMDB) list(ctx context.Context, fields []cmdbField) ([]cmdbRecord, error) {
	names := c.byID()
	aql := "objectTypeId = " + setting(c.d, "objectTypeId")
	if f := setting(c.d, "filter"); f != "" {
		aql += " AND (" + f + ")"
	}
	var out []cmdbRecord
	for page := 0; page*100 < maxCMDBRecords; page++ {
		objs, last, err := c.query(ctx, aql, page)
		if err != nil {
			return nil, err
		}
		for _, o := range objs {
			r := cmdbRecord{ID: fmt.Sprint(o.ID), Values: map[string]any{}}
			for _, a := range o.Attributes {
				name := names[fmt.Sprint(a.ObjectTypeAttributeID)]
				if name == "" || len(a.Values) == 0 {
					continue
				}
				v := a.Values[0].DisplayValue
				if v == "" {
					v = fmt.Sprint(a.Values[0].Value)
				}
				r.Values[name] = v
			}
			// Remote field names in the map are matched without case.
			for _, f := range fields {
				if v, ok := r.Values[strings.ToLower(f.Remote)]; ok {
					r.Values[f.Remote] = v
				}
			}
			out = append(out, r)
		}
		if last {
			break
		}
	}
	return out, nil
}

func (c *assetsCMDB) find(ctx context.Context, name string) (string, error) {
	aql := fmt.Sprintf(`objectTypeId = %s AND %q = %q`, setting(c.d, "objectTypeId"), c.labelAttr, name)
	objs, _, err := c.query(ctx, aql, 0)
	if err != nil {
		return "", err
	}
	if len(objs) > 1 {
		return "", fmt.Errorf("more than one object is called %q: link it by approving it from discovery", name)
	}
	if len(objs) == 1 {
		return fmt.Sprint(objs[0].ID), nil
	}
	return "", nil
}

func (c *assetsCMDB) body(values map[string]any) (map[string]any, error) {
	var attrs []map[string]any
	for name, v := range values {
		id, err := c.attrID(name)
		if err != nil {
			return nil, err
		}
		attrs = append(attrs, map[string]any{"objectTypeAttributeId": id, "objectAttributeValues": []map[string]any{{"value": v}}})
	}
	slices.SortFunc(attrs, func(a, b map[string]any) int {
		return strings.Compare(str(a["objectTypeAttributeId"]), str(b["objectTypeAttributeId"]))
	})
	return map[string]any{"objectTypeId": setting(c.d, "objectTypeId"), "attributes": attrs}, nil
}

func (c *assetsCMDB) create(ctx context.Context, values map[string]any) (string, error) {
	b, err := c.body(values)
	if err != nil {
		return "", err
	}
	var res struct {
		ID any `json:"id"`
	}
	if _, err := c.s.post(ctx, http.MethodPost, c.base+"/object/create", c.h, b, &res); err != nil {
		return "", err
	}
	return fmt.Sprint(res.ID), nil
}

func (c *assetsCMDB) update(ctx context.Context, id string, values map[string]any) error {
	b, err := c.body(values)
	if err != nil {
		return err
	}
	_, err = c.s.post(ctx, http.MethodPut, c.base+"/object/"+url.PathEscape(id), c.h, b, nil)
	return err
}

func (c *assetsCMDB) link(id string) string {
	return strings.TrimRight(str(c.d.Data["url"]), "/") + "/jira/servicedesk/assets/object/" + url.PathEscape(id)
}

type assetsSystem struct{ *assetsCMDB }

func (a assetsSystem) label() string { return "Jira Assets" }

// ---- the integration ----------------------------------------------------------

func (s *Server) cmdbFor(ctx context.Context, d store.Doc) (cmdbSystem, []cmdbField, error) {
	switch str(d.Data["kind"]) {
	case "servicenow-cmdb":
		fields, err := parseFieldMap(setting(d, "fieldMap"), "name <-> name\ndescription <-> short_description\nversion <-> version")
		if err != nil {
			return nil, nil, err
		}
		h, err := serviceNowSender{}.headers(ctx, s, d)
		if err != nil {
			return nil, nil, err
		}
		return snCMDB{s: s, d: d, h: h}, fields, nil
	case "jira-assets":
		fields, err := parseFieldMap(setting(d, "fieldMap"), "name <-> Name\ndescription <-> Description")
		if err != nil {
			return nil, nil, err
		}
		c, err := s.newAssets(ctx, d)
		if err != nil {
			return nil, nil, err
		}
		for _, f := range fields {
			if _, err := c.attrID(f.Remote); err != nil {
				return nil, nil, err
			}
		}
		return assetsSystem{c}, fields, nil
	}
	return nil, nil, errors.New("not a CMDB integration")
}

// cmdbSource is the discovery source a CMDB integration's pulls arrive as.
func cmdbSource(d store.Doc) string {
	prefix := map[string]string{"servicenow-cmdb": "servicenow-cmdb-", "jira-assets": "jira-assets-"}[str(d.Data["kind"])]
	id := strings.ToLower(regexp.MustCompile(`[^a-zA-Z0-9]`).ReplaceAllString(d.ID, ""))
	if len(id) > 8 {
		id = id[:8]
	}
	return prefix + id
}

// syncSource is a CMDB integration's discovery source, or empty.
func syncSource(d store.Doc) string {
	if k, _ := kindByName(str(d.Data["kind"])); k.Sync {
		return cmdbSource(d)
	}
	return ""
}

func cmdbLinkID(integration, factSheet string) string {
	h := sha256.Sum256([]byte(integration + "\x00" + factSheet))
	return "cl-" + hex.EncodeToString(h[:12])
}

type cmdbSender struct{}

// send writes a changed fact sheet to the CMDB.
func (cmdbSender) send(ctx context.Context, s *Server, d store.Doc, ev event, payload map[string]any) sendResult {
	if ev.Type == "webhook.test" {
		return sendResult{Skipped: "use Check sign-in: a test event would change the CMDB"}
	}
	if ev.Type != "record.created" && ev.Type != "record.updated" {
		return sendResult{Skipped: "Taisclann does not delete from the CMDB: retire the CI there"}
	}
	rec := m(ev.Data["record"])
	typ, id := str(rec["type"]), str(rec["id"])
	if typ != setting(d, "factSheetType") {
		return sendResult{Skipped: "not a " + setting(d, "factSheetType")}
	}
	sys, fields, err := s.cmdbFor(ctx, d)
	if err != nil {
		return sendResult{Err: err.Error()}
	}
	fs, err := s.Store.Get(ctx, typ, id)
	if err != nil {
		return sendResult{Skipped: "the fact sheet no longer exists"}
	}
	sensitive := s.sensitiveFields(typ)
	changed := strSlice(ev.Data["fields"])
	values := map[string]any{}
	for _, f := range fields {
		if !f.Push || sensitive[f.Local] {
			continue
		}
		if ev.Type == "record.updated" && len(changed) > 0 && !slices.Contains(changed, f.Local) {
			continue
		}
		if v, ok := fs.Data[f.Local]; ok {
			values[f.Remote] = cmdbValue(v)
		} else if ev.Type == "record.updated" {
			values[f.Remote] = ""
		}
	}
	if len(values) == 0 {
		return sendResult{Skipped: "no field it sends changed"}
	}
	remote, isNew, err := s.cmdbRemoteID(ctx, d, sys, fs)
	if err != nil {
		return sendResult{Err: err.Error()}
	}
	if remote == "" {
		if setting(d, "create") != "yes" {
			return sendResult{Skipped: "not in the CMDB (turn on Create CIs to add it)"}
		}
		// A new CI gets every field it sends, not only the changed ones.
		for _, f := range fields {
			if v, ok := fs.Data[f.Local]; ok && f.Push && !sensitive[f.Local] {
				values[f.Remote] = cmdbValue(v)
			}
		}
		remote, err = sys.create(ctx, values)
		if err != nil {
			return sendResult{Err: err.Error()}
		}
		isNew = true
	} else if err := sys.update(ctx, remote, values); err != nil {
		return sendResult{Err: err.Error()}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	link := store.Doc{ID: cmdbLinkID(d.ID, fs.ID), Data: map[string]any{"integration": d.ID, "type": typ, "factSheetId": fs.ID,
		"remoteId": remote, "url": sys.link(remote), "lastPushAt": now}}
	if isNew {
		_, _ = s.Store.Create(ctx, model.CollCMDBLinks, link.ID, link.Data, "system")
	} else {
		_, _ = s.Store.Update(ctx, model.CollCMDBLinks, link.ID, link.Data, 0, "system")
	}
	return sendResult{Code: 200}
}

func cmdbValue(v any) any {
	switch x := v.(type) {
	case string, float64, int, bool:
		return x
	case []any:
		parts := make([]string, 0, len(x))
		for _, p := range x {
			parts = append(parts, fmt.Sprint(p))
		}
		return strings.Join(parts, ", ")
	case nil:
		return ""
	}
	return fmt.Sprint(v)
}

// cmdbRemoteID finds a fact sheet's record in the CMDB: an earlier link, the
// discovered item it was approved from, or a record with its name. isNew
// says whether the link still has to be saved for the first time.
func (s *Server) cmdbRemoteID(ctx context.Context, d store.Doc, sys cmdbSystem, fs store.Doc) (string, bool, error) {
	if l, err := s.Store.Get(ctx, model.CollCMDBLinks, cmdbLinkID(d.ID, fs.ID)); err == nil {
		return str(l.Data["remoteId"]), false, nil
	}
	items, _ := store.ListAll(ctx, s.Store, model.CollDiscovered, store.ListOptions{Filter: map[string]string{"source": cmdbSource(d), "factSheetId": fs.ID}})
	if len(items) > 0 {
		return str(items[0].Data["key"]), true, nil
	}
	id, err := sys.find(ctx, str(fs.Data["name"]))
	return id, true, err
}

func (cmdbSender) test(ctx context.Context, s *Server, d store.Doc) (string, error) {
	sys, fields, err := s.cmdbFor(ctx, d)
	if err != nil {
		return "", err
	}
	if _, err := sys.find(ctx, "taisclann-sign-in-check"); err != nil {
		return "", err
	}
	out, in := 0, 0
	for _, f := range fields {
		if f.Push {
			out++
		}
		if f.Pull {
			in++
		}
	}
	return fmt.Sprintf("Signed in to %s. %d fields go out, %d come in.", sys.label(), out, in), nil
}

// PullCMDB reads a CMDB integration's records into discovery.
func (s *Server) PullCMDB(ctx context.Context, d store.Doc) (ingestResult, error) {
	sys, fields, err := s.cmdbFor(ctx, d)
	if err != nil {
		return ingestResult{}, err
	}
	recs, err := sys.list(ctx, fields)
	if err != nil {
		return ingestResult{}, err
	}
	typ := setting(d, "factSheetType")
	req := ingestRequest{Complete: true, Types: []string{typ},
		SourceName: fmt.Sprintf("%s (%s, two-way sync)", sys.label(), str(d.Data["name"]))}
	for _, r := range recs {
		data := map[string]any{}
		for _, f := range fields {
			if v, ok := r.Values[f.Remote]; ok && f.Pull && fmt.Sprint(v) != "" {
				data[f.Local] = v
			}
		}
		if str(data["name"]) == "" {
			continue
		}
		req.Items = append(req.Items, ingestItem{Type: typ, Key: r.ID, Data: data,
			Match: []ingestMatch{{Field: "name", Value: str(data["name"])}}})
	}
	var total ingestResult
	for start := 0; start < len(req.Items) || start == 0; start += maxIngestItems {
		batch := req
		end := min(start+maxIngestItems, len(req.Items))
		batch.Items = req.Items[start:end]
		batch.Complete = end == len(req.Items)
		if start > 0 {
			batch.RunID = total.RunID
		}
		res, _, err := s.ingestBatch(ctx, cmdbSource(d), batch)
		if err != nil {
			return total, err
		}
		total.RunID = res.RunID
		total.Received += res.Received
		total.New += res.New
		total.Updated += res.Updated
		total.Unchanged += res.Unchanged
		total.Conflicts += res.Conflicts
		total.Missing += res.Missing
		if end >= len(req.Items) {
			break
		}
	}
	return total, nil
}

func (s *Server) notePull(ctx context.Context, d store.Doc, res ingestResult, err error) {
	d, gerr := s.Store.Get(ctx, model.CollWebhooks, d.ID)
	if gerr != nil {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	d.Data["lastPullAt"] = now
	if err != nil {
		d.Data["lastPull"] = map[string]any{"at": now, "ok": false, "error": truncate(err.Error(), 500)}
	} else {
		d.Data["lastPull"] = map[string]any{"at": now, "ok": true, "received": res.Received, "new": res.New, "updated": res.Updated,
			"conflicts": res.Conflicts, "missing": res.Missing, "source": cmdbSource(d)}
	}
	_, _ = s.Store.Update(ctx, model.CollWebhooks, d.ID, d.Data, 0, "system")
}

// SyncCMDB pulls each CMDB integration that is due.
func (s *Server) SyncCMDB(ctx context.Context) {
	hooks, err := store.ListAll(ctx, s.Store, model.CollWebhooks, store.ListOptions{})
	if err != nil {
		return
	}
	for _, d := range hooks {
		k, _ := kindByName(str(d.Data["kind"]))
		if !k.Sync || d.Data["enabled"] == false {
			continue
		}
		every, _ := strconv.Atoi(setting(d, "pullEveryHours"))
		if every <= 0 {
			continue
		}
		last, _ := time.Parse(time.RFC3339, str(d.Data["lastPullAt"]))
		if time.Since(last) < time.Duration(every)*time.Hour {
			continue
		}
		res, err := s.PullCMDB(ctx, d)
		if err != nil {
			slog.Warn("pulling from a CMDB", "integration", d.Data["name"], "err", err)
		}
		s.notePull(ctx, d, res, err)
	}
}

// pullNow runs a CMDB integration's pull at once.
func (s *Server) pullNow(w http.ResponseWriter, r *http.Request) {
	d, err := s.Store.Get(r.Context(), model.CollWebhooks, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	if k, _ := kindByName(str(d.Data["kind"])); !k.Sync {
		writeErr(w, http.StatusBadRequest, "only CMDB integrations pull")
		return
	}
	res, err := s.PullCMDB(r.Context(), d)
	s.notePull(r.Context(), d, res, err)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	s.audit(r, "cmdb_pull", model.CollWebhooks, d.ID, str(d.Data["name"]), nil, map[string]any{"received": res.Received, "new": res.New, "updated": res.Updated})
	writeJSON(w, http.StatusOK, map[string]any{"source": cmdbSource(d), "received": res.Received, "new": res.New, "updated": res.Updated,
		"unchanged": res.Unchanged, "conflicts": res.Conflicts, "missing": res.Missing})
}
