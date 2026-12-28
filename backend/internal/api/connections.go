package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
	_ "github.com/charlesgibbons/taisclann/backend/internal/adapters" // registers the built-in adapters
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/seal"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Connections.
//
// A connection is one configured source: an adapter, its settings, sealed
// secrets, where it runs, its schedule and its review settings. It is stored
// in the same document as the source's review settings (_ingest_source), so
// every source, however it was set up, appears in one list. It runs:
//
//	agent   on a collector agent, which fetches its settings from Taisclann
//	server  in Taisclann itself (uploaded files only)
//	manual  on a collector configured with files or environment variables;
//	        Taisclann shows its runs but cannot change its settings

const (
	maxRunsKept     = 50
	maxSampleItems  = 50
	maxConfigBytes  = 24 << 20
	testRunTimeout  = 2 * time.Minute
	minScheduleTime = 15 * time.Minute
)

// Environment rules

type envRule struct {
	Field       string `json:"field"`
	Op          string `json:"op"` // equals, prefix, suffix, contains, regex
	Value       string `json:"value"`
	Environment string `json:"environment"` // environment fact sheet ID
}

type envSettings struct {
	Mode        string    `json:"mode"`        // none, fixed, rules
	Environment string    `json:"environment"` // fixed, and the fallback for rules
	Rules       []envRule `json:"rules"`
	UseNaming   bool      `json:"useNaming"` // match environment codes in names
}

type envResolver struct {
	cfg       envSettings
	envs      map[string]store.Doc // by ID
	byCode    map[string]string    // lower-case code -> ID
	hasField  map[string]bool
	regexps   []*regexp.Regexp
	s         *Server
	ctx       context.Context
	checkedTy map[string]bool
}

func (s *Server) newEnvResolver(ctx context.Context, src store.Doc) *envResolver {
	r := &envResolver{envs: map[string]store.Doc{}, byCode: map[string]string{}, hasField: map[string]bool{}, checkedTy: map[string]bool{}, s: s, ctx: ctx}
	_ = remarshal(src.Data["environmentRule"], &r.cfg)
	if r.cfg.Mode == "" || r.cfg.Mode == "none" {
		return r
	}
	envs, _ := store.ListAll(ctx, s.Store, "environment", store.ListOptions{})
	for _, e := range envs {
		r.envs[e.ID] = e
		if c := strings.ToLower(str(e.Data["code"])); c != "" {
			r.byCode[c] = e.ID
		}
	}
	for _, rule := range r.cfg.Rules {
		var re *regexp.Regexp
		if rule.Op == "regex" {
			re, _ = regexp.Compile("(?i)" + rule.Value)
		}
		r.regexps = append(r.regexps, re)
	}
	return r
}

func (r *envResolver) typeHasField(typ string) bool {
	if !r.checkedTy[typ] {
		r.checkedTy[typ] = true
		if d, err := r.s.Store.Get(r.ctx, model.CollFactSheetTypes, typ); err == nil {
			fields, _ := d.Data["fields"].([]any)
			for _, f := range fields {
				if m, _ := f.(map[string]any); str(m["key"]) == "environment" {
					r.hasField[typ] = true
				}
			}
		}
	}
	return r.hasField[typ]
}

var nameTokens = regexp.MustCompile(`[-_.\s/]+`)

// resolve works out an item's environment: rules first, then naming codes,
// then the fixed fallback.
func (r *envResolver) resolve(typ string, data map[string]any) (string, string, bool) {
	if r.cfg.Mode == "" || r.cfg.Mode == "none" {
		return "", "", false
	}
	name := func(id string) (string, string, bool) {
		e, ok := r.envs[id]
		if !ok {
			return "", "", false
		}
		return id, str(e.Data["name"]), true
	}
	if r.cfg.Mode == "rules" {
		for i, rule := range r.cfg.Rules {
			v := strings.ToLower(adapter.ToString(adapter.LookupPath(data, rule.Field)))
			want := strings.ToLower(rule.Value)
			hit := false
			switch rule.Op {
			case "equals":
				hit = v == want
			case "prefix":
				hit = strings.HasPrefix(v, want)
			case "suffix":
				hit = strings.HasSuffix(v, want)
			case "contains":
				hit = want != "" && strings.Contains(v, want)
			case "regex":
				hit = r.regexps[i] != nil && r.regexps[i].MatchString(v)
			}
			if hit && v != "" {
				if id, n, ok := name(rule.Environment); ok {
					return id, n, true
				}
			}
		}
	}
	if r.cfg.UseNaming {
		for _, tok := range nameTokens.Split(strings.ToLower(str(data["name"])), -1) {
			if id, ok := r.byCode[tok]; ok {
				return name(id)
			}
		}
	}
	if r.cfg.Environment != "" {
		return name(r.cfg.Environment)
	}
	return "", "", false
}

func (r *envResolver) annotate(rec map[string]any, id, name string, known bool) {
	if r.cfg.Mode == "" || r.cfg.Mode == "none" {
		delete(rec, "environmentId")
		delete(rec, "environmentName")
		delete(rec, "environmentUnknown")
		return
	}
	if known {
		rec["environmentId"], rec["environmentName"] = id, name
		delete(rec, "environmentUnknown")
		return
	}
	delete(rec, "environmentId")
	delete(rec, "environmentName")
	rec["environmentUnknown"] = true
}

// Runs

func runID(source, run string) string { return recordID(source, "\x00run", run) }

// runStamp is a fixed-width UTC time, so runs started in the same second
// still sort in order.
func runStamp() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000000Z") }

func (s *Server) recordRunBatch(ctx context.Context, source, run string, res ingestResult, byType map[string]int, complete bool, warnings []string) {
	id := runID(source, run)
	now := time.Now().UTC().Format(time.RFC3339)
	d, err := s.Store.Get(ctx, model.CollRuns, id)
	if errors.Is(err, store.ErrNotFound) {
		d = store.Doc{ID: id, Data: map[string]any{"source": source, "runId": run, "status": "running", "startedAt": runStamp(), "counts": map[string]any{}}}
		err = nil
		defer s.pruneRuns(ctx, source)
	}
	if err != nil {
		return
	}
	counts, _ := d.Data["counts"].(map[string]any)
	if counts == nil {
		counts = map[string]any{}
	}
	add := func(k string, n int) { v, _ := counts[k].(float64); counts[k] = v + float64(n) }
	add("received", res.Received)
	add("new", res.New)
	add("updated", res.Updated)
	add("unchanged", res.Unchanged)
	add("conflicts", res.Conflicts)
	add("rejected", res.Rejected)
	add("relations", res.Relations)
	add("missing", res.Missing)
	add("autoLinked", res.AutoLinked)
	d.Data["counts"] = counts
	types, _ := d.Data["itemsByType"].(map[string]any)
	if types == nil {
		types = map[string]any{}
	}
	for t, n := range byType {
		v, _ := types[t].(float64)
		types[t] = v + float64(n)
	}
	d.Data["itemsByType"] = types
	errs := toAnySlice(d.Data["errors"])
	for _, e := range res.Errors {
		if len(errs) < 50 {
			errs = append(errs, e)
		}
	}
	d.Data["errors"] = errs
	if len(warnings) > 0 {
		d.Data["warnings"] = append(toAnySlice(d.Data["warnings"]), toAnySlice(warnings)...)
		d.Data["suspect"] = true
	}
	if complete {
		d.Data["completeAt"] = now
		if str(d.Data["status"]) == "running" {
			d.Data["status"] = "ok"
			if d.Data["suspect"] == true {
				d.Data["status"] = "suspect"
			}
			d.Data["finishedAt"] = now
		}
	}
	if d.Version == 0 {
		_, _ = s.Store.Create(ctx, model.CollRuns, id, d.Data, "discovery:"+source)
	} else {
		_, _ = s.Store.Update(ctx, model.CollRuns, id, d.Data, 0, "discovery:"+source)
	}
	if complete {
		s.setSourceStatus(ctx, source, str(d.Data["status"]), "")
	}
}

func (s *Server) pruneRuns(ctx context.Context, source string) {
	runs, err := store.ListAll(ctx, s.Store, model.CollRuns, store.ListOptions{Filter: map[string]string{"source": source}, Sort: "-startedAt"})
	if err != nil || len(runs) <= maxRunsKept {
		return
	}
	for _, r := range runs[maxRunsKept:] {
		_ = s.Store.Delete(ctx, model.CollRuns, r.ID)
	}
}

func (s *Server) setSourceStatus(ctx context.Context, source, status, errMsg string) {
	src, err := s.Store.Get(ctx, model.CollSources, source)
	if err != nil {
		return
	}
	src.Data["lastRunStatus"] = status
	if errMsg != "" {
		src.Data["lastError"] = errMsg
	} else {
		delete(src.Data, "lastError")
	}
	_, _ = s.Store.Update(ctx, model.CollSources, source, src.Data, 0, "discovery:"+source)
}

// finishRun records the end of a run reported by a collector or the server.
type runReport struct {
	Source         string         `json:"source"`
	RunID          string         `json:"runId"`
	Status         string         `json:"status"` // ok, failed
	Error          string         `json:"error"`
	DurationMs     int64          `json:"durationMs"`
	Items          int            `json:"items"`
	ItemsByType    map[string]int `json:"itemsByType"`
	Adapter        string         `json:"adapter"`
	AdapterVersion string         `json:"adapterVersion"`
	Warnings       []string       `json:"warnings"`
	Trigger        string         `json:"trigger"` // schedule, manual, first
	RequestedAt    string         `json:"requestedAt"`
}

func (s *Server) finishRun(ctx context.Context, rep runReport, collectorID string) {
	if rep.RunID == "" {
		rep.RunID = time.Now().UTC().Format("20060102T150405Z") + "-failed"
	}
	id := runID(rep.Source, rep.RunID)
	now := time.Now().UTC().Format(time.RFC3339)
	d, err := s.Store.Get(ctx, model.CollRuns, id)
	if errors.Is(err, store.ErrNotFound) {
		d = store.Doc{ID: id, Data: map[string]any{"source": rep.Source, "runId": rep.RunID, "startedAt": runStamp(), "counts": map[string]any{}}}
		defer s.pruneRuns(ctx, rep.Source)
	} else if err != nil {
		return
	}
	status := rep.Status
	if status != "failed" {
		status = "ok"
		if d.Data["suspect"] == true {
			status = "suspect"
		}
	}
	d.Data["status"] = status
	d.Data["finishedAt"] = now
	d.Data["durationMs"] = rep.DurationMs
	d.Data["trigger"] = rep.Trigger
	d.Data["adapter"] = rep.Adapter
	d.Data["adapterVersion"] = rep.AdapterVersion
	if collectorID != "" {
		d.Data["collectorId"] = collectorID
	}
	if rep.Error != "" {
		d.Data["error"] = truncate(rep.Error, 2000)
	}
	if len(rep.Warnings) > 0 {
		d.Data["warnings"] = append(toAnySlice(d.Data["warnings"]), toAnySlice(rep.Warnings)...)
	}
	if rep.ItemsByType != nil && d.Data["itemsByType"] == nil {
		d.Data["itemsByType"] = toAnyMap(rep.ItemsByType)
	}
	if d.Version == 0 {
		_, _ = s.Store.Create(ctx, model.CollRuns, id, d.Data, "discovery:"+rep.Source)
	} else {
		_, _ = s.Store.Update(ctx, model.CollRuns, id, d.Data, 0, "discovery:"+rep.Source)
	}
	if src, err := s.Store.Get(ctx, model.CollSources, rep.Source); err == nil {
		src.Data["lastRunStatus"] = status
		src.Data["lastFinishedAt"] = now
		if status == "failed" {
			src.Data["lastError"] = truncate(rep.Error, 2000)
			src.Data["lastRunAt"] = now
		} else {
			delete(src.Data, "lastError")
		}
		// Clear the request this run answered, but not a newer one.
		if req := str(src.Data["runRequestedAt"]); req != "" && (rep.RequestedAt == req || (rep.RequestedAt == "" && collectorID == "" && (rep.Trigger == "manual" || rep.Trigger == "first"))) {
			delete(src.Data, "runRequestedAt")
		}
		_, _ = s.Store.Update(ctx, model.CollSources, rep.Source, src.Data, 0, "discovery:"+rep.Source)
	}
}

// Views

func managedOf(d store.Doc) string {
	if m := str(d.Data["managed"]); m != "" {
		return m
	}
	return "manual"
}

func (s *Server) connectionView(ctx context.Context, d store.Doc, full bool) map[string]any {
	v := map[string]any{"name": d.ID, "version": d.Version, "managed": managedOf(d)}
	for _, k := range []string{"displayName", "adapter", "collectorId", "schedule", "enabled", "lastRunAt", "lastRunId", "lastResult",
		"lastRunStatus", "lastError", "lastFinishedAt", "runRequestedAt", "createdAt", "environmentRule", "autoApprove",
		"authoritativeFields", "lastChecks", "lastChecksAt"} {
		if x, ok := d.Data[k]; ok {
			v[k] = x
		}
	}
	if _, ok := v["enabled"]; !ok {
		v["enabled"] = true
	}
	if a, ok := adapter.Get(str(d.Data["adapter"])); ok {
		m := a.Manifest()
		v["adapterTitle"] = m.Title
		if full {
			// Settings, without secrets: only which secrets are set.
			cfg, _ := d.Data["config"].(map[string]any)
			shown := map[string]any{}
			for k, x := range cfg {
				if k == "content" {
					shown["content"] = nil
					shown["contentBytes"] = len(adapter.ToString(x))
					continue
				}
				shown[k] = x
			}
			v["config"] = shown
			secrets, _ := d.Data["secrets"].(map[string]any)
			set := []string{}
			for k := range secrets {
				set = append(set, k)
			}
			sort.Strings(set)
			v["secretsSet"] = set
		}
	}
	if c := str(d.Data["collectorId"]); c != "" {
		if cd, err := s.Store.Get(ctx, model.CollCollectors, c); err == nil {
			v["collectorName"] = cd.Data["name"]
			v["collectorStatus"] = collectorStatus(cd, time.Now().UTC())
		}
	}
	counts := map[string]int{}
	recs, _ := store.ListAll(ctx, s.Store, model.CollDiscovered, store.ListOptions{Filter: map[string]string{"source": d.ID}})
	for _, r := range recs {
		counts[str(r.Data["status"])]++
		if str(r.Data["missingSince"]) != "" {
			counts["missing"]++
		}
	}
	v["records"] = counts
	return v
}

func (s *Server) listAdapters(w http.ResponseWriter, r *http.Request) {
	ms := adapter.Manifests()
	conns, _ := store.ListAll(r.Context(), s.Store, model.CollSources, store.ListOptions{})
	count := map[string]int{}
	errs := map[string]int{}
	for _, c := range conns {
		a := str(c.Data["adapter"])
		if a == "" {
			a = c.ID // older, manually configured collectors are named after their adapter
		}
		count[a]++
		if str(c.Data["lastRunStatus"]) == "failed" {
			errs[a]++
		}
	}
	out := make([]map[string]any, 0, len(ms))
	for _, m := range ms {
		var mm map[string]any
		_ = remarshal(m, &mm)
		mm["connections"] = count[m.Name]
		mm["failing"] = errs[m.Name]
		out = append(out, mm)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) listConnections(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	docs, err := store.ListAll(ctx, s.Store, model.CollSources, store.ListOptions{Sort: "name"})
	if err != nil {
		storeErr(w, err)
		return
	}
	out := []map[string]any{}
	want := r.URL.Query().Get("adapter")
	for _, d := range docs {
		v := s.connectionView(ctx, d, false)
		if want != "" && str(v["adapter"]) != want && !(str(v["adapter"]) == "" && d.ID == want) {
			continue
		}
		out = append(out, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

func (s *Server) getConnection(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, err := s.Store.Get(ctx, model.CollSources, r.PathValue("name"))
	if err != nil {
		storeErr(w, err)
		return
	}
	v := s.connectionView(ctx, d, true)
	runs, _, _ := s.Store.List(ctx, model.CollRuns, store.ListOptions{Filter: map[string]string{"source": d.ID}, Sort: "-startedAt", Limit: 30})
	rv := []map[string]any{}
	for _, run := range runs {
		m := map[string]any{"id": run.ID}
		for k, x := range run.Data {
			m[k] = x
		}
		rv = append(rv, m)
	}
	v["runs"] = rv
	if a, ok := adapter.Get(str(d.Data["adapter"])); ok {
		v["manifest"] = a.Manifest()
	}
	writeJSON(w, http.StatusOK, v)
}

// connectionInput is what the wizard sends.
type connectionInput struct {
	Name                string                    `json:"name"`
	DisplayName         *string                   `json:"displayName"`
	Adapter             string                    `json:"adapter"`
	Managed             string                    `json:"managed"` // agent | server
	CollectorID         *string                   `json:"collectorId"`
	Config              map[string]any            `json:"config"`
	Secrets             map[string]*seal.Envelope `json:"secrets"` // null removes a secret; absent keeps it
	Schedule            *string                   `json:"schedule"`
	Enabled             *bool                     `json:"enabled"`
	EnvironmentRule     *envSettings              `json:"environmentRule"`
	AutoApprove         map[string]string         `json:"autoApprove"`
	AuthoritativeFields map[string][]string       `json:"authoritativeFields"`
	Run                 bool                      `json:"run"` // start a run after saving
	KeepContent         bool                      `json:"keepContent"`
}

func secretContext(conn, field string) string { return "conn:" + conn + "/" + field }

// cleanConfig keeps only the adapter's non-secret settings.
func cleanConfig(m adapter.Manifest, in map[string]any) (map[string]any, error) {
	out := map[string]any{}
	for _, f := range m.Fields {
		if f.Secret() {
			continue
		}
		if v, ok := in[f.Key]; ok && v != nil {
			out[f.Key] = v
		}
	}
	b, _ := json.Marshal(out)
	if len(b) > maxConfigBytes {
		return nil, fmt.Errorf("settings are larger than %d MB", maxConfigBytes>>20)
	}
	return out, nil
}

func validSchedule(sched string) error {
	if sched == "" {
		return nil
	}
	d, err := time.ParseDuration(sched)
	if err != nil {
		return errors.New("schedule must be a duration such as 24h, 6h or 168h, or blank for manual runs only")
	}
	if d < minScheduleTime {
		return errors.New("schedule must be at least 15m")
	}
	return nil
}

func (s *Server) checkSecrets(ctx context.Context, collectorID string, secrets map[string]*seal.Envelope, m adapter.Manifest) error {
	if len(secrets) == 0 {
		return nil
	}
	allowed := m.SecretFields()
	c, err := s.Store.Get(ctx, model.CollCollectors, collectorID)
	if err != nil {
		return errors.New("choose the collector before entering secrets: they are sealed to it")
	}
	pub, err := seal.DecodePublic(str(c.Data["sealingKey"]))
	if err != nil {
		return errors.New("the collector has not joined yet")
	}
	kid := seal.Fingerprint(pub.Bytes())
	for k, e := range secrets {
		if !slices.Contains(allowed, k) {
			return fmt.Errorf("%s is not a secret setting of this adapter", k)
		}
		if e == nil {
			continue
		}
		if !e.Valid() {
			return fmt.Errorf("the sealed value for %s is not valid", k)
		}
		if e.KID != kid {
			return fmt.Errorf("the value for %s was sealed to another collector: enter it again", k)
		}
	}
	return nil
}

func (s *Server) saveConnection(w http.ResponseWriter, r *http.Request) {
	var in connectionInput
	if !readJSON(w, r, &in, maxConfigBytes+(1<<20)) {
		return
	}
	ctx := r.Context()
	name := r.PathValue("name")
	creating := name == ""
	if creating {
		name = strings.TrimSpace(in.Name)
	}
	if !sourceRe.MatchString(name) {
		writeErr(w, http.StatusBadRequest, "connection names are 2-41 lowercase letters, digits, - or _, starting with a letter")
		return
	}
	d, err := s.Store.Get(ctx, model.CollSources, name)
	switch {
	case creating && err == nil:
		writeErr(w, http.StatusConflict, "a connection or source called "+name+" already exists")
		return
	case creating:
		d = store.Doc{ID: name, Data: map[string]any{"name": name, "autoApprove": map[string]any{}, "authoritativeFields": map[string]any{},
			"createdAt": time.Now().UTC().Format(time.RFC3339), "enabled": true}}
	case err != nil:
		storeErr(w, err)
		return
	}
	if !creating && managedOf(d) == "manual" && (in.Config != nil || in.Secrets != nil || in.Adapter != "") {
		writeErr(w, http.StatusConflict, "this connection is managed in a collector's configuration file: change it there")
		return
	}
	adapterName := in.Adapter
	if adapterName == "" {
		adapterName = str(d.Data["adapter"])
	}
	a, ok := adapter.Get(adapterName)
	if !ok && (creating || in.Config != nil) {
		writeErr(w, http.StatusBadRequest, "unknown adapter "+adapterName)
		return
	}
	if ok {
		m := a.Manifest()
		d.Data["adapter"] = m.Name
		managed := in.Managed
		if managed == "" {
			managed = str(d.Data["managed"])
		}
		if managed == "" {
			managed = "agent"
		}
		if managed != "agent" && managed != "server" {
			writeErr(w, http.StatusBadRequest, "managed must be agent or server")
			return
		}
		if managed == "server" && m.Runs != "either" {
			writeErr(w, http.StatusBadRequest, m.Title+" must run on a collector")
			return
		}
		d.Data["managed"] = managed
		if in.CollectorID != nil {
			if *in.CollectorID != "" {
				if _, err := s.Store.Get(ctx, model.CollCollectors, *in.CollectorID); err != nil {
					writeErr(w, http.StatusBadRequest, "unknown collector")
					return
				}
			}
			if prev := str(d.Data["collectorId"]); prev != "" && prev != *in.CollectorID {
				// Secrets were sealed to the old collector.
				delete(d.Data, "secrets")
				s.agents.signal(prev)
			}
			d.Data["collectorId"] = *in.CollectorID
		}
		if managed == "agent" && str(d.Data["collectorId"]) == "" {
			writeErr(w, http.StatusBadRequest, "choose the collector that will run this connection")
			return
		}
		if managed == "server" {
			delete(d.Data, "collectorId")
		}
		if in.Config != nil {
			old, _ := d.Data["config"].(map[string]any)
			if in.KeepContent && old != nil {
				if c, ok := old["content"]; ok && in.Config["content"] == nil {
					in.Config["content"] = c
				}
			}
			cfg, err := cleanConfig(m, in.Config)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			d.Data["config"] = cfg
		}
		if in.Secrets != nil {
			if err := s.checkSecrets(ctx, str(d.Data["collectorId"]), in.Secrets, m); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			cur, _ := d.Data["secrets"].(map[string]any)
			if cur == nil {
				cur = map[string]any{}
			}
			for k, e := range in.Secrets {
				if e == nil {
					delete(cur, k)
				} else {
					cur[k] = toAnyMap(e)
				}
			}
			d.Data["secrets"] = cur
		}
		// Required settings must be present (secrets only for agent connections).
		cfgVals, _ := d.Data["config"].(map[string]any)
		probe := adapter.Config{Values: cloneMap(cfgVals), Secrets: map[string]string{}}
		secrets, _ := d.Data["secrets"].(map[string]any)
		for k := range secrets {
			probe.Secrets[k] = "set"
		}
		if err := adapter.Validate(m, &probe); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if in.DisplayName != nil {
		d.Data["displayName"] = truncate(*in.DisplayName, 120)
	}
	if in.Schedule != nil {
		if err := validSchedule(*in.Schedule); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		d.Data["schedule"] = *in.Schedule
	}
	if in.Enabled != nil {
		d.Data["enabled"] = *in.Enabled
	}
	if in.EnvironmentRule != nil {
		e := *in.EnvironmentRule
		if !slices.Contains([]string{"", "none", "fixed", "rules"}, e.Mode) {
			writeErr(w, http.StatusBadRequest, "environment rule mode must be none, fixed or rules")
			return
		}
		for _, rule := range e.Rules {
			if !slices.Contains([]string{"equals", "prefix", "suffix", "contains", "regex"}, rule.Op) || rule.Field == "" {
				writeErr(w, http.StatusBadRequest, "each environment rule needs a field and an operator (equals, prefix, suffix, contains, regex)")
				return
			}
			if rule.Op == "regex" {
				if _, err := regexp.Compile(rule.Value); err != nil {
					writeErr(w, http.StatusBadRequest, "bad regular expression: "+err.Error())
					return
				}
			}
		}
		d.Data["environmentRule"] = toAnyMap(e)
	}
	if in.AutoApprove != nil {
		m := map[string]any{}
		for t, v := range in.AutoApprove {
			if v != "never" && v != "matched" && v != "all" {
				writeErr(w, http.StatusBadRequest, "auto-approve must be never, matched or all")
				return
			}
			m[t] = v
		}
		d.Data["autoApprove"] = m
	}
	if in.AuthoritativeFields != nil {
		d.Data["authoritativeFields"] = toAnyMap(in.AuthoritativeFields)
	}
	rev, _ := d.Data["revision"].(float64)
	d.Data["revision"] = rev + 1
	// A run asked for with the save goes in the same write, so the collector
	// never sees the connection without it (it would start the first
	// scheduled run as well, and run it twice).
	agentRun := in.Run && managedOf(d) == "agent"
	if agentRun {
		d.Data["runRequestedAt"] = time.Now().UTC().Format(time.RFC3339Nano)
		d.Data["runTrigger"] = "first"
	}
	actor := principal(r).UserID
	if creating {
		d, err = s.Store.Create(ctx, model.CollSources, name, d.Data, actor)
	} else {
		d, err = s.Store.Update(ctx, model.CollSources, name, d.Data, 0, actor)
	}
	if err != nil {
		storeErr(w, err)
		return
	}
	action := "connection.update"
	if creating {
		action = "connection.create"
		// Keep the checks from the wizard's test as the first access checks.
		if tests, err := store.ListAll(ctx, s.Store, model.CollConnTests, store.ListOptions{Filter: map[string]string{"connection": name, "status": "done"}, Sort: "-finishedAt"}); err == nil && len(tests) > 0 {
			d.Data["lastChecks"] = tests[0].Data["checks"]
			d.Data["lastChecksAt"] = tests[0].Data["finishedAt"]
			d, _ = s.Store.Update(ctx, model.CollSources, name, d.Data, 0, actor)
		}
	}
	keysChanged := []string{}
	for k := range in.Config {
		keysChanged = append(keysChanged, k)
	}
	for k := range in.Secrets {
		keysChanged = append(keysChanged, k)
	}
	sort.Strings(keysChanged)
	s.audit(r, action, model.CollSources, name, str(d.Data["displayName"]), keysChanged, map[string]any{"adapter": d.Data["adapter"], "managed": d.Data["managed"]})
	if c := str(d.Data["collectorId"]); c != "" {
		s.agents.signal(c)
	}
	if in.Run && !agentRun {
		s.requestRun(ctx, d, "first")
	}
	writeJSON(w, map[bool]int{true: http.StatusCreated, false: http.StatusOK}[creating], s.connectionView(ctx, d, true))
}

func (s *Server) deleteConnection(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name := r.PathValue("name")
	d, err := s.Store.Get(ctx, model.CollSources, name)
	if err != nil {
		storeErr(w, err)
		return
	}
	// Approved items keep their fact sheets; queued and rejected ones go.
	recs, _ := store.ListAll(ctx, s.Store, model.CollDiscovered, store.ListOptions{Filter: map[string]string{"source": name}})
	kept := 0
	for _, rec := range recs {
		if str(rec.Data["status"]) == "approved" {
			kept++
			continue
		}
		_ = s.Store.Delete(ctx, model.CollDiscovered, rec.ID)
	}
	if kept > 0 {
		// Keep a stub so approved records still name their source.
		d.Data = map[string]any{"name": name, "displayName": d.Data["displayName"], "adapter": d.Data["adapter"], "managed": "manual",
			"enabled": false, "deleted": true, "autoApprove": map[string]any{}, "authoritativeFields": d.Data["authoritativeFields"]}
		_, err = s.Store.Update(ctx, model.CollSources, name, d.Data, 0, principal(r).UserID)
	} else {
		err = s.Store.Delete(ctx, model.CollSources, name)
		runs, _ := store.ListAll(ctx, s.Store, model.CollRuns, store.ListOptions{Filter: map[string]string{"source": name}})
		for _, run := range runs {
			_ = s.Store.Delete(ctx, model.CollRuns, run.ID)
		}
	}
	if err != nil {
		storeErr(w, err)
		return
	}
	if c := str(d.Data["collectorId"]); c != "" {
		s.agents.signal(c)
	}
	s.audit(r, "connection.delete", model.CollSources, name, "", nil, map[string]any{"approvedKept": kept})
	w.WriteHeader(http.StatusNoContent)
}

// requestRun starts a run: in Taisclann for server connections, or by
// telling the collector.
func (s *Server) requestRun(ctx context.Context, d store.Doc, trigger string) {
	switch managedOf(d) {
	case "server":
		go s.runServerConnection(d.ID, trigger)
	case "agent":
		d.Data["runRequestedAt"] = time.Now().UTC().Format(time.RFC3339Nano)
		d.Data["runTrigger"] = trigger
		_, _ = s.Store.Update(ctx, model.CollSources, d.ID, d.Data, 0, "system")
		s.agents.signal(str(d.Data["collectorId"]))
	}
}

func (s *Server) runConnectionNow(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	d, err := s.Store.Get(ctx, model.CollSources, r.PathValue("name"))
	if err != nil {
		storeErr(w, err)
		return
	}
	if managedOf(d) == "manual" {
		writeErr(w, http.StatusConflict, "this connection runs on its own schedule from a configuration file")
		return
	}
	s.requestRun(ctx, d, "manual")
	s.audit(r, "connection.run", model.CollSources, d.ID, "", nil, nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"requested": true})
}

// Server-side runs (uploaded files)

var serverRunMu sync.Map // connection name -> *sync.Mutex

func (s *Server) runServerConnection(name, trigger string) {
	muAny, _ := serverRunMu.LoadOrStore(name, &sync.Mutex{})
	mu := muAny.(*sync.Mutex)
	if !mu.TryLock() {
		return // already running
	}
	defer mu.Unlock()
	ctx, cancel := context.WithTimeout(s.bg, 30*time.Minute)
	defer cancel()
	d, err := s.Store.Get(ctx, model.CollSources, name)
	if err != nil {
		return
	}
	a, ok := adapter.Get(str(d.Data["adapter"]))
	if !ok {
		return
	}
	start := time.Now()
	cfgVals, _ := d.Data["config"].(map[string]any)
	cfg := adapter.Config{Values: cloneMap(cfgVals), Secrets: map[string]string{}}
	items, res, err := adapter.Run(ctx, a, cfg, 0)
	run := time.Now().UTC().Format("20060102T150405Z") + "-" + randomB64(4)
	rep := runReport{Source: name, RunID: run, Adapter: a.Manifest().Name, AdapterVersion: a.Manifest().Version, Trigger: trigger, Items: len(items), Warnings: res.Warnings}
	if err == nil {
		err = s.ingestAll(ctx, name, run, items, res.Types)
	}
	if err != nil {
		rep.Status, rep.Error = "failed", err.Error()
		slog.Warn("connection run failed", "connection", name, "err", err)
	}
	rep.DurationMs = time.Since(start).Milliseconds()
	s.finishRun(ctx, rep, "")
}

// ingestAll sends items in batches sharing one run ID, complete on the last.
func (s *Server) ingestAll(ctx context.Context, source, run string, items []adapter.Item, types []string) error {
	const size = 1000
	for start := 0; start == 0 || start < len(items); start += size {
		end := min(start+size, len(items))
		last := end >= len(items)
		req := ingestRequest{RunID: run}
		_ = remarshal(items[start:end], &req.Items)
		if req.Items == nil {
			req.Items = []ingestItem{}
		}
		if last {
			req.Complete, req.Types = true, types
		}
		if _, _, err := s.ingestBatch(ctx, source, req); err != nil {
			return err
		}
		if last {
			break
		}
	}
	return nil
}

// Tests and previews

type testInput struct {
	Adapter     string                    `json:"adapter"`
	Connection  string                    `json:"connection"` // the name the connection has, or will have
	Managed     string                    `json:"managed"`
	CollectorID string                    `json:"collectorId"`
	Config      map[string]any            `json:"config"`
	Secrets     map[string]*seal.Envelope `json:"secrets"` // new values; others come from the saved connection
	KeepContent bool                      `json:"keepContent"`
	EnvRule     *envSettings              `json:"environmentRule"`
}

func (s *Server) createTest(w http.ResponseWriter, r *http.Request) {
	var in testInput
	if !readJSON(w, r, &in, maxConfigBytes+(1<<20)) {
		return
	}
	ctx := r.Context()
	a, ok := adapter.Get(in.Adapter)
	if !ok {
		writeErr(w, http.StatusBadRequest, "unknown adapter")
		return
	}
	m := a.Manifest()
	if !sourceRe.MatchString(in.Connection) {
		writeErr(w, http.StatusBadRequest, "give the connection a name first (lowercase letters, digits, - or _)")
		return
	}
	saved, savedErr := s.Store.Get(ctx, model.CollSources, in.Connection)
	if in.KeepContent && savedErr == nil {
		old, _ := saved.Data["config"].(map[string]any)
		if c, ok := old["content"]; ok && in.Config != nil && in.Config["content"] == nil {
			in.Config["content"] = c
		}
	}
	cfg, err := cleanConfig(m, in.Config)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	doc := map[string]any{"adapter": m.Name, "connection": in.Connection, "config": cfg, "status": "pending",
		"createdAt": time.Now().UTC().Format(time.RFC3339), "createdBy": principal(r).UserID}
	if in.EnvRule != nil {
		doc["environmentRule"] = toAnyMap(in.EnvRule)
	}
	if in.Managed == "server" {
		if m.Runs != "either" {
			writeErr(w, http.StatusBadRequest, m.Title+" must run on a collector")
			return
		}
		doc["managed"] = "server"
		d, err := s.Store.Create(ctx, model.CollConnTests, "", doc, principal(r).UserID)
		if err != nil {
			storeErr(w, err)
			return
		}
		tctx, cancel := context.WithTimeout(ctx, testRunTimeout)
		defer cancel()
		c := adapter.Config{Values: cloneMap(cfg), Secrets: map[string]string{}}
		res := testResult{Checks: a.Check(tctx, c)}
		items, _, err := adapter.Run(tctx, a, c, maxSampleItems)
		if err != nil {
			res.Error = err.Error()
		}
		res.Sample = items
		s.storeTestResult(ctx, d.ID, res)
		s.getTestByID(w, r, d.ID)
		return
	}
	// Agent: secrets are sealed to the collector; unchanged ones come from
	// the saved connection, if it runs on the same collector.
	secrets := map[string]any{}
	if savedErr == nil && str(saved.Data["collectorId"]) == in.CollectorID {
		if cur, ok := saved.Data["secrets"].(map[string]any); ok {
			for k, v := range cur {
				secrets[k] = v
			}
		}
	}
	if err := s.checkSecrets(ctx, in.CollectorID, in.Secrets, m); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	for k, e := range in.Secrets {
		if e == nil {
			delete(secrets, k)
		} else {
			secrets[k] = toAnyMap(e)
		}
	}
	coll, err := s.Store.Get(ctx, model.CollCollectors, in.CollectorID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "choose a collector to run the test")
		return
	}
	if collectorStatus(coll, time.Now().UTC()) != "online" {
		writeErr(w, http.StatusConflict, "the collector "+str(coll.Data["name"])+" is not online: start it, then test again")
		return
	}
	doc["managed"], doc["collectorId"], doc["secrets"] = "agent", in.CollectorID, secrets
	d, err := s.Store.Create(ctx, model.CollConnTests, "", doc, principal(r).UserID)
	if err != nil {
		storeErr(w, err)
		return
	}
	s.agents.signal(in.CollectorID)
	s.pruneTests(ctx)
	s.getTestByID(w, r, d.ID)
}

type testResult struct {
	Checks     []adapter.Check `json:"checks"`
	Sample     []adapter.Item  `json:"sample"`
	Error      string          `json:"error"`
	DurationMs int64           `json:"durationMs"`
}

func (s *Server) storeTestResult(ctx context.Context, id string, res testResult) {
	d, err := s.Store.Get(ctx, model.CollConnTests, id)
	if err != nil {
		return
	}
	if len(res.Sample) > maxSampleItems {
		res.Sample = res.Sample[:maxSampleItems]
	}
	d.Data["status"] = "done"
	d.Data["checks"] = toAnySlice(res.Checks)
	d.Data["sample"] = toAnySlice(res.Sample)
	d.Data["error"] = truncate(res.Error, 2000)
	d.Data["finishedAt"] = time.Now().UTC().Format(time.RFC3339)
	delete(d.Data, "secrets")
	delete(d.Data, "config") // the wizard still has it; do not keep file contents
	_, _ = s.Store.Update(ctx, model.CollConnTests, id, d.Data, 0, "system")
	// Remember the latest checks on the connection, if it exists.
	if src, err := s.Store.Get(ctx, model.CollSources, str(d.Data["connection"])); err == nil && str(src.Data["adapter"]) == str(d.Data["adapter"]) {
		src.Data["lastChecks"] = toAnySlice(res.Checks)
		src.Data["lastChecksAt"] = d.Data["finishedAt"]
		_, _ = s.Store.Update(ctx, model.CollSources, src.ID, src.Data, 0, "system")
	}
}

func (s *Server) pruneTests(ctx context.Context) {
	tests, _ := store.ListAll(ctx, s.Store, model.CollConnTests, store.ListOptions{})
	cutoff := time.Now().Add(-24 * time.Hour)
	for _, t := range tests {
		at, _ := time.Parse(time.RFC3339, str(t.Data["createdAt"]))
		if at.Before(cutoff) {
			_ = s.Store.Delete(ctx, model.CollConnTests, t.ID)
		}
	}
}

func (s *Server) getTest(w http.ResponseWriter, r *http.Request) {
	s.getTestByID(w, r, r.PathValue("id"))
}

func (s *Server) getTestByID(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	d, err := s.Store.Get(ctx, model.CollConnTests, id)
	if err != nil {
		storeErr(w, err)
		return
	}
	v := map[string]any{"id": d.ID}
	for _, k := range []string{"adapter", "connection", "status", "checks", "error", "createdAt", "finishedAt", "managed"} {
		v[k] = d.Data[k]
	}
	created, _ := time.Parse(time.RFC3339, str(d.Data["createdAt"]))
	if str(d.Data["status"]) != "done" && time.Since(created) > testRunTimeout+30*time.Second {
		v["status"] = "timeout"
		v["error"] = "the collector did not report back in time: check that it is running and can reach the source"
	}
	if str(d.Data["status"]) == "done" {
		var items []adapter.Item
		_ = remarshal(d.Data["sample"], &items)
		src := store.Doc{Data: map[string]any{"environmentRule": d.Data["environmentRule"]}}
		v["preview"] = s.previewItems(ctx, src, items)
	}
	writeJSON(w, http.StatusOK, v)
}

// previewTest recomputes a finished test's preview with other environment
// rules, so the wizard can try rules without collecting again.
func (s *Server) previewTest(w http.ResponseWriter, r *http.Request) {
	var b struct {
		EnvironmentRule envSettings `json:"environmentRule"`
	}
	if !readJSON(w, r, &b, 0) {
		return
	}
	ctx := r.Context()
	d, err := s.Store.Get(ctx, model.CollConnTests, r.PathValue("id"))
	if err != nil {
		storeErr(w, err)
		return
	}
	d.Data["environmentRule"] = toAnyMap(b.EnvironmentRule)
	_, _ = s.Store.Update(ctx, model.CollConnTests, d.ID, d.Data, 0, principal(r).UserID)
	s.getTestByID(w, r, d.ID)
}

// previewItems shows what would happen to sample items: the environment
// they would get and whether they would be linked or created.
func (s *Server) previewItems(ctx context.Context, src store.Doc, items []adapter.Item) []map[string]any {
	env := s.newEnvResolver(ctx, src)
	known, _ := s.typeKeys(ctx)
	out := []map[string]any{}
	for _, it := range items {
		row := map[string]any{"type": it.Type, "key": it.Key, "name": it.Data["name"], "data": it.Data, "relations": len(it.Relations)}
		if !slices.Contains(known, it.Type) {
			row["problem"] = "unknown fact sheet type " + it.Type
			out = append(out, row)
			continue
		}
		var match []ingestMatch
		_ = remarshal(it.Match, &match)
		if cand, ok := s.findCandidate(ctx, it.Type, match); ok {
			row["proposal"], row["candidateId"], row["candidateName"] = "link", cand.ID, cand.Data["name"]
		} else {
			row["proposal"] = "create"
		}
		id, name, ok := env.resolve(it.Type, it.Data)
		env.annotate(row, id, name, ok)
		out = append(out, row)
	}
	return out
}

// Collector agent endpoints

type agentConnection struct {
	Name           string         `json:"name"`
	Adapter        string         `json:"adapter"`
	Config         map[string]any `json:"config"`
	Secrets        map[string]any `json:"secrets"`
	Schedule       string         `json:"schedule"`
	Revision       float64        `json:"revision"`
	LastRunAt      string         `json:"lastRunAt"`
	RunRequestedAt string         `json:"runRequestedAt,omitempty"`
	RunTrigger     string         `json:"runTrigger,omitempty"`
}

type agentTest struct {
	ID         string         `json:"id"`
	Adapter    string         `json:"adapter"`
	Connection string         `json:"connection"`
	Config     map[string]any `json:"config"`
	Secrets    map[string]any `json:"secrets"`
}

func (s *Server) agentConfigPayload(ctx context.Context, id string) (map[string]any, string) {
	conns, _ := store.ListAll(ctx, s.Store, model.CollSources, store.ListOptions{Filter: map[string]string{"collectorId": id}, Sort: "name"})
	out := []agentConnection{}
	for _, d := range conns {
		if managedOf(d) != "agent" || d.Data["enabled"] == false || d.Data["deleted"] == true {
			continue
		}
		c := agentConnection{Name: d.ID, Adapter: str(d.Data["adapter"]), Schedule: str(d.Data["schedule"]),
			LastRunAt: str(d.Data["lastRunAt"]), RunRequestedAt: str(d.Data["runRequestedAt"]), RunTrigger: str(d.Data["runTrigger"])}
		c.Config, _ = d.Data["config"].(map[string]any)
		c.Secrets, _ = d.Data["secrets"].(map[string]any)
		c.Revision, _ = d.Data["revision"].(float64)
		out = append(out, c)
	}
	tests, _ := store.ListAll(ctx, s.Store, model.CollConnTests, store.ListOptions{Filter: map[string]string{"collectorId": id, "status": "pending"}})
	ts := []agentTest{}
	for _, t := range tests {
		at := agentTest{ID: t.ID, Adapter: str(t.Data["adapter"]), Connection: str(t.Data["connection"])}
		at.Config, _ = t.Data["config"].(map[string]any)
		at.Secrets, _ = t.Data["secrets"].(map[string]any)
		ts = append(ts, at)
	}
	payload := map[string]any{"connections": out, "tests": ts, "deployments": s.agentDeployments(ctx, id)}
	b, _ := json.Marshal(payload)
	h := sha256.Sum256(b)
	tag := hex.EncodeToString(h[:12])
	payload["tag"] = tag
	return payload, tag
}

// agentConfig returns the collector's connections and pending tests. With
// ?wait=N&tag=T it waits up to N seconds (at most 25) for a change.
func (s *Server) agentConfig(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	ctx := r.Context()
	s.touchCollector(ctx, p.CollectorID, map[string]any{"version": r.Header.Get("X-Collector-Version"), "hostname": r.Header.Get("X-Collector-Host")})
	wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
	wait = min(max(wait, 0), 25)
	known := r.URL.Query().Get("tag")
	deadline := time.After(time.Duration(wait) * time.Second)
	for {
		ch := s.agents.wait(p.CollectorID)
		payload, tag := s.agentConfigPayload(ctx, p.CollectorID)
		if wait == 0 || tag != known {
			// Hand pending tests to the collector once.
			for _, t := range payload["tests"].([]agentTest) {
				if d, err := s.Store.Get(ctx, model.CollConnTests, t.ID); err == nil {
					d.Data["status"] = "running"
					_, _ = s.Store.Update(ctx, model.CollConnTests, t.ID, d.Data, 0, "collector:"+p.CollectorID)
				}
			}
			s.markDeploymentsHanded(ctx, p.CollectorID, payload["deployments"].([]map[string]any))
			writeJSON(w, http.StatusOK, payload)
			return
		}
		select {
		case <-ch:
		case <-deadline:
			writeJSON(w, http.StatusOK, payload)
			return
		case <-ctx.Done():
			return
		}
	}
}

func (s *Server) agentReportRun(w http.ResponseWriter, r *http.Request) {
	var rep runReport
	if !readJSON(w, r, &rep, 1<<20) {
		return
	}
	p := principal(r)
	ctx := r.Context()
	src, err := s.Store.Get(ctx, model.CollSources, rep.Source)
	if err != nil || str(src.Data["collectorId"]) != p.CollectorID {
		writeErr(w, http.StatusForbidden, "this collector does not run the connection "+rep.Source)
		return
	}
	if len(rep.Warnings) > 20 {
		rep.Warnings = rep.Warnings[:20]
	}
	s.finishRun(ctx, rep, p.CollectorID)
	s.touchCollector(ctx, p.CollectorID, nil)
	writeJSON(w, http.StatusOK, map[string]any{"recorded": true})
}

func (s *Server) agentTestResult(w http.ResponseWriter, r *http.Request) {
	var res testResult
	if !readJSON(w, r, &res, 8<<20) {
		return
	}
	p := principal(r)
	ctx := r.Context()
	d, err := s.Store.Get(ctx, model.CollConnTests, r.PathValue("id"))
	if err != nil || str(d.Data["collectorId"]) != p.CollectorID {
		writeErr(w, http.StatusNotFound, "no such test for this collector")
		return
	}
	s.storeTestResult(ctx, d.ID, res)
	writeJSON(w, http.StatusOK, map[string]any{"recorded": true})
}

// connectionsOverdue lists enabled scheduled connections that have missed
// their schedule, for findings.
func scheduleOverdue(d store.Doc, now time.Time) bool {
	if d.Data["enabled"] == false || managedOf(d) == "server" {
		return false
	}
	sched, err := time.ParseDuration(str(d.Data["schedule"]))
	if err != nil || sched <= 0 {
		return false
	}
	last, err := time.Parse(time.RFC3339, str(d.Data["lastRunAt"]))
	if err != nil {
		last, _ = time.Parse(time.RFC3339, str(d.Data["createdAt"]))
	}
	return !last.IsZero() && now.Sub(last) > 2*sched+time.Hour
}

// connectionRoutes are the routes of this component (see modules.go).
func (s *Server) connectionRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/adapters", need(auth.PermReview, s.listAdapters))
	mux.HandleFunc("POST /api/imports/inspect", need(auth.PermReview, s.inspectImport))
	mux.HandleFunc("POST /api/imports/columns", need(auth.PermReview, s.importColumns))
	mux.HandleFunc("POST /api/imports/preview", need(auth.PermReview, s.previewImport))
	mux.HandleFunc("GET /api/connections", need(auth.PermReview, s.listConnections))
	mux.HandleFunc("POST /api/connections", need(auth.PermReview, s.saveConnection))
	mux.HandleFunc("GET /api/connections/{name}", need(auth.PermReview, s.getConnection))
	mux.HandleFunc("PUT /api/connections/{name}", need(auth.PermReview, s.saveConnection))
	mux.HandleFunc("DELETE /api/connections/{name}", need(auth.PermReview, s.deleteConnection))
	mux.HandleFunc("POST /api/connections/{name}/run", need(auth.PermReview, s.runConnectionNow))
	mux.HandleFunc("POST /api/connection-tests", need(auth.PermReview, s.createTest))
	mux.HandleFunc("GET /api/connection-tests/{id}", need(auth.PermReview, s.getTest))
	mux.HandleFunc("POST /api/connection-tests/{id}/preview", need(auth.PermReview, s.previewTest))
}
