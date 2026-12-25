package api

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/probe"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Agent control.
//
// Probes belong to a group, whose settings say how often they report, what
// they read and whether they update themselves to the build this Taisclann
// serves. Installed probes check in every 15 minutes (GET /api/probe/config)
// for those settings and for commands an administrator queued: report now,
// or remove yourself. Builds are signed with an Ed25519 key Taisclann makes
// on first use; each probe is given its public half when it enrols and
// refuses an update signed with any other.

const (
	defaultGroup   = "default"
	updateKeyDoc   = "probe-update-key"
	maxCommands    = 10
	maxCommandHist = 20
)

var groupIDRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,40}$`)

type agentGroup struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Description string         `json:"description"`
	EveryHours  float64        `json:"everyHours"`
	Collect     probe.Options  `json:"collect"`
	Updates     string         `json:"updates"` // auto | hold
	Probes      int            `json:"probes"`
	Extra       map[string]any `json:"-"`
}

func groupFrom(d store.Doc) agentGroup {
	g := agentGroup{ID: d.ID, Name: str(d.Data["name"]), Description: str(d.Data["description"]), Updates: str(d.Data["updates"]), Collect: probe.All}
	if v, ok := d.Data["everyHours"].(float64); ok && v > 0 {
		g.EveryHours = v
	} else {
		g.EveryHours = probe.DefaultEvery.Hours()
	}
	if c, ok := d.Data["collect"].(map[string]any); ok {
		_ = remarshal(c, &g.Collect)
	}
	if g.Updates != "hold" {
		g.Updates = "auto"
	}
	return g
}

func (g agentGroup) data() map[string]any {
	return map[string]any{"name": g.Name, "description": g.Description, "everyHours": g.EveryHours, "updates": g.Updates,
		"collect": map[string]any{"services": g.Collect.Services, "network": g.Collect.Network, "software": g.Collect.Software, "patch": g.Collect.Patch}}
}

// group returns a probe group, making the default one on first use.
func (s *Server) group(ctx context.Context, id string) agentGroup {
	if id == "" {
		id = defaultGroup
	}
	d, err := s.Store.Get(ctx, model.CollAgentGroups, id)
	if errors.Is(err, store.ErrNotFound) && id == defaultGroup {
		g := agentGroup{ID: defaultGroup, Name: "All servers", Description: "Probes not in another group.", EveryHours: 6, Collect: probe.All, Updates: "auto"}
		if d, err = s.Store.Create(ctx, model.CollAgentGroups, defaultGroup, g.data(), "system"); err != nil {
			return g
		}
	} else if err != nil {
		return s.group(ctx, defaultGroup)
	}
	return groupFrom(d)
}

// updateKey returns Taisclann's probe build signing key, making it once.
var updateKeyMu sync.Mutex

func (s *Server) updateKey(ctx context.Context) (ed25519.PrivateKey, error) {
	updateKeyMu.Lock()
	defer updateKeyMu.Unlock()
	d, err := s.Store.Get(ctx, model.CollSettings, updateKeyDoc)
	if err == nil {
		seed, err := base64.RawURLEncoding.DecodeString(str(d.Data["seed"]))
		if err == nil && len(seed) == ed25519.SeedSize {
			return ed25519.NewKeyFromSeed(seed), nil
		}
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	seed := make([]byte, ed25519.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	k := ed25519.NewKeyFromSeed(seed)
	pub := k.Public().(ed25519.PublicKey)
	if _, err := s.Store.Create(ctx, model.CollSettings, updateKeyDoc, map[string]any{
		"seed": base64.RawURLEncoding.EncodeToString(seed), "public": base64.RawURLEncoding.EncodeToString(pub),
		"createdAt": time.Now().UTC().Format(time.RFC3339)}, "system"); err != nil {
		return nil, err
	}
	return k, nil
}

func (s *Server) updatePublicKey(ctx context.Context) string {
	k, err := s.updateKey(ctx)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(k.Public().(ed25519.PublicKey))
}

type buildInfo struct {
	sha     string
	size    int64
	modTime time.Time
}

var buildCache sync.Map // path -> buildInfo

// build describes the probe build this server serves for a platform.
func (s *Server) build(goos, arch string) (*probe.Update, bool) {
	if s.Cfg.ProbeDir == "" {
		return nil, false
	}
	for _, t := range probeTargets {
		if t.os != goos || t.arch != arch {
			continue
		}
		path := filepath.Join(s.Cfg.ProbeDir, t.file)
		st, err := os.Stat(path)
		if err != nil {
			return nil, false
		}
		bi, ok := buildCache.Load(path)
		if !ok || !bi.(buildInfo).modTime.Equal(st.ModTime()) || bi.(buildInfo).size != st.Size() {
			f, err := os.Open(path)
			if err != nil {
				return nil, false
			}
			h := sha256.New()
			n, err := io.Copy(h, f)
			f.Close()
			if err != nil {
				return nil, false
			}
			bi = buildInfo{sha: hex.EncodeToString(h.Sum(nil)), size: n, modTime: st.ModTime()}
			buildCache.Store(path, bi)
		}
		b := bi.(buildInfo)
		return &probe.Update{Version: Version, Path: "/api/probe/download/" + goos + "/" + arch, SHA256: b.sha, Size: b.size}, true
	}
	return nil, false
}

func probeOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := principal(r)
		if p == nil || p.ProbeID == "" {
			writeErr(w, http.StatusForbidden, "only probes may call this")
			return
		}
		h(w, r)
	}
}

// probeConfig is a probe's check-in.
func (s *Server) probeConfig(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := principal(r)
	d, err := s.Store.Get(ctx, model.CollProbes, p.ProbeID)
	if err != nil {
		storeErr(w, err)
		return
	}
	q := r.URL.Query()
	ver, goos, arch := truncate(q.Get("version"), 60), q.Get("os"), q.Get("arch")
	d.Data["lastCheck"] = time.Now().UTC().Format(time.RFC3339)
	if ver != "" {
		d.Data["version"] = ver
	}
	if goos != "" && arch != "" && len(goos) < 20 && len(arch) < 20 {
		d.Data["platform"] = goos + "/" + arch
	}
	g := s.group(ctx, str(d.Data["group"]))
	cfg := probe.Config{Group: g.ID, Every: int(g.EveryHours * 3600), Collect: g.Collect, Commands: []probe.Command{}}
	_ = remarshal(d.Data["commands"], &cfg.Commands)
	if cfg.Commands == nil {
		cfg.Commands = []probe.Command{}
	}
	if g.Updates == "auto" && Version != "dev" && ver != "" && ver != Version && ver != "dev" {
		if u, ok := s.build(goos, arch); ok {
			if k, err := s.updateKey(ctx); err == nil {
				u.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(k, probe.BuildMessage(goos, arch, u.Version, u.SHA256)))
				cfg.Update = u
				d.Data["updateOffered"] = u.Version
			}
		}
	}
	_, _ = s.Store.Update(ctx, model.CollProbes, d.ID, d.Data, 0, "probe:"+d.ID)
	writeJSON(w, http.StatusOK, cfg)
}

// probeAck records the outcome of a command.
func (s *Server) probeAck(w http.ResponseWriter, r *http.Request) {
	var b struct{ Status, Detail string }
	if !readJSON(w, r, &b, 8<<10) {
		return
	}
	ctx := r.Context()
	p := principal(r)
	d, err := s.Store.Get(ctx, model.CollProbes, p.ProbeID)
	if err != nil {
		storeErr(w, err)
		return
	}
	id := r.PathValue("id")
	var kept []any
	var found map[string]any
	for _, x := range toAnySlice(d.Data["commands"]) {
		if m, ok := x.(map[string]any); ok && str(m["id"]) == id {
			found = m
			continue
		}
		kept = append(kept, x)
	}
	if found == nil {
		writeErr(w, http.StatusNotFound, "no such command")
		return
	}
	if kept == nil {
		kept = []any{}
	}
	d.Data["commands"] = kept
	found["status"] = truncate(b.Status, 20)
	found["detail"] = truncate(b.Detail, 300)
	found["doneAt"] = time.Now().UTC().Format(time.RFC3339)
	hist := append([]any{found}, toAnySlice(d.Data["history"])...)
	if len(hist) > maxCommandHist {
		hist = hist[:maxCommandHist]
	}
	d.Data["history"] = hist
	if str(found["kind"]) == "uninstall" && b.Status == "done" {
		d.Data["status"] = "removed"
		s.probes.revoke(d.ID)
	}
	if _, err := s.Store.Update(ctx, model.CollProbes, d.ID, d.Data, 0, "probe:"+d.ID); err != nil {
		storeErr(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// probeActions applies an action to several probes.
func (s *Server) probeActions(w http.ResponseWriter, r *http.Request) {
	var b struct {
		IDs    []string `json:"ids"`
		Action string   `json:"action"` // run, uninstall, cancel, group, disable, enable
		Group  string   `json:"group"`
	}
	if !readJSON(w, r, &b, 0) {
		return
	}
	if len(b.IDs) == 0 || len(b.IDs) > 5000 {
		writeErr(w, http.StatusBadRequest, "choose 1 to 5000 probes")
		return
	}
	ctx := r.Context()
	if b.Action == "group" {
		if _, err := s.Store.Get(ctx, model.CollAgentGroups, b.Group); err != nil && b.Group != defaultGroup {
			writeErr(w, http.StatusBadRequest, "no such group")
			return
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	done := 0
	var skipped []string
	for _, id := range b.IDs {
		d, err := s.Store.Get(ctx, model.CollProbes, id)
		if err != nil {
			continue
		}
		cmds := toAnySlice(d.Data["commands"])
		queue := func(kind string) bool {
			for _, x := range cmds {
				if m, ok := x.(map[string]any); ok && str(m["kind"]) == kind {
					return true // already waiting
				}
			}
			if len(cmds) >= maxCommands {
				skipped = append(skipped, str(d.Data["hostname"]))
				return false
			}
			cmds = append(cmds, map[string]any{"id": randomB64(9), "kind": kind, "at": now, "by": principal(r).Name})
			return true
		}
		ok := true
		switch b.Action {
		case "run", "uninstall":
			if st := str(d.Data["status"]); st == "disabled" || st == "removed" {
				skipped = append(skipped, str(d.Data["hostname"]))
				continue
			}
			ok = queue(b.Action)
		case "cancel":
			cmds = []any{}
		case "group":
			d.Data["group"] = b.Group
		case "disable":
			d.Data["status"] = "disabled"
			s.probes.revoke(d.ID)
		case "enable":
			if str(d.Data["status"]) == "disabled" {
				d.Data["status"] = "enrolled"
			}
		default:
			writeErr(w, http.StatusBadRequest, "unknown action")
			return
		}
		if !ok {
			continue
		}
		if cmds == nil {
			cmds = []any{}
		}
		d.Data["commands"] = cmds
		if _, err := s.Store.Update(ctx, model.CollProbes, d.ID, d.Data, 0, principal(r).UserID); err == nil {
			done++
		}
	}
	s.audit(r, "probe."+b.Action, model.CollProbes, "", "", nil, map[string]any{"probes": len(b.IDs), "done": done, "group": b.Group})
	if skipped == nil {
		skipped = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"done": done, "skipped": skipped})
}

func (s *Server) listGroups(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	s.group(ctx, defaultGroup)
	docs, err := store.ListAll(ctx, s.Store, model.CollAgentGroups, store.ListOptions{})
	if err != nil {
		storeErr(w, err)
		return
	}
	probes, _ := store.ListAll(ctx, s.Store, model.CollProbes, store.ListOptions{})
	count := map[string]int{}
	for _, p := range probes {
		g := str(p.Data["group"])
		if g == "" {
			g = defaultGroup
		}
		count[g]++
	}
	out := make([]agentGroup, 0, len(docs))
	for _, d := range docs {
		g := groupFrom(d)
		g.Probes = count[g.ID]
		out = append(out, g)
	}
	sort.Slice(out, func(a, b int) bool {
		return out[a].ID == defaultGroup || (out[b].ID != defaultGroup && out[a].Name < out[b].Name)
	})
	writeJSON(w, http.StatusOK, map[string]any{"groups": out, "serverVersion": Version})
}

func (s *Server) saveGroup(w http.ResponseWriter, r *http.Request) {
	var g agentGroup
	if !readJSON(w, r, &g, 0) {
		return
	}
	ctx := r.Context()
	id := r.PathValue("id")
	creating := id == ""
	if creating {
		id = g.ID
		if id == "" {
			id = slugify(g.Name)
		}
		if !groupIDRe.MatchString(id) {
			writeErr(w, http.StatusBadRequest, "name the group with letters and digits")
			return
		}
	}
	g.Name = strings.TrimSpace(g.Name)
	if g.Name == "" || len(g.Name) > 80 {
		writeErr(w, http.StatusBadRequest, "a group needs a name of up to 80 characters")
		return
	}
	if g.EveryHours < 1 || g.EveryHours > 24*7 {
		writeErr(w, http.StatusBadRequest, "report every 1 to 168 hours")
		return
	}
	if g.Updates != "hold" {
		g.Updates = "auto"
	}
	g.Description = truncate(g.Description, 300)
	var err error
	if creating {
		if _, e := s.Store.Get(ctx, model.CollAgentGroups, id); e == nil {
			writeErr(w, http.StatusConflict, "a group with that name already exists")
			return
		}
		_, err = s.Store.Create(ctx, model.CollAgentGroups, id, g.data(), principal(r).UserID)
	} else {
		s.group(ctx, defaultGroup)
		_, err = s.Store.Update(ctx, model.CollAgentGroups, id, g.data(), 0, principal(r).UserID)
	}
	if err != nil {
		storeErr(w, err)
		return
	}
	g.ID = id
	s.audit(r, "agent-group.save", model.CollAgentGroups, id, g.Name, nil, g.data())
	writeJSON(w, http.StatusOK, g)
}

func (s *Server) deleteGroup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	if id == defaultGroup {
		writeErr(w, http.StatusBadRequest, "the default group stays")
		return
	}
	probes, _ := store.ListAll(ctx, s.Store, model.CollProbes, store.ListOptions{Filter: map[string]string{"group": id}})
	for _, p := range probes {
		p.Data["group"] = defaultGroup
		_, _ = s.Store.Update(ctx, model.CollProbes, p.ID, p.Data, 0, principal(r).UserID)
	}
	if err := s.Store.Delete(ctx, model.CollAgentGroups, id); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "agent-group.delete", model.CollAgentGroups, id, "", nil, map[string]any{"moved": len(probes)})
	w.WriteHeader(http.StatusNoContent)
}

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

func slugify(s string) string {
	s = strings.Trim(slugRe.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if len(s) > 40 {
		s = strings.Trim(s[:40], "-")
	}
	if s == "" || s[0] < 'a' || s[0] > 'z' {
		s = "g-" + s
	}
	return s
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
