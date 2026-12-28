package api

import (
	"context"
	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/analysis"
	"github.com/charlesgibbons/taisclann/backend/internal/intel"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Security data: the outside feeds that findings use (see package intel).

var intelRunning atomic.Bool

func (s *Server) feeds() intel.Feeds {
	return intel.Feeds{Store: s.Store, Client: s.intelHTTP, Sleep: s.intelSleep}
}

// refreshIntel fetches the feeds that are on, unless a refresh is already
// running. It reports whether it ran.
func (s *Server) refreshIntel(ctx context.Context) bool {
	if !intelRunning.CompareAndSwap(false, true) {
		return false
	}
	defer intelRunning.Store(false)
	products, cpes, err := analysis.IntelNeeds(ctx, s.Store)
	if err != nil {
		slog.Error("security data: listing what to look up", "err", err)
		return true
	}
	for name, st := range s.feeds().Refresh(ctx, products, cpes) {
		if st.OK {
			slog.Info("security data refreshed", "feed", name, "detail", st.Detail)
		} else {
			slog.Warn("security data refresh failed", "feed", name, "detail", st.Detail)
		}
	}
	return true
}

// RunIntel refreshes the feeds once a day while the server runs.
func (s *Server) RunIntel(ctx context.Context) {
	if !s.ModuleOn("intel") {
		return
	}
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		set := intel.LoadSettings(ctx, s.Store)
		if set.Any() && !set.Offline {
			last := time.Time{}
			if d, err := s.Store.Get(ctx, model.CollIntel, "status"); err == nil {
				last, _ = time.Parse(time.RFC3339, str(d.Data["lastRun"]))
			}
			if time.Since(last) > 24*time.Hour {
				s.refreshIntel(ctx)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Server) intelStatus(ctx context.Context) map[string]any {
	set := intel.LoadSettings(ctx, s.Store)
	out := map[string]any{"settings": set, "running": intelRunning.Load()}
	if d, err := s.Store.Get(ctx, model.CollIntel, "status"); err == nil {
		out["status"] = d.Data
	}
	if snap, err := intel.Load(ctx, s.Store); err == nil {
		nvdFound := 0
		for _, cs := range snap.NVD {
			if len(cs) > 0 {
				nvdFound++
			}
		}
		out["cached"] = map[string]any{"kev": len(snap.KEV), "kevUpdated": snap.KEVUpdated, "eolProducts": len(snap.EOL),
			"nvdChecked": len(snap.NVD), "nvdWithVulnerabilities": nvdFound}
	}
	if products, cpes, err := analysis.IntelNeeds(ctx, s.Store); err == nil {
		out["needs"] = map[string]any{"products": products, "cpes": len(cpes)}
	}
	return out
}

func (s *Server) getIntel(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.intelStatus(r.Context()))
}

func (s *Server) putIntelSettings(w http.ResponseWriter, r *http.Request) {
	var b struct {
		intel.Settings
		NVDAPIKey      string `json:"nvdApiKey"`
		ClearNVDAPIKey bool   `json:"clearNvdApiKey"`
	}
	if !readJSON(w, r, &b, 0) {
		return
	}
	b.Settings.NVDAPIKey = strings.TrimSpace(b.NVDAPIKey)
	before := intel.LoadSettings(r.Context(), s.Store)
	set, err := intel.SaveSettings(r.Context(), s.Store, b.Settings, b.ClearNVDAPIKey, principal(r).UserID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var changed []string
	for k, v := range map[string]bool{"kev": before.KEV != set.KEV, "eol": before.EOL != set.EOL, "nvd": before.NVD != set.NVD,
		"offline": before.Offline != set.Offline, "nvdApiKey": before.NVDAPIKey != set.NVDAPIKey,
		"urls": before.KEVURL != set.KEVURL || before.EOLURL != set.EOLURL || before.NVDURL != set.NVDURL} {
		if v {
			changed = append(changed, k)
		}
	}
	s.audit(r, "update", model.CollIntel, "settings", "security data feeds", changed,
		map[string]any{"kev": set.KEV, "eol": set.EOL, "nvd": set.NVD, "offline": set.Offline})
	writeJSON(w, http.StatusOK, s.intelStatus(r.Context()))
}

func (s *Server) postIntelRefresh(w http.ResponseWriter, r *http.Request) {
	set := intel.LoadSettings(r.Context(), s.Store)
	if !set.Any() || set.Offline {
		writeErr(w, http.StatusBadRequest, "turn a feed on, with fetching allowed, first")
		return
	}
	if intelRunning.Load() {
		writeErr(w, http.StatusConflict, "a refresh is already running")
		return
	}
	s.audit(r, "refresh", model.CollIntel, "status", "security data feeds", nil, nil)
	// NVD lookups are rate-limited, so the refresh can take minutes: it runs
	// in the background, and the status shows when it is done.
	go s.refreshIntel(s.bg)
	writeJSON(w, http.StatusAccepted, map[string]any{"started": true})
}

// postIntelImport takes a feed's file, for networks with no internet access:
// CISA's KEV catalogue, or one endoflife.date product.
func (s *Server) postIntelImport(w http.ResponseWriter, r *http.Request) {
	kind, product := r.URL.Query().Get("kind"), strings.ToLower(r.URL.Query().Get("product"))
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32<<20))
	if err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, "the file is larger than 32 MB")
		return
	}
	now := time.Now().UTC()
	var n int
	switch kind {
	case "kev":
		n, err = intel.SaveKEV(r.Context(), s.Store, raw, "file", now)
	case "eol":
		n, err = intel.SaveEOL(r.Context(), s.Store, product, raw, "file", now)
	default:
		writeErr(w, http.StatusBadRequest, "kind must be kev or eol")
		return
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, "import", model.CollIntel, kind, "security data file", nil, map[string]any{"kind": kind, "product": product, "entries": n})
	writeJSON(w, http.StatusOK, map[string]any{"imported": n})
}

// getCPE searches the NVD's CPE dictionary, for a person to choose a
// product's CPE name.
func (s *Server) getCPE(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	out, err := s.feeds().SearchCPE(ctx, r.URL.Query().Get("q"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if out == nil {
		out = []intel.CPEProduct{}
	}
	writeJSON(w, http.StatusOK, out)
}

// getIntelProducts lists the applications and databases that could have a
// CPE name, with what each has now.
func (s *Server) getIntelProducts(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	snap, err := intel.Load(ctx, s.Store)
	if err != nil {
		storeErr(w, err)
		return
	}
	var out []map[string]any
	for _, t := range []string{"application", "saas", "database"} {
		docs, err := store.ListAll(ctx, s.Store, t, store.ListOptions{Sort: "name"})
		if err != nil {
			storeErr(w, err)
			return
		}
		for _, d := range docs {
			version := str(d.Data["version"])
			name := str(d.Data["name"])
			if t == "database" {
				version = str(d.Data["engineVersion"])
				name = strings.TrimSpace(name + " (" + str(d.Data["engine"]) + ")")
			}
			item := map[string]any{"id": d.ID, "type": t, "name": name, "vendor": str(d.Data["vendor"]), "version": version,
				"cpe": str(d.Data["cpe"]), "docVersion": d.Version}
			if m, ok := intel.MatchString(str(d.Data["cpe"]), version); ok {
				item["match"] = m
				if checked := snap.NVDChecked[m]; checked != "" {
					item["checked"] = checked
					item["vulnerabilities"] = len(snap.NVD[m])
				}
			}
			out = append(out, item)
		}
	}
	if out == nil {
		out = []map[string]any{}
	}
	writeJSON(w, http.StatusOK, out)
}

// intelRoutes are the routes of this component (see modules.go).
func (s *Server) intelRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/intel", need(auth.PermSettings, s.getIntel))
	mux.HandleFunc("PUT /api/intel/settings", need(auth.PermSettings, s.putIntelSettings))
	mux.HandleFunc("POST /api/intel/refresh", need(auth.PermSettings, s.postIntelRefresh))
	mux.HandleFunc("POST /api/intel/import", need(auth.PermSettings, s.postIntelImport))
	mux.HandleFunc("GET /api/intel/products", need(auth.PermInventoryWrite, s.getIntelProducts))
	mux.HandleFunc("GET /api/intel/cpe", need(auth.PermInventoryWrite, s.getCPE))
}
