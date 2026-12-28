package api

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/reports"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// window reads ?from=&to= (YYYY-MM-DD), defaulting to one year back and
// three years ahead, capped at fifteen years.
func window(r *http.Request) (time.Time, time.Time, bool) {
	now := time.Now().UTC()
	from := time.Date(now.Year()-1, 1, 1, 0, 0, 0, 0, time.UTC)
	to := time.Date(now.Year()+3, 12, 31, 0, 0, 0, 0, time.UTC)
	if v := r.URL.Query().Get("from"); v != "" {
		t, err := time.Parse("2006-01-02", v)
		if err != nil {
			return from, to, false
		}
		from = t
	}
	if v := r.URL.Query().Get("to"); v != "" {
		t, err := time.Parse("2006-01-02", v)
		if err != nil {
			return from, to, false
		}
		to = t
	}
	if !to.After(from) || to.Sub(from) > 15*366*24*time.Hour {
		return from, to, false
	}
	return from, to, true
}

func (s *Server) reportCapabilities(w http.ResponseWriter, r *http.Request) {
	caps, err := reports.CapabilityMap(r.Context(), s.Store)
	if err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, caps)
}

func (s *Server) reportAppOrg(w http.ResponseWriter, r *http.Request) {
	m, err := reports.AppOrgMatrix(r.Context(), s.Store, r.URL.Query().Get("kind"), r.URL.Query().Get("rollup") == "true")
	if err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, m)
}

func (s *Server) reportRoadmap(w http.ResponseWriter, r *http.Request) {
	from, to, ok := window(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "from and to must be dates (YYYY-MM-DD), to after from, at most 15 years apart")
		return
	}
	types := splitList(r.URL.Query().Get("types"))
	if len(types) == 0 {
		types = []string{"application"}
	}
	for _, t := range types {
		if !slices.Contains(model.LifecycleTypes, t) {
			writeErr(w, http.StatusBadRequest, "lifecycle reports cover: application, saas, database, server, network_device")
			return
		}
	}
	rm, err := reports.BuildRoadmap(r.Context(), s.Store, types, from, to)
	if err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rm)
}

func (s *Server) reportTechRisk(w http.ResponseWriter, r *http.Request) {
	from, to, ok := window(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "from and to must be dates (YYYY-MM-DD), to after from, at most 15 years apart")
		return
	}
	tr, err := reports.BuildTechRisk(r.Context(), s.Store, from, to)
	if err != nil {
		storeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, tr)
}

// syncLifecycle sets the recorded lifecycle status from the lifecycle dates,
// so lists, filters and findings agree with the roadmap.
func syncLifecycle(typ string, data map[string]any) {
	if !slices.Contains(model.LifecycleTypes, typ) {
		return
	}
	if len(reports.PhaseDates(data)) == 0 {
		return
	}
	if ph := reports.CurrentPhase(data); ph != "" {
		data["lifecycle"] = ph
	} else {
		delete(data, "lifecycle") // all dates are in the future: not yet planned
	}
}

// RefreshLifecycles updates stored statuses as dates pass. It runs at start-up
// and every few hours.
func (s *Server) RefreshLifecycles(ctx context.Context) {
	n := 0
	for _, t := range model.LifecycleTypes {
		docs, err := store.ListAll(ctx, s.Store, t, store.ListOptions{})
		if err != nil {
			continue
		}
		for _, d := range docs {
			before := str(d.Data["lifecycle"])
			syncLifecycle(t, d.Data)
			if after := str(d.Data["lifecycle"]); after != before {
				if _, err := s.Store.Update(ctx, t, d.ID, d.Data, d.Version, "system"); err == nil {
					n++
					if before != "" {
						typ, id, name := t, d.ID, str(d.Data["name"])
						s.emit(ctx, "lifecycle.changed", "", func() map[string]any {
							return map[string]any{"record": map[string]any{"type": typ, "id": id, "name": name},
								"from": before, "to": after, "link": s.link(typ, id)}
						})
					}
				}
			}
		}
	}
	if n > 0 {
		slog.Info("lifecycle statuses updated from dates", "count", n)
	}
}
