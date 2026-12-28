package control

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// Handler is the control plane's API for operators. Every call needs the
// operators' bearer token, and every change is in the tenant's history.
//
//	GET    /api/tenants
//	POST   /api/tenants                      {id, name, hostname?, adminEmail?, plan?}
//	GET    /api/tenants/{id}                 the tenant and its history
//	POST   /api/tenants/{id}/suspend
//	POST   /api/tenants/{id}/resume
//	POST   /api/tenants/{id}/retry
//	POST   /api/tenants/{id}/upgrade         {version}
//	DELETE /api/tenants/{id}                 {confirm: id}: destroys its key, then the instance
//	POST   /api/health                       check every tenant now
func (p *Plane) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("GET /api/tenants", p.auth(func(w http.ResponseWriter, r *http.Request) {
		ts, err := p.List(r.Context())
		reply(w, ts, err, http.StatusOK)
	}))
	mux.HandleFunc("POST /api/tenants", p.auth(func(w http.ResponseWriter, r *http.Request) {
		var n NewTenant
		if !readBody(w, r, &n) {
			return
		}
		c, err := p.Create(r.Context(), n, actor(r))
		reply(w, c, err, http.StatusCreated)
	}))
	mux.HandleFunc("GET /api/tenants/{id}", p.auth(func(w http.ResponseWriter, r *http.Request) {
		t, err := p.Get(r.Context(), r.PathValue("id"))
		if err != nil {
			reply(w, nil, err, 0)
			return
		}
		ev, err := p.Events(r.Context(), t.ID)
		reply(w, map[string]any{"tenant": t, "events": ev}, err, http.StatusOK)
	}))
	act := func(f func(ctx context.Context, id, actor string) (Tenant, error)) http.HandlerFunc {
		return p.auth(func(w http.ResponseWriter, r *http.Request) {
			t, err := f(r.Context(), r.PathValue("id"), actor(r))
			reply(w, t, err, http.StatusOK)
		})
	}
	mux.HandleFunc("POST /api/tenants/{id}/suspend", act(p.Suspend))
	mux.HandleFunc("POST /api/tenants/{id}/resume", act(p.Resume))
	mux.HandleFunc("POST /api/tenants/{id}/retry", act(p.Retry))
	mux.HandleFunc("POST /api/tenants/{id}/upgrade", p.auth(func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Version string }
		if !readBody(w, r, &b) {
			return
		}
		t, err := p.Upgrade(r.Context(), r.PathValue("id"), b.Version, actor(r))
		reply(w, t, err, http.StatusOK)
	}))
	mux.HandleFunc("DELETE /api/tenants/{id}", p.auth(func(w http.ResponseWriter, r *http.Request) {
		var b struct{ Confirm string }
		if !readBody(w, r, &b) {
			return
		}
		t, err := p.Delete(r.Context(), r.PathValue("id"), b.Confirm, actor(r))
		reply(w, t, err, http.StatusOK)
	}))
	mux.HandleFunc("POST /api/health", p.auth(func(w http.ResponseWriter, r *http.Request) {
		p.CheckHealth(r.Context())
		ts, err := p.List(r.Context())
		reply(w, ts, err, http.StatusOK)
	}))
	return withHeaders(mux)
}

func withHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		h.ServeHTTP(w, r)
	})
}

type actorKey struct{}

func actor(r *http.Request) string {
	if a, ok := r.Context().Value(actorKey{}).(string); ok {
		return a
	}
	return "operator"
}

func (p *Plane) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || !p.CheckAdminToken(tok) {
			time.Sleep(200 * time.Millisecond)
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "the operators' token is needed"})
			return
		}
		// The operator may say who they are, for the history.
		who := strings.TrimSpace(r.Header.Get("X-Operator"))
		if who == "" || len(who) > 80 {
			who = "operator"
		}
		next(w, r.WithContext(context.WithValue(r.Context(), actorKey{}, who)))
	}
}

func readBody(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "send JSON"})
		return false
	}
	return true
}

func reply(w http.ResponseWriter, v any, err error, ok int) {
	if err == nil {
		writeJSON(w, ok, v)
		return
	}
	var pr *Problem
	switch {
	case errors.As(err, &pr):
		writeJSON(w, pr.Status, map[string]any{"error": pr.Msg, "detail": v})
	case errors.Is(err, ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
	default:
		slog.Error("control plane", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
