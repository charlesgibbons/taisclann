package api

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Sensitive attributes: fields marked sensitive in the metamodel are
// encrypted a second time in storage (store.WithFieldEncryption) and shown
// as [restricted] to people without the sensitive:read permission.

// sensitiveFields names a fact sheet type's sensitive fields, from the
// metamodel, cached for a short while.
func (s *Server) sensitiveFields(collection string) map[string]bool {
	if collection == model.CollUsers {
		return userSensitive
	}
	if strings.HasPrefix(collection, "_") {
		return nil
	}
	s.sensMu.Lock()
	defer s.sensMu.Unlock()
	if s.sens == nil || time.Now().After(s.sensUntil) {
		s.sens = s.loadSensitive(context.Background())
		s.sensUntil = time.Now().Add(30 * time.Second)
	}
	return s.sens[collection]
}

func (s *Server) loadSensitive(ctx context.Context) map[string]map[string]bool {
	out := map[string]map[string]bool{}
	types, err := store.ListAll(ctx, s.raw, model.CollFactSheetTypes, store.ListOptions{})
	if err != nil {
		return out
	}
	for _, t := range types {
		var ft model.FactSheetType
		if remarshal(t.Data, &ft) != nil {
			continue
		}
		for _, f := range ft.Fields {
			if f.Sensitive {
				if out[t.ID] == nil {
					out[t.ID] = map[string]bool{}
				}
				out[t.ID][f.Key] = true
			}
		}
	}
	return out
}

// forgetSensitive drops the cache, after the metamodel changes.
func (s *Server) forgetSensitive() {
	s.sensMu.Lock()
	s.sens = nil
	s.sensMu.Unlock()
}

// canSeeSensitive reports whether the request may see sensitive values.
func canSeeSensitive(r *http.Request) bool {
	p := principal(r)
	return p != nil && p.Perms.Has(auth.PermSensitive)
}

// readStore is the store as this request may see it: sensitive values
// masked unless it has sensitive:read.
func (s *Server) readStore(r *http.Request) store.Store {
	if canSeeSensitive(r) {
		return s.Store
	}
	return store.Masked(s.Store, s.sensitiveFields)
}

// rewriteType saves each fact sheet of a type again, so values of fields
// newly marked (or unmarked) sensitive are encrypted (or decrypted) in
// storage. It runs in the background after a metamodel change.
func (s *Server) rewriteType(typ string) {
	ctx := s.bg
	docs, err := store.ListAll(ctx, s.Store, typ, store.ListOptions{})
	if err != nil {
		return
	}
	for _, d := range docs {
		if _, err := s.Store.Update(ctx, typ, d.ID, d.Data, 0, "system"); err != nil {
			slog.Warn("re-saving a fact sheet for field encryption", "type", typ, "id", d.ID, "err", err)
		}
	}
	slog.Info("fact sheets re-saved after a change to sensitive fields", "type", typ, "count", len(docs))
}

// sensitiveChanged reports whether a type's sensitive fields differ.
func sensitiveChanged(before, after map[string]any) bool {
	get := func(d map[string]any) map[string]bool {
		var ft model.FactSheetType
		_ = remarshal(d, &ft)
		m := map[string]bool{}
		for _, f := range ft.Fields {
			if f.Sensitive {
				m[f.Key] = true
			}
		}
		return m
	}
	a, b := get(before), get(after)
	if len(a) != len(b) {
		return true
	}
	for k := range a {
		if !b[k] {
			return true
		}
	}
	return false
}

// maskDoc hides a document's sensitive values from a request without
// sensitive:read.
func (s *Server) maskDoc(r *http.Request, d store.Doc) store.Doc {
	if canSeeSensitive(r) {
		return d
	}
	sens := s.sensitiveFields(d.Collection)
	if len(sens) == 0 {
		return d
	}
	out := make(map[string]any, len(d.Data))
	for k, v := range d.Data {
		if sens[k] && v != nil && v != "" {
			out[k] = store.Restricted
		} else {
			out[k] = v
		}
	}
	d.Data = out
	return d
}

// anySensitive reports whether a field is sensitive in any fact sheet type.
func (s *Server) anySensitive(field string) bool {
	s.sensitiveFields("application") // fills the cache
	s.sensMu.Lock()
	defer s.sensMu.Unlock()
	for _, f := range s.sens {
		if f[field] {
			return true
		}
	}
	return false
}
