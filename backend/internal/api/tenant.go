package api

import (
	"net/http"
	"strings"
)

// Tenant identity, for Taisclann run as a service with one instance per
// customer (docs/SAAS.md).
//
// Each customer's instance has its own database, its own key and its own
// hostname, so isolation does not rest on this code. The tenant ID is a
// second line: it stops something meant for one customer being accepted by
// another's instance through a mistake (a collector pointed at the wrong
// address, a DNS record moved, a token pasted into the wrong assistant).
//
//   - Every answer carries a Taisclann-Tenant header.
//   - A request that names another tenant in Taisclann-Tenant is refused
//     with 421 Misdirected Request, before authentication.
//   - API tokens made by a tenant's instance start tc_<tenant>. and are
//     refused by every other instance without a database lookup.
//   - Collectors learn the tenant when they join and send it on every
//     request, and refuse answers from an instance that names another.

// TenantHeader is the header naming the customer an instance serves.
const TenantHeader = "Taisclann-Tenant"

func (s *Server) withTenant(next http.Handler) http.Handler {
	tenant := s.Cfg.TenantID
	if tenant == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(TenantHeader, tenant)
		if want := r.Header.Get(TenantHeader); want != "" && want != tenant {
			writeErr(w, http.StatusMisdirectedRequest, "this Taisclann serves another organisation: check the address")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// newTokenPrefix is the start of the API tokens this instance makes.
func (s *Server) newTokenPrefix() string {
	if s.Cfg.TenantID == "" {
		return tokenPrefix
	}
	return tokenPrefix + s.Cfg.TenantID + "."
}

// tokenForAnotherTenant reports whether a token names a tenant other than
// this instance's. Tokens without a tenant (made before 0.5.0, or by a
// single organisation's install) are looked up as before.
func (s *Server) tokenForAnotherTenant(raw string) bool {
	rest := strings.TrimPrefix(raw, tokenPrefix)
	dot := strings.IndexByte(rest, '.')
	if dot < 0 {
		return false
	}
	return rest[:dot] != s.Cfg.TenantID
}
