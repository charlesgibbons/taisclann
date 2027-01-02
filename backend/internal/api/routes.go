package api

import (
	"net/http"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
)

// coreRoutes are the parts every Taisclann has: signing in, the register,
// its reports and administration.
func (s *Server) coreRoutes(mux *http.ServeMux) {
	// Public
	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("GET /api/auth/config", s.authConfig)
	mux.HandleFunc("GET /api/openapi.yaml", s.openAPI)
	mux.HandleFunc("POST /api/setup", s.setup)
	mux.HandleFunc("POST /api/auth/login", s.login)
	mux.HandleFunc("GET /api/auth/oidc/login", s.oidcLogin)
	mux.HandleFunc("GET /api/auth/oidc/callback", s.oidcCallback)

	// Signed in
	mux.HandleFunc("POST /api/auth/logout", signedIn(s.logout))
	mux.HandleFunc("GET /api/auth/me", signedIn(s.me))
	mux.HandleFunc("POST /api/auth/password", signedIn(s.changeOwnPassword))

	// The intent graph: what a record affects and what it needs
	mux.HandleFunc("GET /api/intent/{type}/{id}", need(auth.PermInventoryRead, s.intentOf))
	s.askRoutes(mux)
	s.backupRoutes(mux)
	mfaRoutes(s, mux)
	checkRoutes(s, mux)

	// The organisation tree
	mux.HandleFunc("GET /api/organisation/tree", need(auth.PermInventoryRead, s.organisationTree))

	// Metamodel
	mux.HandleFunc("GET /api/metamodel", need(auth.PermInventoryRead, s.getMetamodel))
	mux.HandleFunc("PUT /api/metamodel/types/{key}", need(auth.PermMetamodel, s.putFactSheetType))
	mux.HandleFunc("DELETE /api/metamodel/types/{key}", need(auth.PermMetamodel, s.deleteFactSheetType))
	mux.HandleFunc("PUT /api/metamodel/relations/{key}", need(auth.PermMetamodel, s.putRelationType))

	// Inventory
	mux.HandleFunc("GET /api/fs/{type}", need(auth.PermInventoryRead, s.listFactSheets))
	mux.HandleFunc("POST /api/fs/{type}", need(auth.PermInventoryWrite, s.createFactSheet))
	mux.HandleFunc("GET /api/fs/{type}/{id}", need(auth.PermInventoryRead, s.getFactSheet))
	mux.HandleFunc("PUT /api/fs/{type}/{id}", need(auth.PermInventoryWrite, s.updateFactSheet))
	mux.HandleFunc("DELETE /api/fs/{type}/{id}", need(auth.PermInventoryDelete, s.deleteFactSheet))
	mux.HandleFunc("GET /api/fs/{type}/{id}/history", need(auth.PermInventoryRead, s.factSheetHistory))
	mux.HandleFunc("POST /api/relations", need(auth.PermInventoryWrite, s.createRelation))
	mux.HandleFunc("PUT /api/relations/{id}", need(auth.PermInventoryWrite, s.updateRelation))
	mux.HandleFunc("DELETE /api/relations/{id}", need(auth.PermInventoryWrite, s.deleteRelation))
	mux.HandleFunc("GET /api/search", need(auth.PermInventoryRead, s.search))
	mux.HandleFunc("GET /api/stats", need(auth.PermInventoryRead, s.stats))
	mux.HandleFunc("GET /api/graph", need(auth.PermInventoryRead, s.getGraph))
	mux.HandleFunc("POST /api/naming/suggest", need(auth.PermInventoryRead, s.suggestName))
	mux.HandleFunc("GET /api/reports/capabilities", need(auth.PermInventoryRead, s.reportCapabilities))
	mux.HandleFunc("GET /api/reports/app-org", need(auth.PermInventoryRead, s.reportAppOrg))
	mux.HandleFunc("GET /api/reports/roadmap", need(auth.PermInventoryRead, s.reportRoadmap))
	mux.HandleFunc("GET /api/reports/tech-risk", need(auth.PermInventoryRead, s.reportTechRisk))
	mux.HandleFunc("GET /api/findings", need(auth.PermFindings, s.findings))

	// Administration
	mux.HandleFunc("GET /api/identity-providers", need(auth.PermSettings, s.listIdPs))
	mux.HandleFunc("POST /api/identity-providers", need(auth.PermSettings, s.createIdP))
	mux.HandleFunc("POST /api/identity-providers/test", need(auth.PermSettings, s.testIdP))
	mux.HandleFunc("PUT /api/identity-providers/{id}", need(auth.PermSettings, s.updateIdP))
	mux.HandleFunc("DELETE /api/identity-providers/{id}", need(auth.PermSettings, s.deleteIdP))
	mux.HandleFunc("GET /api/identity-providers/{id}/scim", need(auth.PermSettings, s.getSCIM))
	mux.HandleFunc("POST /api/identity-providers/{id}/scim/token", need(auth.PermSettings, s.newSCIMToken))
	mux.HandleFunc("DELETE /api/identity-providers/{id}/scim", need(auth.PermSettings, s.deleteSCIM))
	mux.HandleFunc("GET /api/sign-in-policy", need(auth.PermSettings, s.getPolicy))
	mux.HandleFunc("PUT /api/sign-in-policy", need(auth.PermSettings, s.putPolicy))
	mux.HandleFunc("GET /api/users", need(auth.PermUsers, s.listUsers))
	mux.HandleFunc("POST /api/users", need(auth.PermUsers, s.createUser))
	mux.HandleFunc("PUT /api/users/{id}", need(auth.PermUsers, s.updateUser))
	mux.HandleFunc("DELETE /api/users/{id}", need(auth.PermUsers, s.deleteUser))
	mux.HandleFunc("POST /api/users/{id}/password", need(auth.PermUsers, s.resetPassword))
	mux.HandleFunc("GET /api/roles", need(auth.PermUsers, s.listRoles))
	mux.HandleFunc("PUT /api/roles/{key}", need(auth.PermUsers, s.putRole))
	mux.HandleFunc("DELETE /api/roles/{key}", need(auth.PermUsers, s.deleteRole))
	mux.HandleFunc("GET /api/permissions", need(auth.PermUsers, s.listPermissions))
	mux.HandleFunc("GET /api/audit", need(auth.PermAudit, s.listAudit))
	mux.HandleFunc("GET /api/settings", signedIn(s.getSettings))
	mux.HandleFunc("PUT /api/settings", need(auth.PermSettings, s.putSettings))
	// An application's profile, from what discovery reports about it
	mux.HandleFunc("GET /api/fs/{type}/{id}/profile", need(auth.PermInventoryRead, s.factSheetProfile))

	// API tokens and service accounts
	mux.HandleFunc("GET /api/tokens", need(auth.PermTokens, s.listTokens))
	mux.HandleFunc("POST /api/tokens", need(auth.PermTokens, s.createToken))
	mux.HandleFunc("DELETE /api/tokens/{id}", need(auth.PermTokens, s.revokeToken))
	mux.HandleFunc("POST /api/service-accounts", need(auth.PermTokens, s.createServiceAccount))

	// SCIM 2.0 (RFC 7643/7644): reserved for the identity-management integration.
	mux.HandleFunc("/scim/v2/", s.scim)
}
