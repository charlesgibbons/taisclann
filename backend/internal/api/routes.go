package api

import (
	"net/http"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
)

func (s *Server) routes(mux *http.ServeMux) {
	// Public
	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("GET /api/auth/config", s.authConfig)
	mux.HandleFunc("POST /api/setup", s.setup)
	mux.HandleFunc("POST /api/auth/login", s.login)
	mux.HandleFunc("GET /api/auth/oidc/login", s.oidcLogin)
	mux.HandleFunc("GET /api/auth/oidc/callback", s.oidcCallback)

	// Signed in
	mux.HandleFunc("POST /api/auth/logout", signedIn(s.logout))
	mux.HandleFunc("GET /api/auth/me", signedIn(s.me))
	mux.HandleFunc("POST /api/auth/password", signedIn(s.changeOwnPassword))

	// Starter packs: demo estates and baselines
	mux.HandleFunc("GET /api/packs", need(auth.PermSettings, s.listPacks))
	mux.HandleFunc("GET /api/packs/{key}", need(auth.PermSettings, s.previewPack))
	mux.HandleFunc("POST /api/packs/{key}/install", need(auth.PermSettings, s.installPack))
	mux.HandleFunc("GET /api/packs/{key}/removal", need(auth.PermSettings, s.previewRemoval))
	mux.HandleFunc("POST /api/packs/{key}/remove", need(auth.PermSettings, s.removePack))

	// Webhooks
	mux.HandleFunc("GET /api/webhooks", need(auth.PermSettings, s.listWebhooks))
	mux.HandleFunc("POST /api/webhooks", need(auth.PermSettings, s.createWebhook))
	mux.HandleFunc("PUT /api/webhooks/{id}", need(auth.PermSettings, s.updateWebhook))
	mux.HandleFunc("DELETE /api/webhooks/{id}", need(auth.PermSettings, s.deleteWebhook))
	mux.HandleFunc("POST /api/webhooks/{id}/test", need(auth.PermSettings, s.testWebhook))
	mux.HandleFunc("GET /api/webhooks/{id}/deliveries", need(auth.PermSettings, s.listDeliveries))
	mux.HandleFunc("POST /api/webhooks/{id}/deliveries/{delivery}/resend", need(auth.PermSettings, s.resendDelivery))

	// The MCP server for AI assistants (API tokens only)
	mux.HandleFunc("/api/mcp", s.mcpHandler)

	// The intent graph: what a record affects and what it needs
	mux.HandleFunc("GET /api/intent/{type}/{id}", need(auth.PermInventoryRead, s.intentOf))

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

	// Import / export
	mux.HandleFunc("GET /api/export/json", need(auth.PermExport, s.exportJSON))
	mux.HandleFunc("GET /api/export/csv/{type}", need(auth.PermExport, s.exportCSV))
	mux.HandleFunc("GET /api/export/servicenow", need(auth.PermExport, s.exportServiceNow))
	mux.HandleFunc("GET /api/export/graphml", need(auth.PermExport, s.exportGraphML))
	mux.HandleFunc("POST /api/import", need(auth.PermImport, s.importData))

	// Administration
	mux.HandleFunc("GET /api/identity-providers", need(auth.PermSettings, s.listIdPs))
	mux.HandleFunc("POST /api/identity-providers", need(auth.PermSettings, s.createIdP))
	mux.HandleFunc("POST /api/identity-providers/test", need(auth.PermSettings, s.testIdP))
	mux.HandleFunc("PUT /api/identity-providers/{id}", need(auth.PermSettings, s.updateIdP))
	mux.HandleFunc("DELETE /api/identity-providers/{id}", need(auth.PermSettings, s.deleteIdP))
	mux.HandleFunc("GET /api/intel", need(auth.PermSettings, s.getIntel))
	mux.HandleFunc("PUT /api/intel/settings", need(auth.PermSettings, s.putIntelSettings))
	mux.HandleFunc("POST /api/intel/refresh", need(auth.PermSettings, s.postIntelRefresh))
	mux.HandleFunc("POST /api/intel/import", need(auth.PermSettings, s.postIntelImport))
	mux.HandleFunc("GET /api/intel/products", need(auth.PermInventoryWrite, s.getIntelProducts))
	mux.HandleFunc("GET /api/intel/cpe", need(auth.PermInventoryWrite, s.getCPE))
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

	// Discovery: ingestion (collectors) and review (people)
	mux.HandleFunc("POST /api/ingest/{source}", need(auth.PermIngest, s.ingest))
	mux.HandleFunc("GET /api/discovery/summary", need(auth.PermReview, s.discoverySummary))
	mux.HandleFunc("GET /api/discovery/setup", need(auth.PermReview, s.getJourney))
	mux.HandleFunc("PUT /api/discovery/setup", need(auth.PermCollectors, s.putJourney))
	mux.HandleFunc("GET /api/discovery/items", need(auth.PermReview, s.listDiscovered))
	mux.HandleFunc("GET /api/discovery/items/{id}", need(auth.PermReview, s.getDiscovered))
	mux.HandleFunc("POST /api/discovery/items/{id}/approve", need(auth.PermReview, s.approveDiscovered))
	mux.HandleFunc("POST /api/discovery/items/{id}/reject", need(auth.PermReview, s.setDiscoveredStatus("rejected")))
	mux.HandleFunc("POST /api/discovery/items/{id}/reopen", need(auth.PermReview, s.setDiscoveredStatus("pending")))
	mux.HandleFunc("POST /api/discovery/items/{id}/changes", need(auth.PermReview, s.resolveChanges))
	mux.HandleFunc("POST /api/discovery/bulk", need(auth.PermReview, s.bulkDiscovered))
	mux.HandleFunc("GET /api/discovery/sources", need(auth.PermReview, s.listSources))
	mux.HandleFunc("PUT /api/discovery/sources/{name}", need(auth.PermReview, s.putSource))

	mux.HandleFunc("GET /api/discovery/items/{id}/profile", need(auth.PermReview, s.discoveredProfile))
	mux.HandleFunc("GET /api/fs/{type}/{id}/profile", need(auth.PermInventoryRead, s.factSheetProfile))

	// Connections: adapters, settings, tests and runs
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

	// Collectors: managed by administrators, used by agents
	mux.HandleFunc("GET /api/collectors", need(auth.PermReview, s.listCollectors))
	mux.HandleFunc("POST /api/collectors", need(auth.PermCollectors, s.createCollector))
	mux.HandleFunc("PUT /api/collectors/{id}", need(auth.PermCollectors, s.updateCollector))
	mux.HandleFunc("DELETE /api/collectors/{id}", need(auth.PermCollectors, s.deleteCollector))
	mux.HandleFunc("POST /api/collectors/{id}/join-code", need(auth.PermCollectors, s.rejoinCollector))
	// Probes: enrolment keys and hosts, managed by administrators
	mux.HandleFunc("GET /api/probes", need(auth.PermReview, s.listProbes))
	mux.HandleFunc("POST /api/probe-keys", need(auth.PermCollectors, s.createProbeKey))
	mux.HandleFunc("POST /api/probe-keys/{id}/revoke", need(auth.PermCollectors, s.revokeProbeKey))
	mux.HandleFunc("PUT /api/probes/{id}", need(auth.PermCollectors, s.updateProbe))
	mux.HandleFunc("DELETE /api/probes/{id}", need(auth.PermCollectors, s.deleteProbe))
	mux.HandleFunc("POST /api/probes/actions", need(auth.PermCollectors, s.probeActions))
	mux.HandleFunc("GET /api/agent-groups", need(auth.PermReview, s.listGroups))
	mux.HandleFunc("POST /api/agent-groups", need(auth.PermCollectors, s.saveGroup))
	mux.HandleFunc("PUT /api/agent-groups/{id}", need(auth.PermCollectors, s.saveGroup))
	mux.HandleFunc("DELETE /api/agent-groups/{id}", need(auth.PermCollectors, s.deleteGroup))
	mux.HandleFunc("GET /api/deployments", need(auth.PermReview, s.listDeployments))
	mux.HandleFunc("GET /api/deployments/{id}", need(auth.PermReview, s.getDeployment))
	mux.HandleFunc("POST /api/deployments", need(auth.PermCollectors, s.createDeployment))
	mux.HandleFunc("POST /api/deployments/{id}/start", need(auth.PermCollectors, s.startDeployment))
	mux.HandleFunc("POST /api/deployments/{id}/cancel", need(auth.PermCollectors, s.cancelDeployment))
	mux.HandleFunc("POST /api/host-keys/forget", need(auth.PermCollectors, s.forgetHostKey))
	mux.HandleFunc("POST /api/collector/deployments/{id}", agentOnly(s.agentDeploymentReport))
	mux.HandleFunc("GET /api/probe/install.ps1", s.probeWindowsInstaller)
	mux.HandleFunc("GET /api/probe/packages", need(auth.PermReview, s.probePackages))
	mux.HandleFunc("GET /api/probe/config", probeOnly(s.probeConfig))
	mux.HandleFunc("POST /api/probe/commands/{id}", probeOnly(s.probeAck))
	mux.HandleFunc("POST /api/probe/enrol", s.probeEnrol)
	mux.HandleFunc("POST /api/probe/challenge", s.probeChallenge)
	mux.HandleFunc("POST /api/probe/token", s.probeTokenIssue)
	mux.HandleFunc("GET /api/probe/download/{os}/{arch}", s.probeDownload)
	mux.HandleFunc("GET /api/probe/install.sh", s.probeInstallScript)
	mux.HandleFunc("POST /api/collector/join", s.agentJoin)
	mux.HandleFunc("POST /api/collector/challenge", s.agentChallenge)
	mux.HandleFunc("POST /api/collector/token", s.agentToken)
	mux.HandleFunc("GET /api/collector/config", agentOnly(s.agentConfig))
	mux.HandleFunc("POST /api/collector/runs", agentOnly(s.agentReportRun))
	mux.HandleFunc("POST /api/collector/tests/{id}", agentOnly(s.agentTestResult))

	// API tokens and service accounts
	mux.HandleFunc("GET /api/tokens", need(auth.PermTokens, s.listTokens))
	mux.HandleFunc("POST /api/tokens", need(auth.PermTokens, s.createToken))
	mux.HandleFunc("DELETE /api/tokens/{id}", need(auth.PermTokens, s.revokeToken))
	mux.HandleFunc("POST /api/service-accounts", need(auth.PermTokens, s.createServiceAccount))

	// SCIM 2.0 (RFC 7643/7644): reserved for the identity-management integration.
	mux.HandleFunc("/scim/v2/", s.scimNotYet)

	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { writeErr(w, http.StatusNotFound, "no such endpoint") })
	mux.Handle("/", s.static())
}
