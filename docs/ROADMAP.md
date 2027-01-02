# Roadmap

Planned work, in the order it is expected to ship, towards a **trial launch at 0.6.5**. Issues and pull requests are welcome. What has already shipped is in [CHANGELOG.md](../CHANGELOG.md); a summary is at the end.

## 0.5.8: working together, and running it as a service

- **Surveys** asking owners to confirm or complete their fact sheets.
- **Comments and subscriptions** on fact sheets, and **saved views**.
- **A front end for `taisclann-control`**, for running Taisclann as a managed service.
- **Plain-English questions** answered by the customer's own AI model, over the Ask tools.
- **Approved or not, for everything:** every fact sheet type gets an approval status (approved, under review, not approved, unknown), set by people or by rules. Anything in use that is not approved (a server, a SaaS app, an AI agent, an MCP server) is a finding, and the review queue marks discovered items that match nothing approved.
- **AI agents and MCP servers discovered:** two new fact sheet types, found from OpenTelemetry traces (the GenAI and MCP conventions), Entra ID and Okta app consents and service principal sign-ins, MCP and gateway logs, and the probe. Rogue or unapproved agents and servers are flagged, with what data they can reach. See [AI_AGENT_DISCOVERY.md](AI_AGENT_DISCOVERY.md).

## 0.6.5: trial launch

- The name settled, and the rename done if it changes.
- A website, and a docs site built from `docs/` and the OpenAPI specification.
- A quick-start guide, a demo instance with the Example Acute Trust, a tested upgrade path from 0.6.5 onwards, a way for trial users to send feedback, an independent security review, and a list of known limitations.

## Already done

- **The register:** 13 fact sheet types and an editable metamodel, the organisation tree with levels you name, business capabilities, lifecycle dates, reports (capability maps, lifecycle roadmaps), completeness scores, the dependency graph (with redundancy: records that need one of several), imports from any spreadsheet, exports (JSON, CSV, GraphML, and files for ServiceNow, Jira Assets, TOPdesk and iTop), starter packs.
- **Security and access:** an encrypted DuckDB 2.0 database with keys kept locally, in HashiCorp Vault or in AWS KMS; roles and permissions; a full audit log; single sign-on with several identity providers, groups mapped to roles, multi-factor sign-in required where the provider reports it, and passwords turned off apart from an emergency administrator; SCIM 2.0 provisioning ([SSO.md](SSO.md), [SCIM.md](SCIM.md)); sensitive attributes encrypted again and masked, scheduled encrypted backups, and key rotation ([DATA_PROTECTION.md](DATA_PROTECTION.md)); two-step sign-in for password accounts with authenticator apps, passkeys and recovery codes, required for administrators if you choose ([TWO_STEP_SIGN_IN.md](TWO_STEP_SIGN_IN.md)).
- **Discovery:** collectors with sealed secrets, the review queue with provenance and ranked by what is at stake, source trust order per field, splitting records merged in error, the ingest API and API tokens, the server probe (deployed over SSH, or by package), and connections to Microsoft Entra ID, Okta, Google Workspace, Microsoft 365 usage, Intune, Jamf Pro, Defender for Endpoint, Configuration Manager, Lansweeper, ServiceNow, TOPdesk, Jira Service Management Assets, iTop, Freshservice, BMC Helix, AWS, Azure, Google Cloud, Steampipe, Cartography, VMware vCenter, Hyper-V and SCVMM, Kubernetes, GitHub, GitLab, Azure DevOps, NHS ODS, OpenTelemetry, Terraform state, Active Directory and AD DNS, Axonius and Flexera One, any REST API, files, and vendors' MCP servers ([DISCOVERY.md](DISCOVERY.md), [INTEGRATIONS.md](INTEGRATIONS.md)).
- **Findings:** end of life, support dates, patching, exposure, exploited vulnerabilities (endoflife.date, CISA KEV, NVD), licences, ownership, recovery objectives, clinical safety cases, unsanctioned SaaS and dangling DNS, ranked by what depends on each record ([SECURITY_DATA.md](SECURITY_DATA.md)).
- **The intent graph:** impact and dependency answers with their reasons, the Ask page, and the MCP server for AI assistants ([INTENT_GRAPH.md](INTENT_GRAPH.md), [MCP.md](MCP.md)).
- **Integrations:** webhooks, Teams, Slack, PagerDuty, Splunk, Microsoft Sentinel, ServiceNow and Jira tickets both ways, ServiceNow CMDB and Jira Assets kept in step both ways, alerts in from Splunk, Sentinel and monitoring, and the Splunk asset lookup.
- **Security checks:** certificates and TLS of public names, DNS names that could be taken over, server packages against OSV, and Trivy and Nuclei in a sandboxed scanner container, all as findings ([SECURITY_CHECKS.md](SECURITY_CHECKS.md)).
- **The API:** described in OpenAPI 3.1 at `/api/openapi.yaml`, checked against the routes in CI ([API.md](API.md)).
- **Running it:** Docker Compose, a Helm chart, OpenTofu for AWS, Azure, Google Cloud, Civo and OVH, and the control plane for running it as a service ([SAAS.md](SAAS.md)).
