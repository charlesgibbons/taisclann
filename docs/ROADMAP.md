# Roadmap

Planned work, in the order it is expected to ship, towards a **trial launch at 0.6.5**. Issues and pull requests are welcome. What has already shipped is in [CHANGELOG.md](../CHANGELOG.md); a summary is at the end.

## 0.5.5: foundations

- **DuckDB 2.0.** The Go driver with DuckDB 2.0, with the SQL changes it brings checked against the whole test suite. Existing database files stay readable and writable; new databases use DuckDB 2.0's storage format, which older versions cannot read. A backup is taken before the first start on a new version.
- **Key rotation built in:** re-encrypt the database into a new file under a new key (`COPY FROM DATABASE`), then swap, with the old file kept until you remove it.
- **Scheduled encrypted backups,** to a folder or object storage, kept for as many days as you choose, each checked after it is written.
- **Field-level encryption** for especially sensitive attributes, marked in the metamodel and encrypted again under their own key.
- **TypeScript 7** for the front end.

## 0.5.6: identity and API

- **Multi-factor sign-in for password accounts:** authenticator codes (TOTP) with recovery codes, then passkeys (WebAuthn). Required for administrators if you choose, and for the emergency administrator when passwords are off.
- **An OpenAPI specification** for the whole API, checked against the real routes in CI.
- **Two-way sync** with ServiceNow CMDB and Jira Service Management Assets: changes approved in Taisclann written back, changes made there brought in for review, with which side wins set per field.

## 0.5.7: a truer graph and better discovery

- **Redundancy in the intent graph:** record that an application needs *one of* several servers, so losing one shows it *at risk* rather than *affected*.
- **New sources:** OpenTelemetry (dependencies seen in traces), Terraform state (infrastructure linked to code), Active Directory and AD DNS, Axonius and Flexera.
- **Discovery quality:** the review queue ranked by what is at stake; a fact sheet's sources, with a way to split records merged in error; which source is trusted first, per field.
- **Continuous security checks:** TLS and certificate posture of public names, software versions against the OSV database, DNS names that could be taken over, and optional Trivy and Nuclei scans run in sandboxed containers, all as findings.

## 0.5.8: working together, and running it as a service

- **Surveys** asking owners to confirm or complete their fact sheets.
- **Comments and subscriptions** on fact sheets, and **saved views**.
- **A front end for `taisclann-control`**, for running Taisclann as a managed service.
- **Plain-English questions** answered by the customer's own AI model, over the Ask tools.

## 0.6.5: trial launch

- The name settled, and the rename done if it changes.
- A website, and a docs site built from `docs/` and the OpenAPI specification.
- A quick-start guide, a demo instance with the Example Acute Trust, a tested upgrade path from 0.6.5 onwards, a way for trial users to send feedback, an independent security review, and a list of known limitations.

## Already done

- **The register:** 13 fact sheet types and an editable metamodel, the organisation tree with levels you name, business capabilities, lifecycle dates, reports (capability maps, lifecycle roadmaps), completeness scores, the dependency graph, imports from any spreadsheet, exports (JSON, CSV, GraphML, and files for ServiceNow, Jira Assets, TOPdesk and iTop), starter packs.
- **Security and access:** an encrypted database with keys kept locally, in HashiCorp Vault or in AWS KMS; roles and permissions; a full audit log; single sign-on with several identity providers, groups mapped to roles, multi-factor sign-in required where the provider reports it, and passwords turned off apart from an emergency administrator; SCIM 2.0 provisioning ([SSO.md](SSO.md), [SCIM.md](SCIM.md)).
- **Discovery:** collectors with sealed secrets, the review queue with provenance, the ingest API and API tokens, the server probe (deployed over SSH, or by package), and connections to Microsoft Entra ID, Okta, Google Workspace, Microsoft 365 usage, Intune, Jamf Pro, Defender for Endpoint, Configuration Manager, Lansweeper, ServiceNow, TOPdesk, Jira Service Management Assets, iTop, Freshservice, BMC Helix, AWS, Azure, Google Cloud, Steampipe, Cartography, VMware vCenter, Hyper-V and SCVMM, Kubernetes, GitHub, GitLab, Azure DevOps, NHS ODS, any REST API, files, and vendors' MCP servers ([DISCOVERY.md](DISCOVERY.md), [INTEGRATIONS.md](INTEGRATIONS.md)).
- **Findings:** end of life, support dates, patching, exposure, exploited vulnerabilities (endoflife.date, CISA KEV, NVD), licences, ownership, recovery objectives, clinical safety cases, unsanctioned SaaS and dangling DNS, ranked by what depends on each record ([SECURITY_DATA.md](SECURITY_DATA.md)).
- **The intent graph:** impact and dependency answers with their reasons, the Ask page, and the MCP server for AI assistants ([INTENT_GRAPH.md](INTENT_GRAPH.md), [MCP.md](MCP.md)).
- **Integrations:** webhooks, Teams, Slack, PagerDuty, Splunk, Microsoft Sentinel, ServiceNow and Jira tickets both ways, alerts in from Splunk, Sentinel and monitoring, and the Splunk asset lookup.
- **Running it:** Docker Compose, a Helm chart, OpenTofu for AWS, Azure, Google Cloud, Civo and OVH, and the control plane for running it as a service ([SAAS.md](SAAS.md)).
