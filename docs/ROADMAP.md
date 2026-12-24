# Roadmap

Ideas and planned work, roughly in priority order. Issues and pull requests are welcome.

## Identity

- **SCIM 2.0 provisioning** (RFC 7643/7644): `/Users` and `/Groups` with a bearer token per identity provider, using the providers' group-to-role mappings (0.2.2), and deprovisioning that ends sessions and revokes API tokens. Tested against Entra ID, Okta and Keycloak.
- **MFA for local accounts:** TOTP, then WebAuthn and passkeys.
- OIDC group claim to role mapping.

## Discovery connectors

Done: the ingest API with approval and provenance; API tokens; the adapter SDK with a shared test harness; collector agents with join codes, signed sign-in and sealed secrets; the set-up wizard with tests, previews and environment rules; adapters for **Microsoft Entra ID**, **Cartography**, **Steampipe**, **REST APIs** and **CSV, JSON or YAML files**; and application profiles. Next, in order:

1. **Intune and Defender for Endpoint**, reusing the Entra connection: devices, installed software, vulnerabilities and patch dates
2. **Active Directory and AD DNS** (tested against a Samba domain controller)
3. **VMware vCenter** (tested against `vcsim`), then Hyper-V/SCVMM
4. **Azure Resource Graph**, for estates without Cartography
5. **ServiceNow CMDB** and **Lansweeper**
6. **Kubernetes** and **OpenTelemetry** (real dependencies from traces)
7. **Terraform state** and **GitHub**, linking applications to code and infrastructure
8. Okta, Google Workspace, AWS direct, Axonius, Flexera, NetBox and licence portals, as demand shows

Also planned for discovery: priority scores for the review queue, a view of which source records were merged into a fact sheet (with "split"), ordering between trusted sources, and a reference catalogue starting from the open endoflife.date dataset.

## Continuous security analysis

New `Analyser` implementations that run on a schedule against listed systems:

- TLS posture of public DNS names and URLs (protocols, certificate expiry, HSTS)
- Software and OS versions checked against vulnerability databases (OSV, NVD and CISA KEV) and end-of-life data
- External exposure of public DNS records, including dangling-record takeover checks
- Optional integration with scanners (Trivy, Nuclei) run in sandboxed containers, with results attached to fact sheets as findings

## Data and integrations

- Outbound sync to ServiceNow (Table API or IRE), Jira Service Management Assets and TOPdesk
- Webhooks on change
- OpenAPI specification
- Key rotation built in (re-encrypting into a new database with `COPY FROM DATABASE`)
- Field-level encryption for especially sensitive attributes
- Scheduled encrypted backups

## Enterprise architecture features (LeanIX-style)

- Surveys that ask owners to confirm or complete their fact sheets
- Lifecycle roadmaps and technology risk timelines
- Business capability maps with application heat maps
- Saved views and reports
- Comments and subscriptions on fact sheets
