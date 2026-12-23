# Changelog

Notable changes to Taisclann. Versions follow [semantic versioning](https://semver.org); until 1.0, a minor version (0.x) can include changes that need action when upgrading, and its notes say what.

## [0.1.0] - 2026-12-23

The first release.

### The register

- Fact sheets for applications, interfaces, databases, servers, network devices, cloud accounts, environments, DNS records, SaaS, licences, providers, organisations and business capabilities, with completeness scores. The metamodel is editable in the UI and never rejects extra attributes.
- Lifecycle dates with automatic status, and reports: capability map, application × organisation matrix, lifecycle roadmap and technology risk over time.
- An interactive dependency graph with impact and downstream views.
- Environments, DNS and naming conventions, with a wizard that creates a correctly named server, its DNS record and its relations.
- Findings: hygiene and risk checks over the register.
- Bulk import (CSV and JSON) and exports for ServiceNow, other service management tools, GraphML and a full JSON bundle.

### Discovery

- An adapter SDK and adapters for Microsoft Entra ID, Cartography, Steampipe, any REST API, and CSV, JSON or YAML files.
- A six-step set-up wizard with a live test and a preview, including environment rules.
- Collector agents that join with a one-time code and only connect out. Secrets are sealed in the browser to the collector that uses them.
- Review before anything reaches the register, with provenance for every attribute. Values set by people or other sources are never overwritten without review.
- Application profiles: patching, usage and its trend, departments, functions, interactions and sources.
- Protection against broken runs: a run that suddenly sees far fewer items flags nothing as gone.
- A lab of fake sources, and an end-to-end test of discovery against it that runs in CI.

### Security

- Encrypted at rest (AES-256-GCM DuckDB) and served only over TLS.
- Local accounts and OpenID Connect single sign-on, roles from 15 permissions, an audit log, and scoped, expiring API tokens.
- Password recovery from the command line on the host when no administrator can sign in.
- One container image: non-root, read-only root filesystem, no capabilities.

### Known limitations

- One Taisclann process per database: no clustering yet.
- Discovery adapters have been tested against the lab and emulated sources, not yet against production tenants. Reports of how they behave against real estates are very welcome.
- SCIM provisioning is not available yet (see the roadmap).
