# Security checks

Checks that run on a schedule and make findings on the records they are about, ranked by what depends on them like every finding. **All are off until an administrator turns them on**, under **Admin → Security data → Security checks**.

| Check | What it does | What leaves Taisclann |
| --- | --- | --- |
| **Certificates and TLS** | Connects to port 443 of each public DNS name (or every name, if you choose) and reads its certificate | A TLS connection to each name |
| **DNS takeover** | Looks up the target of each CNAME record | DNS lookups |
| **OSV** | Sends the packages the probe found on Debian, Ubuntu and Alpine servers to the OSV vulnerability database | Package names, versions and the distribution, to api.osv.dev |
| **Trivy** | Container images, from the optional scanner container | Nothing from Taisclann: the scanner pulls images from your registry |
| **Nuclei** | Public web names, from the optional scanner container | Nuclei's requests to each public name |

## Findings

| Finding | Severity |
| --- | --- |
| Certificate has expired; certificate does not match the name; certificate expires within two weeks | High |
| Certificate is not trusted (self-signed, or missing its intermediate); expires within a month; TLS 1.0 or 1.1 accepted | Medium |
| DNS name could be taken over: a CNAME to a cloud service name that no longer exists (Azure App Service, Traffic Manager, S3, Heroku, GitHub Pages and others) | High |
| A CNAME to a name that does not exist, elsewhere | Medium |
| Installed packages have known vulnerabilities (OSV): 20 or more | High; fewer: medium |
| Image has critical or high vulnerabilities (Trivy): any critical | High; high only: medium |
| Web scan found weaknesses (Nuclei): high or critical | High; medium: medium |

A name with nothing listening on 443 is not a finding. Each run replaces the results of the checks it ran; a check that fails keeps its earlier results and says why under Security checks. Findings go to webhooks, chat and tickets like any other ([INTEGRATIONS.md](INTEGRATIONS.md)).

## Settings

- **Names to check**: public names only (DNS records whose visibility is *Public*), or all names, if Taisclann can reach your internal ones.
- **Run every**: 1 to 720 hours, 24 by default. **Run now** runs them at once.
- OSV's address can be changed with `osvUrl` (`PUT /api/checks`), for a mirror.

## The scanner container: Trivy and Nuclei

Trivy and Nuclei are separate tools with large, changing rule sets, so they run in their own container rather than in Taisclann, and send their results in (`POST /api/checks/results`, with an API token that has `ingest:write`).

The container is a sandbox: no Docker socket or host folders, a read-only root, no Linux capabilities, no privilege escalation, memory, CPU and process limits, and a scratch cache that goes with the container. It needs only an outbound network: to your registry, to the public names, and to Taisclann.

1. Make an API token with **inventory:read** and **ingest:write** (Admin → API tokens) and put it in `./secrets/scanner-token`.
2. List the images to scan, one per line: `registry.example.org/portal:1.4 = portal-web-01` (a server's name) or `registry.example.org/api:2 = application:Patient Portal` (another type). Put them in `SCAN_IMAGES` (in `.env` or the compose file). Set `SCAN_NUCLEI=true` to scan the public names too.
3. Build and start it:

```sh
docker build --target scanner -t taisclann-scanner .
docker compose -f docker-compose.yml -f docker-compose.scanners.yml up -d scanner
```

If Taisclann uses its self-signed certificate, give the scanner that certificate (`TAISCLANN_SCANNER_CA_FILE`) and an address the certificate names, or put Taisclann behind a trusted certificate.

**Nuclei sends real requests** to every public name in the register, at 20 requests a second by default (`NUCLEI_RATE`). Scan only names you own, tell whoever runs them first, and expect your web application firewall to notice. The Trivy and Nuclei versions are pinned in the Dockerfile (`TRIVY_IMAGE`, `NUCLEI_IMAGE`); rebuild to update them.

## API

| Method | Path | Permission |
| --- | --- | --- |
| GET, PUT | `/api/checks` (settings, last run, result counts) | settings:manage |
| POST | `/api/checks/run` | settings:manage |
| POST | `/api/checks/results` `{tool: trivy|nuclei, type, target, results}` | ingest:write |
