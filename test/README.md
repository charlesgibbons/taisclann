# Test harness

Automated tests for the rows of the Taisclann test plan that can run without
real systems. Everything runs in containers: you need Docker and nothing else.

```
make test-all          # every layer, about 20–30 minutes
make test-app          # the app with its mocks, in three browser engines
make test-security     # Trivy, ZAP baseline, gitleaks
make test-pester       # the PowerShell export scripts
make test-upgrade      # upgrade from the previous release, backup and restore
```

Results go to `test/results/`:

| File | What it holds |
| --- | --- |
| `summary.md` | One line per test plan row (T01…): passed, failed or skipped |
| `plan.json` | The same, with every test behind each row and why it failed |
| `report.html` | The pytest report, with each failure in full |
| `trivy.txt`, `zap/zap.html`, `gitleaks.txt` | The security scanners' own reports |
| `pester.txt`, `pester.xml` | The PowerShell tests |
| `upgrade/` | The upgrade run, including the wrong-key log |

On GitHub the **Test harness** workflow runs the same layers on every push,
weekly (for new CVEs and browser releases), and on demand. It writes the
summary on the run's page and keeps `test/results/` as an artifact for 14 days.

## What runs where

`docker-compose.test.yml` starts Taisclann and its mocks sharing one network
namespace, so the browser, Taisclann and the mocks all use the same
`localhost` addresses. None of them is published on your Mac, so the harness
can run while your own Taisclann or the lab is up:

| Address | What |
| --- | --- |
| https://localhost:8443 | Taisclann under test (encrypted DuckDB, a set-up token) |
| https://localhost:9443 | A second Taisclann with a 30-second idle limit and 75-second sessions |
| http://127.0.0.1:8080 | `mocks/idp.py`: an OpenID Connect provider; each path is its own issuer (an IP address, as WebKit would apply Taisclann's HSTS to `localhost`) |
| http://localhost:8081 | WireMock, with the stubs in `wiremock/mappings/harness.json` |
| (no port) | A collector agent, which joins with the code the tests leave in `.shared/` |

The tests run in the runner image (`harness/Dockerfile`: Python, Playwright
with Chromium, Firefox and WebKit, axe-core).

| Layer | Files | Plan rows |
| --- | --- | --- |
| Set-up, accounts, roles, tokens, CSRF | `harness/test_00_setup.py`, `test_accounts.py` | T09–T13, T24–T29 |
| Every page in three engines at desktop, tablet and phone sizes; accessibility; keyboard; UK dates | `harness/test_browser.py` | T11, T67–T71, T78 |
| Single sign-on in a real browser: several providers, group-to-role mapping, MFA (amr and acr), linking by email, disabled users, SSO-only with the emergency administrator | `harness/test_sso.py` | T17–T19, T21–T24 |
| Discovery through the collector agent against WireMock: paging, 429 and 503 with Retry-After, 500s, 401, HTML instead of JSON, slow answers, dropped connections, odd rows, APIs that ignore paging | `harness/test_connectors.py` | T37, T39, T41, T54, T66 |
| Importing a spreadsheet in three browsers: an Excel workbook with a title above its table, columns mapped (fields, new fields, a relationship, values), the preview, the review queue, and the columns recognised next time | `harness/test_import.py` | T99 |
| The probe on Linux: the installer fetched with curl pinned to Taisclann's certificate (a wrong pin refused), enrolment, a report, a second run from the installed copy, the host in the review queue, and a revoked key refused | `harness/test_probe.py` | T102 |
| CMDB connections through a real collector against WireMock: TOPdesk, Jira Service Management Assets, iTop, Freshservice and BMC Helix, each signing in its own way, with sealed secrets | `harness/test_products.py` | T105 |
| Cloud connections through a real collector against WireMock: AWS (signed requests) and Azure (Resource Graph) | `harness/test_products.py` | T106 |
| Starter packs: the Example Acute Trust installed, its tree, levels and findings, a changed record kept by removal, then everything removed and the instance as it was; the pet shop installed, searched in the tree and removed in a browser | `harness/test_packs.py` | T111, T112 |
| Webhooks to WireMock: the test event and its signature, a changed record with what depends on it, the delivery log | `harness/test_integrations.py` | T114 |
| The MCP server with an API token: tools listed by scope, search, impact up to a division with special category data, no token refused | `harness/test_integrations.py` | T115 |
| MCP discovery through a real collector against WireMock answering as an MCP server: servers in the review queue, a destructive tool refused | `harness/test_integrations.py` | T116 |
| Ask: the questions offered, the estate query with criticality, conditions and an organisation, and its paths | `harness/test_integrations.py` | T124 |
| Teams, Slack and Splunk HEC integrations to WireMock, each in its own form, with their secrets never shown | `harness/test_integrations.py` | T125 |
| Alerts in: a Splunk alert action matched to a server by its full host name, the finding, the History tab, resolution, and the Splunk asset lookup | `harness/test_integrations.py` | T126 |
| Jira tickets (WireMock answering as Jira): check sign-in, an issue raised for a finding from an alert, shown on the finding, moved to done when resolved | `harness/test_integrations.py` | T127 |
| SCIM provisioning against the mock identity provider: a bad token refused, a user and a group provisioned, single sign-on into the provisioned account with the group's role, disabling by SCIM signing them out at once, deletion, turning SCIM off | `harness/test_scim.py` | T128 |
| Backups on DuckDB 2.0: a backup made while the server runs, checked by opening it with the backup key, listed | `harness/test_data_protection.py` | T130 |
| Sensitive attributes: a field marked sensitive is shown to an administrator and masked for a viewer, in the record and in lists | `harness/test_data_protection.py` | T131 |
| Two-step sign-in: an authenticator app set up, a sign-in needing its code (a wrong one refused), a recovery code working once, an administrator clearing it | `harness/test_mfa.py` | T132 |
| Administrators must use two-step sign-in: a new administrator can reach only their account until they set it up, and cannot remove their last second step | `harness/test_mfa.py` | T133 |
| The sign-in page asks for the second step, refuses a wrong code and takes a recovery code; the account page shows what is left (Chromium) | `harness/test_mfa.py` | T134 |
| The OpenAPI description is served at /api/openapi.yaml and is valid OpenAPI 3.1 | `harness/test_openapi.py` | T135 |
| ServiceNow CMDB both ways (WireMock): sign-in checked, the table read into discovery, and a change to a fact sheet written to the CI with its name | `harness/test_cmdb_sync.py` | T136 |
| Redundancy: an application on two servers in one group is at risk, not affected, when one fails; its needs list the group | `harness/test_graph_quality.py` | T137 |
| Source trust order decides a field between two sources; a fact sheet's sources listed and one split back to review | `harness/test_graph_quality.py` | T138 |
| Security checks off by default; a Trivy report sent for a server becomes a high finding | `harness/test_graph_quality.py` | T139 |
| No secrets in API answers, exports or logs; logs are JSON | `harness/test_zz_secrets.py` | T33, T74, T77 |
| Image vulnerabilities, a ZAP baseline scan, committed secrets | `run.sh` (security) | T72 (baseline only), T73, T74 |
| The SCCM and Hyper-V/SCVMM scripts with every cmdlet mocked, then the Go adapters reading their files | `powershell/Exports.Tests.ps1` | T60, T61 |
| Upgrade from the previous release, restart, wrong key, backup and restore | `upgrade/upgrade.sh`, `harness/test_upgrade.py` | T03, T05–T07 |

Each pytest test names its plan rows with `@pytest.mark.plan("T11")`.

## What still needs people

The harness stands in for systems you don't have in a container. These stay
manual (see the test plan): real identity provider tenants (T14–T16, T04),
real connector systems (T47–T65), real phones and tablets (T68, T69 on
devices), an independent penetration test (T72), and every cloud set-up
(T87–T98). The WireMock stubs are written from the vendors' documentation;
recordings from sandbox accounts (an Okta Integrator org, a ServiceNow PDI, a
GitHub organisation) would make them exact.

## Running parts by hand

With the harness left running (`KEEP=1 test/run.sh app`), run single tests
from the runner image:

```
docker run --rm --network container:$(docker compose -p taisclann-harness -f test/docker-compose.test.yml ps -q taisclann) \
  -v "$PWD/test:/test" -w /test/harness taisclann-test-runner pytest -k sso --browser webkit
```

Stop it with `docker compose -p taisclann-harness -f test/docker-compose.test.yml down -v`.

The upgrade test pulls `ghcr.io/charlesgibbons/taisclann:0.2.0`; while the
package is private, sign in first with `docker login ghcr.io` (a GitHub token
with `read:packages`). `UPGRADE_FROM=0.2.2 make test-upgrade` starts from
another release.

Every password, key and token in this folder is a public test value for
throwaway containers.
