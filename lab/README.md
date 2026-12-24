# The Taisclann lab

A fake estate for trying discovery end to end, in containers, with no cloud accounts or real systems.

It is the same fictional organisation as Taisclann's sample data, **Example NHS Trust**, whose systems appear in several sources at once, as real ones do. `portal-prd-web01` is in the cloud inventory, the asset tool and the patch report, each with slightly different details. That overlap is what exercises matching, provenance, changes to review, environment rules and "no longer seen".

| Lab service | Stands in for | Taisclann adapter |
|---|---|---|
| `lab-steampipe` | Steampipe: AWS EC2 and RDS, Azure VMs (Postgres with tables shaped like the plugins') | Steampipe |
| `lab-neo4j` | A Cartography graph: AWS account, instances, RDS, DNS; Azure subscription and VMs | Cartography |
| `lab-mock` `/assets` | An asset tool such as Lansweeper: servers and the applications on them | REST API |
| `lab-mock` `/graph` | Microsoft Graph: Entra ID's enterprise apps, users' departments and sign-ins, and Intune's detected software | Entra ID, Intune |
| `lab-mock` `/servicenow` | A ServiceNow CMDB: on-premises servers (and a retired one), applications, business applications, a database, what runs on what | ServiceNow |
| `lab-mock` `/lansweeper` | A Lansweeper site: servers, a switch, a firewall, an access point and ward PCs | Lansweeper |
| `lab-mock` `/jamf` | Jamf Pro: Digital Services' Macs and their apps | Jamf Pro |
| `lab-mock` `/okta` | Okta: Payroll and a Learning Hub only Okta knows about | Okta |
| `lab-mock` `/vcenter` | vCenter: the EPR servers and the rota test server on two ESXi hosts | VMware vCenter |
| `collector-inputs/lab/hyperv.json` | A Hyper-V export, as the PowerShell script writes it | Hyper-V or SCVMM |
| `lab-mock` `/github` | GitHub: the trust's repositories, linked to Patient Portal and Integration Engine | GitHub |
| `lab-mock` `/ods` | NHS ODS: the fictional trust RZZ and its two hospitals | NHS Organisation Data Service |
| `collector-inputs/lab/applications.csv` | The applications register spreadsheet (UK dates, a row with no ID) | File |
| `collector-inputs/lab/patch-report.csv` | A patch report exported with semicolons | File |

Use it with a test instance of Taisclann: it adds fictional servers and applications to the register. An instance that holds only the sample data is fine.

**The passwords below are fixed and public, and the lab speaks plain HTTP inside Docker. Never expose these services or use these settings for real systems.**

## Start it

From your `taisclann` folder:

```sh
docker compose up -d --build taisclann
lab/world.sh base
```

`world.sh` starts the lab's services if they aren't running, writes the estate for a state and loads it into the fake Steampipe and Neo4j. Neo4j takes about half a minute to start the first time; the script waits for it.

## Connect the sources

### Option A: through the wizard (recommended: it tests the wizard too)

1. In Taisclann, under **Administration → Collectors**, add a collector called `lab`, then join and start it, using the commands the page shows for "On the Docker host that runs Taisclann":
   ```sh
   docker compose -f docker-compose.yml -f docker-compose.collector.yml run --rm collector join https://taisclann:8443
   docker compose -f docker-compose.yml -f docker-compose.collector.yml up -d collector
   ```
2. Under **Environments**, add **Development** with code `dev` (the sample data has Production `prd` and Staging `stg`), so the naming rule can place `bi-dev-app01`.
3. Under **Discovery → Connect a source**, add each connection on the `lab` collector:

| Adapter | Settings |
|---|---|
| **REST API** | Base URL `http://lab-mock:8080`, Authentication `bearer`, Token `lab-asset-token`, Advanced → Allow plain http. *Requests and mapping:* copy the `definition` from `lab-assets` in [`collector.lab.yaml`](collector.lab.yaml). |
| **Microsoft Entra ID** | Tenant ID `11111111-2222-3333-4444-555555555555`, Client ID `lab-client-id`, Client secret `lab-client-secret`. Advanced: sign-in endpoint `http://lab-mock:8080/login`, Graph endpoint `http://lab-mock:8080/graph`. |
| **Steampipe** | Host `lab-steampipe`, Port `5432`, Password `lab-steampipe-password`, TLS `disable`, presets `aws_ec2_instance`, `aws_rds_db_instance`, `azure_compute_virtual_machine`. |
| **Cartography** | Neo4j URL `http://lab-neo4j:7474`, Password `lab-neo4j-password`, clouds `aws` and `azure`. |
| **ServiceNow CMDB** | Instance URL `http://lab-mock:8080/servicenow`, Authentication `basic`, user `lab-sn-user`, password `lab-sn-password`, Advanced → Allow plain http. |
| **Lansweeper** | Personal access token `lab-lansweeper-token`, Site ID `lab-site-1`. Advanced: API URL `http://lab-mock:8080/lansweeper`, Allow plain http. |
| **Microsoft Intune** | As Entra ID: Tenant ID `11111111-2222-3333-4444-555555555555`, Client ID `lab-client-id`, Client secret `lab-client-secret`, and the same two Advanced endpoints. |
| **Jamf Pro** | Jamf Pro URL `http://lab-mock:8080/jamf`, API client ID `lab-jamf-client`, secret `lab-jamf-secret`, Advanced → Allow plain http. |
| **Okta** | Domain `http://lab-mock:8080/okta`, API token `lab-okta-token`, Advanced → Allow plain http. |
| **VMware vCenter** | Address `http://lab-mock:8080/vcenter`, user `lab-vc-reader@vsphere.local`, password `lab-vc-password`, Advanced → Allow plain http. |
| **Hyper-V or SCVMM** | Export file `/data/inputs/lab/hyperv.json`. |
| **GitHub** | Organisation `example-trust`, token `lab-github-token`, Advanced → API URL `http://lab-mock:8080/github` and Allow plain http. |
| **NHS Organisation Data Service** | ODS code `RZZ`, Advanced → API URL `http://lab-mock:8080/ods/ORD/2-0-0` and Allow plain http. |
| **CSV file** (twice) | Where is the file? *A collector reads files from a folder.* Pattern `/data/inputs/lab/applications.csv` and `/data/inputs/lab/patch-report.csv`, with the advanced mappings from `lab-app-register` and `lab-patch-report` in `collector.lab.yaml`. |

On the **Preview** step, choose *Work it out per item* with *environment codes in names*, and see the servers land in Production, Staging and Development.

### Option B: everything at once, from a configuration file

[`collector.lab.yaml`](collector.lab.yaml) holds all six connections for a standalone collector. Its connections appear in Taisclann as *managed in a configuration file*.

1. Create the folder for its secrets (`mkdir -p collector-secrets`; it is kept out of Git). Under **Administration → API tokens**, create a service account with the **Discovery collector** role and a token, and save the token as `collector-secrets/collector_token`.
2. Copy Taisclann's certificate: `docker compose cp taisclann:/data/tls/self-signed.crt collector-secrets/taisclann-ca.crt`
3. Check that every connection can reach its source, then run them all once (run it again after each change of state):
   ```sh
   lab/collect.sh -check
   lab/collect.sh
   ```
   `lab/collect.sh -once -connection lab-entra` runs just one. If Docker names your network differently (see `docker network ls`), set `LAB_NETWORK` to its name.

## Things to try

**After the first runs (`base`):**
- **Discovery → To review** has about 65 items. Some propose **Link to** existing fact sheets from the sample data (`epr-prd-app01`, Patient Portal, Clinical Services); the rest are new.
- Open **Patient Portal**: its profile combines three sources: active users and departments from Entra ID, the patch date from the spreadsheet, and the servers it runs on, with their patch dates, from the asset tool.
- **Board Reporting** is installed on Finance's PCs (Intune) and Digital Services' Macs (Jamf): its profile adds them up, with the versions in use and departments by device. The *Electronic Patient Record Client* that Intune reports doesn't match the register's *Electronic Patient Record* by name: link it, or keep it separate, as you'd decide for real.
- The CMDB's **Electronic Patient Record** business application links to the sample fact sheet; its retired mail server and Lansweeper's ward PCs are left out; Lansweeper adds a switch, a firewall and an access point as **network devices**.
- **Payroll** and **Rota Planner** arrive as an application from one source and SaaS from another. Decide which is right and reject the other.
- The register's row with no **App ID** is skipped, and `i-0a55ee55ee55ee555` has no Name tag, so it arrives under its instance ID.
- Select all and **Approve as proposed**: the same server from three sources becomes one fact sheet, with each field showing its source.
- **Changes to review** shows where sources disagree with the sample data, or with each other: Steampipe says `Linux/UNIX` where the asset tool says `Ubuntu 22.04`. Trust a source for a field under the connection's **Review** settings, and its value wins from then on.

**`lab/world.sh changed`, then run the connections again:**
- `portal-prd-web01` is resized and has an OS update; three servers were patched this week; Payroll's supplier is renamed; more clinical staff use Patient Portal; every PC moves to the new EPR client, and the Macs get a Board Reporting update.
- Values discovery set are updated. Values a person set are queued under **Changes to review**. The Patient Portal usage trend gains a point.

**`lab/world.sh removed`:**
- `api-stg-app01` and `rota-tst-app01` are decommissioned, and Old Rota leaves the register. They appear under **No longer seen**, and their connections' runs show them.

**`lab/world.sh broken`:**
- The asset tool, the cloud inventory and Lansweeper return only a fraction of the estate, as after a lost permission. Their runs are marked **Far fewer items than before**, with a warning, and nothing is marked as no longer seen. The other sources carry on normally.

**`lab/world.sh base`** puts everything back.

**Also try:**
- A wrong secret in the wizard, such as Entra ID client secret `wrong`. The test fails at the sign-in check.
- Pausing a connection, **Run now**, **Duplicate** and **Delete**.
- Stopping the collector (`docker compose -f docker-compose.yml -f docker-compose.collector.yml stop collector`). After an hour it appears under **Findings** as offline.

## The automated test

`lab/e2e.sh` (or `make lab-test`) does all of the above unattended and checks the results. It starts a throwaway Taisclann, sets it up, runs every connection through `base`, `changed`, `removed` and `broken`, and fails if anything is off, for example:

- a connection fails
- a server appears twice
- Patient Portal's profile is missing a source
- the retired items aren't flagged
- a broken run flags anything

CI runs it on every push.

It runs as a separate Compose project (`taisclann-e2e`), with no published port and its own key and data, all deleted afterwards. Your own Taisclann keeps running untouched, but the test does change the lab's files: it leaves the lab in `base`. It builds the image from your folder first, so it always tests the code you have. `NO_BUILD=1` skips that, and `KEEP=1 lab/e2e.sh` leaves the test instance running to look at.

## How it works

- [`world.py`](world.py) defines the estate and its four states, and writes each source's data: JSON for the mock APIs, SQL for the fake Steampipe, Cypher for Neo4j, and the CSV files. Standard-library Python, run in a container by `world.sh`.
- [`e2e.py`](e2e.py) holds the automated test's checks. It takes the expected answers from `world.py`.
- [`mock_server.py`](mock_server.py) serves the asset tool and Microsoft Graph from those files, re-reading them on every request, with Graph's `@odata.nextLink` paging and the token endpoint.
- To add a source or a scenario, add it to `world.py`: every source reads the same estate, so new data stays consistent across them.

## Stop it

```sh
docker compose -f docker-compose.yml -f docker-compose.collector.yml -f docker-compose.lab.yml stop lab-mock lab-steampipe lab-neo4j collector
```

The fake Steampipe keeps its tables in memory, so run `lab/world.sh` again after restarting it.
