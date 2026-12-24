# Security data

Taisclann's **Findings** check the register against what discovery collects and, if you turn them on, three outside sources of security data. This page says what each finding means, where its data comes from, and what leaves your network.

## Findings from discovered data

These need no outside data.

| Finding | Severity | When |
|---|---|---|
| Security updates missing | Medium; High from 10 updates or 20 vulnerabilities | Defender for Endpoint reports updates missing on a server |
| Not patched for over 60 / 120 days | Medium / High | A server's `lastPatched` date, from any source or entered by hand |
| Database reachable from the internet | High | A database's cloud settings allow public connections (`publiclyAccessible` from Steampipe or Cartography) |
| Software with a public exploit | High | Defender for Endpoint reports a public exploit for software found on devices |

## The outside feeds

Open **Administration → Security data**. Each feed is **off** until you turn it on. Feeds are fetched by the Taisclann server, through the proxy in its `HTTPS_PROXY` setting if it has one, once a day and when you press **Refresh now**, and are kept in its encrypted database.

| Feed | What it gives | What it sends out |
|---|---|---|
| [endoflife.date](https://endoflife.date) | When operating systems, databases and common products stop getting security updates | The names of the products found in the register, such as `rhel` or `postgresql`, one request each |
| [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Vulnerabilities being exploited in the wild | Nothing: the whole catalogue is downloaded |
| [NIST National Vulnerability Database](https://nvd.nist.gov) | Published vulnerabilities for a product at a version | The CPE names you set (vendor, product and version) |

### End of life

Taisclann recognises a product from a server's operating system and version, a database's engine and version, an application's name and version, or a cluster's kind and version: Windows Server, Red Hat Enterprise Linux, Ubuntu, Debian, CentOS, Rocky Linux, AlmaLinux, Oracle Linux, Amazon Linux, SUSE Linux Enterprise Server, VMware ESXi, PostgreSQL, MySQL, MariaDB, SQL Server, Oracle Database, MongoDB, Redis, Tomcat, Node.js, PHP, Python and Kubernetes. Where a release has several service packs and the register does not say which is installed, the latest service pack's date is used, so a finding is never early.

A fact sheet with its own *support end* or *end of life from* date uses that instead (it raises the **Out of support** finding).

| Finding | Severity |
|---|---|
| … is past its end of life | High |
| … reaches end of life within six months | Medium |

### Known exploited vulnerabilities

Checked against the CVE IDs in a fact sheet's **CVE IDs** field, which Defender for Endpoint fills for servers and software (and people can fill by hand), and the CVEs the NVD lists for its CPE name. One finding per item, **High**, listing the CVEs, whether any is used in ransomware campaigns, and CISA's remediation date.

### Published vulnerabilities (NVD)

The NVD knows products by **CPE name**, such as `cpe:2.3:a:apache:tomcat`. Names in the register rarely match one by themselves, so a person chooses: under **Products for NVD lookups**, press **Find**, search the NVD's dictionary and choose the product. Taisclann adds the fact sheet's version and asks the NVD which vulnerabilities affect that version. Results are kept for a week.

| Finding | Severity |
|---|---|
| N published vulnerabilities in this version | High if any scores CVSS 9 or more, Medium from 7, otherwise Low |

The NVD allows 5 requests every 30 seconds, so Taisclann waits between them and looks up at most 100 products in one refresh. A free [API key](https://nvd.nist.gov/developers/request-an-api-key) makes it ten times faster; it is stored in the encrypted database and never shown again.

## Without internet access

Tick **No internet access**: nothing is fetched, and you import the files under **Import files** instead, from a machine that can reach them:

- CISA's catalogue: `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
- Each endoflife.date product: `https://endoflife.date/api/<product>.json` (the page lists the products the register needs)

The NVD has no file to import. You can also point each feed at an internal mirror (**Use internal mirrors**).
