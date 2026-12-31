# The Example Acute Trust

The **Example Acute Trust** is a starter pack: a complete, made-up NHS acute trust's IT estate that you can install in a few seconds to see what Taisclann does with a realistic organisation. It has divisions and specialties, clinical and corporate systems, servers, databases, interfaces, suppliers and licences, all joined by the relations that matter, and a set of deliberate problems for Taisclann to find.

Use it to:

- **see Taisclann working** before you load your own estate: the reports, the findings, the dependency graph, the Ask page and impact answers all have something real-looking to show;
- **demonstrate** it to colleagues, a board or a supplier without exposing a real trust's estate;
- **learn the shape of a good register**: which records, relations and fields make impact answers useful;
- **try discovery** against the discovery lab, whose fake sources report the same servers and applications;
- **test** integrations, webhooks and the MCP server against data that behaves like the real thing.

**Nothing in it is real.** Example NHS Trust, its ODS code RZZ, its hospitals, people's job titles, suppliers ("Example Health Systems Ltd" and so on), addresses (example.org) and IP addresses are all invented. RZZ belongs to no real trust. Any resemblance to a real trust's systems is because acute trusts tend to look alike, which is the point.

## Installing and removing it

In **Administration → Starter packs** (settings:manage), choose **Example Acute Trust**. The preview shows what it adds before anything changes: records by type, the organisation levels before and after, the fields it adds and the problems to find. Then **Install**.

- Every record it adds carries a **demo** tag on its fact sheet, so it is never mistaken for your own.
- Dates are counted from the day you install it, so a contract "ending in 45 days" always does.
- **Removing** it deletes the records and relations it added, except records you have changed since and records your own records link to.

You can install it into an empty Taisclann to explore, or beside your own estate for a demonstration, and remove it afterwards. Details are in [PACKS.md](PACKS.md).

## The trust

**Example NHS Trust** (ODS code RZZ) has about 7,300 staff and two sites: **Example General Hospital** and **Example Community Hospital**.

The pack names the organisation's levels **Trust, Portfolio, Division or directorate, Specialty or team, Site**, and builds the tree:

```
Example NHS Trust
├── Example General Hospital (site)
├── Example Community Hospital (site)
├── Clinical Services (Chief Operating Officer)
│   ├── Medicine and Emergency Care: Emergency Department, Acute Medicine, Cardiology,
│   │                                Respiratory Medicine, Elderly Care
│   ├── Surgery and Critical Care: Theatres and Anaesthetics, General Surgery,
│   │                              Trauma and Orthopaedics, Critical Care
│   ├── Women's and Children's: Maternity, Paediatrics, Neonatal Unit
│   └── Clinical Support Services: Pathology, Radiology, Pharmacy, Therapies,
│                                  Outpatients, Medical Physics and Clinical Engineering
└── Corporate Services (Chief Executive)
    ├── Digital Services: Clinical Systems, Infrastructure, Integration, Digital and Identity teams
    ├── Finance
    ├── People
    ├── Estates and Facilities
    ├── Nursing and Quality
    └── Chief Executive's Office
```

The trust records its **SIRO** (the Chief Finance Officer), **Caldicott Guardian** (the Chief Medical Officer) and **Data Protection Officer**.

**Business capabilities** sit in three trees: *Patient care* (patient administration, clinical records, emergency care, diagnostics, medicines management, theatres and surgery, maternity care, patient flow and beds, patient engagement), *Enabling services* (interoperability, identity and access, information and reporting, communication and collaboration) and *Running the trust* (rostering, pay and pensions, learning and development, finance and procurement, estates management).

## What is in it

| Records | How many | Examples |
| --- | --- | --- |
| Organisations | 38 | The trust, two sites, two portfolios, ten divisions and directorates, 23 specialties and teams |
| Business capabilities | 21 | Diagnostics, Medicines management, Patient flow and beds |
| Applications | 21 | Electronic Patient Record, PACS, Radiology Information System, Laboratory Information System, Emergency Department System, ePrescribing, Maternity Record, Bed Management, Integration Engine, Patient Portal, Payroll |
| SaaS | 4 | Email and Collaboration, Learning Hub, and two unapproved tools |
| Interfaces | 8 | ADT feed (HL7 v2), pathology and radiology orders and results (HL7 v2), RIS to PACS worklist (DICOM), appointments to the Portal (FHIR R4), discharge letters to GPs (MESH), NHS number lookups (PDS, FHIR R4) |
| Servers | 24 | `epr-prd-app01`, `pacs-prd-db01`, `portal-prd-web01` (in AWS), `bi-prd-app01` (in Azure) |
| Databases | 5 | EPR clinical database, Laboratory database, PACS index database, portal-db, pharmacy-db |
| Network devices | 4 | Two core firewalls, the HSCN router, the ward wireless controller |
| DNS records | 3 | `portal.example.org`, `old-portal.example.org`, `epr.prod.example.org` |
| Suppliers | 5 | EPR and PAS, RIS and PACS, laboratory system, payroll bureau, rostering |
| Licences | 3 | EPR named users, PACS studies, dictation seats |
| Cloud accounts | 2 | An AWS account for the Patient Portal, an Azure subscription for board reporting |
| Environments | 3 | Production, Staging, Test and development, each with its DNS suffix, network ranges and the naming pattern `{app}-{env}-{role}{nn}` |

**Relations** join them the way a real estate is joined: applications *run on* servers and *depend on* each other (most clinical systems depend on the EPR and the Integration Engine), are *used by* divisions and specialties, *support* capabilities, are *licensed by* licences and *supported by* suppliers; databases *run on* servers or are *hosted in* cloud accounts; interfaces *read from* one system and *send data to* others; organisations are *part of* their parents.

### NHS fields

The pack adds the fields an NHS trust needs, which the Data Security and Protection Toolkit (DSPT) and clinical safety standards ask for:

| Type | Fields |
| --- | --- |
| Organisation | Senior Information Risk Owner (SIRO), Caldicott Guardian, Data Protection Officer |
| Application | Information Asset Owner and Administrator, system manager, clinical safety officer, clinical safety case (DCB0160), DTAC assessment, whether it supports a DSPT essential function, downtime procedure |
| SaaS | Information Asset Owner, essential function |
| Database | Information Asset Owner |

Most clinical systems hold **special category data** and are rated **C1 Business critical**, as they would be in a real trust, so the impact answers show what is at stake.

## Problems to find

The estate has deliberate problems, of the kinds every trust has. Most become **findings** as soon as the pack is installed; others are there for people to notice in the reports and on the Ask page.

| Problem | Where it shows |
| --- | --- |
| The PACS database server, `pacs-prd-db01`, runs Windows Server 2012 R2, out of support | Findings (out of support, unsupported operating system), ranked near the top because PACS is C1 with special category data |
| The dictation server's Windows Server 2016 reaches the end of extended support on 12 January 2027 | Findings (support ending) |
| The EPR's clinical database, holding special category data, is not encrypted at rest | Findings (sensitive data not encrypted) |
| The pharmacy stock database is not encrypted either | Findings |
| The Patient Portal has no technical owner | Its fact sheet (and its completeness score); *who owns it* on the Ask page comes back without a technical owner |
| Bed Management is business critical with no recovery time or recovery point | Findings (no recovery time objective) |
| The Legacy PAS reaches end of life in six months, and Outpatients still uses it | The lifecycle roadmap report; its impact shows Outpatients |
| The maternity system is live with its clinical safety case not started | Its fact sheet's clinical safety case (DCB0160) field |
| 4,200 people use the EPR on 4,000 licences | Findings (licence over-deployed) |
| The payroll bureau's contract ends in 45 days | Findings (contract ending) |
| Two SaaS tools nobody approved, one with no owner | Findings (unsanctioned SaaS, not behind single sign-on) |
| A public DNS name still points at the old portal's address | Findings (DNS record points at an unknown address) |
| The ward wireless controller, which observation tablets and some infusion pumps use, is past its support end | Findings (out of support) |
| `rota-tst-app01` is named as a test server, but the live Rota Planner runs on it, on an unsupported Ubuntu 20.04 | Findings; its impact shows the live rota and the payroll it feeds |

Which findings appear, and their exact dates, depend on the day you install the pack and on the security feeds (endoflife.date, CISA KEV, NVD) if they are on.

## Things to try

**Ask what is at stake.** Open `pacs-prd-db01` and look at its Intent panel, or ask on the Ask page *what depends on it*. It reaches PACS, then Radiology, Medicine and Emergency Care, Surgery and Critical Care, the Diagnostics capability and the trust: C1, special category data, stake 9 out of 10. The worked example in [INTENT_GRAPH.md](INTENT_GRAPH.md) walks through it.

**Ask across the estate.** On the Ask page, choose *Which of them depend on something* and ask which C1 applications depend on a server running Windows Server 2012. Or which divisions rely on a database that is not encrypted at rest.

**Follow the EPR.** The Electronic Patient Record has the most depending on it: the ED system, ePrescribing, maternity, bed management, theatre scheduling and the Patient Portal all depend on it, and its interfaces send patient administration updates to pathology, radiology, ED, maternity and bed management, and discharge letters to GPs. Its impact shows why an EPR outage is a trust-wide incident; *What it needs* shows its servers, the firewall, the Integration Engine, the identity provider, its licence and its supplier.

**Look at a division.** Open **Organisation**, choose Clinical Support Services, and see the applications it uses and owns, including those of Pathology, Radiology and Pharmacy below it, and the findings that reach it.

**See the findings ranked.** The Findings page puts the PACS server and the EPR database above the test and corporate servers, because of what depends on them, not just because of their severity.

**Try discovery.** Start the discovery lab ([lab/README.md](../lab/README.md)) and connect its sources. Its servers and applications share the pack's names, so discovery matches existing records, reports differences for review and finds new ones, as real sources would. The lab's departments (Clinical Services, Digital Services, Finance, HR, Estates, Pharmacy) land on the pack's organisations through their department names.

**Try integrations.** Point a Teams or Slack integration at a test channel and install the pack: the findings it opens arrive with the services at risk. Send a test alert naming `pacs-prd-db01` to an alert source and watch it become a finding ranked by PACS ([INTEGRATIONS.md](INTEGRATIONS.md)).

**Ask an AI assistant.** Connect Claude or another assistant to the MCP server ([MCP.md](MCP.md)) and ask, in plain words, what would happen if the PACS database server failed, or who to call about the EPR database.

## Using it as a model for your own trust

The pack is also a pattern. To get the same answers from your own estate, it shows what to record:

- the organisation tree, with levels you name and departments as other systems spell them;
- applications with **criticality**, **data classification** and **owners** (business, technical and Information Asset Owner);
- relations from servers up to applications (*runs on*), from applications to the organisation (*used by*) and to capabilities (*supports*);
- the NHS fields your DSPT submission and clinical safety officer need.

Load your own estate with discovery, imports or the ingest API, and the same findings, impact answers and reports work on it. The pack's YAML, in `backend/internal/packs/files/example-acute-trust.yaml`, shows how a pack is written if you want to make one for your own sector ([PACKS.md](PACKS.md)).
