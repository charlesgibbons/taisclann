"""The Taisclann lab's fake estate.

One fictional organisation, Example NHS Trust (the same one as Taisclann's
sample data), whose systems appear in several sources at once, as real ones
do: a server can be in the cloud inventory, the asset tool and the patch
report, each with slightly different details. That overlap is what exercises
matching, provenance, changes to review, environment rules and "no longer seen".

    python world.py <state>

States:
    base      the estate as it normally is
    changed   things drift: an instance is resized, patches applied, a supplier
              renamed, more people use some apps
    removed   a test server is decommissioned and an old app retired
    broken    the asset API and the cloud inventory return only a fraction of
              the estate, as after a lost permission (Taisclann should refuse
              to mark everything as gone)

It writes, for the mock services and the collector to read:
    /lab/run/assets.json, applications.json   the mock asset API (REST adapter)
    /lab/run/graph.json                       the mock Microsoft Graph (Entra ID and Intune adapters)
    /lab/run/servicenow.json                  the mock ServiceNow CMDB tables
    /lab/run/lansweeper.json                  the mock Lansweeper site's assets
    /lab/run/jamf.json                        the mock Jamf Pro inventory
    /lab/run/okta.json, vcenter.json, github.json, ods.json   mock Okta, vCenter, GitHub and NHS ODS
    /inputs/lab/hyperv.json                   a Hyper-V export, as the PowerShell script writes it
    /lab/run/steampipe.sql                    tables for the fake Steampipe (Postgres)
    /lab/run/cartography.cypher               the Cartography graph (Neo4j)
    /inputs/lab/applications.csv, patch-report.csv   spreadsheets (file adapter)

Standard library only, so it runs in a plain python container.
"""

import csv
import datetime as dt
import json
import os
import sys

RUN = os.environ.get("LAB_RUN_DIR", "/lab/run")
INPUTS = os.environ.get("LAB_INPUTS_DIR", "/inputs/lab")
TENANT = "11111111-2222-3333-4444-555555555555"
MICROSOFT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"
AWS_ACCOUNT = "111122223333"
AZURE_SUB = "0000aaaa-1111-2222-3333-444455556666"
TODAY = dt.date.today()


def days_ago(n):
    return TODAY - dt.timedelta(days=n)


def uk(d):
    """A date as a UK spreadsheet writes it."""
    return d.strftime("%d/%m/%Y")


# ---- The estate ----------------------------------------------------------

DEPARTMENTS = {  # department: number of staff in the fake directory
    "Clinical Services": 30, "Digital Services": 12, "Finance": 8, "HR": 6, "Estates": 5, "Pharmacy": 4,
}

# Servers: where each appears, and its details.
#   cloud: "aws" (EC2, in Steampipe and Cartography), "azure" (VM, both), or None (on-premises)
#   asset: in the asset tool (REST); patch: in the patch report (CSV)
SERVERS = [
    dict(name="portal-prd-web01", cloud="aws", id="i-0a11aa11aa11aa111", ip="10.10.1.11", type="t3.large", os="Ubuntu 24.04",
         serial="ec2-0a11", asset=True, patch=days_ago(9)),
    dict(name="portal-prd-web02", cloud="aws", id="i-0a22bb22bb22bb222", ip="10.10.1.12", type="t3.large", os="Ubuntu 24.04",
         serial="ec2-0a22", asset=True, patch=days_ago(9)),
    dict(name="api-prd-app01", cloud="aws", id="i-0a33cc33cc33cc333", ip="10.10.2.21", type="m6i.large", os="Ubuntu 22.04",
         serial="ec2-0a33", asset=True, patch=days_ago(48)),
    dict(name="api-stg-app01", cloud="aws", id="i-0a44dd44dd44dd444", ip="10.20.2.21", type="t3.medium", os="Ubuntu 22.04",
         serial="ec2-0a44", asset=True, patch=days_ago(70)),
    dict(name="", cloud="aws", id="i-0a55ee55ee55ee555", ip="10.10.9.50", type="t3.small", os="Windows",
         serial="ec2-0a55", asset=False, patch=None),  # no Name tag: shows up as its instance ID
    dict(name="bi-prd-app01", cloud="azure", id="vm-bi-prd-app01", ip="10.30.1.10", type="Standard_D4s_v5", os="Windows Server 2022",
         serial="az-bi-01", asset=True, patch=days_ago(21)),
    dict(name="bi-dev-app01", cloud="azure", id="vm-bi-dev-app01", ip="10.31.1.10", type="Standard_B2s", os="Windows Server 2022",
         serial="az-bi-02", asset=False, patch=days_ago(130)),
    dict(name="epr-prd-app01", cloud=None, ip="10.10.5.10", os="Red Hat Enterprise Linux 9", serial="CZ2201XYZ", asset=True, patch=days_ago(33)),
    dict(name="epr-prd-db01", cloud=None, ip="10.10.5.20", os="Red Hat Enterprise Linux 9", serial="CZ2201XZA", asset=True, patch=days_ago(33)),
    dict(name="int-prd-app01", cloud=None, ip="10.10.6.10", os="Windows Server 2019", serial="CZ1907ABC", asset=True, patch=days_ago(102)),
    dict(name="fs-prd-file01", cloud=None, ip="10.10.7.10", os="Windows Server 2016", serial="CZ1604DEF", asset=True, patch=days_ago(240)),
    dict(name="rota-tst-app01", cloud=None, ip="10.40.1.10", os="Ubuntu 20.04", serial="VM-ROTA-T1", asset=True, patch=days_ago(160)),
]

# Applications and where they run (servers by name). "own" apps are app
# registrations in the trust's tenant; others are third-party SaaS.
APPS = [
    dict(id="app-portal", name="Patient Portal", own=True, vendor="Example NHS Trust", servers=["portal-prd-web01", "portal-prd-web02", "api-prd-app01"],
         users={"Clinical Services": 14, "Digital Services": 9}, version="5.2", patch=days_ago(9)),
    dict(id="app-epr", name="Electronic Patient Record", own=True, vendor="Example Health Systems", servers=["epr-prd-app01", "epr-prd-db01"],
         users={"Clinical Services": 28, "Pharmacy": 4}, version="2026.3", patch=days_ago(33)),
    dict(id="app-int", name="Integration Engine", own=True, vendor="Example NHS Trust", servers=["int-prd-app01"],
         users={"Digital Services": 5}, version="11.4", patch=days_ago(102)),
    dict(id="app-bi", name="Board Reporting", own=True, vendor="Example NHS Trust", servers=["bi-prd-app01"],
         users={"Finance": 6, "Digital Services": 3}, version="3.1", patch=days_ago(21)),
    dict(id="app-rota", name="Rota Planner", own=False, vendor="Rota Co", servers=["rota-tst-app01"],
         users={"HR": 5, "Clinical Services": 12}, version="2.0", patch=days_ago(160)),
    dict(id="app-payroll", name="Payroll", own=False, vendor="Example Payroll Ltd", servers=[],
         users={"Finance": 7, "HR": 6}, version="", patch=None),
    dict(id="app-sign", name="SignWell Documents", own=False, vendor="SignWell Ltd", servers=[],
         users={"HR": 4, "Finance": 3, "Estates": 1}, version="", patch=None),
    dict(id="app-estates", name="Estates Helpdesk", own=False, vendor="FixIt Software Ltd", servers=[],
         users={"Estates": 5}, version="", patch=None),
]

DATABASES = [
    dict(id="portal-db", engine="postgres", version="16.3", cls="db.m6g.large", encrypted=True, public=False),
    dict(id="pharmacy-db", engine="mysql", version="8.0.36", cls="db.t3.medium", encrypted=False, public=True),
]


# On-premises servers by hypervisor: vCenter or Hyper-V.
VCENTER_VMS = {"epr-prd-app01": "esx01", "epr-prd-db01": "esx02", "rota-tst-app01": "esx02"}
HYPERV_VMS = {"int-prd-app01": "hv01", "fs-prd-file01": "hv02"}

# SaaS people reach through Okta (the trust is part way through moving to
# Entra ID): one also in Entra ID, and one that only Okta knows about.
OKTA_APPS = [dict(id="0oa1payroll", label="Payroll", users={"Finance": 5, "HR": 4}),
             dict(id="0oa2learning", label="Learning Hub", users={"Clinical Services": 20, "HR": 3, "Estates": 1})]

# Code repositories, and the applications they build.
REPOS = [dict(id=101, name="patient-portal-web", app="Patient Portal", lang="TypeScript"),
         dict(id=102, name="patient-portal-api", app="Patient Portal", lang="Go", topic=True),
         dict(id=103, name="integration-mappings", app="Integration Engine", lang="XSLT"),
         dict(id=104, name="estate-scripts", app=None, lang="PowerShell"),
         dict(id=105, name="old-intranet", app=None, lang="PHP", archived=True)]

ODS_CODE = "RZZ"  # not a real trust's code
ODS_SITES = [("RZZ01", "EXAMPLE GENERAL HOSPITAL", "EX1 1AA"), ("RZZ02", "EXAMPLE COMMUNITY HOSPITAL", "EX2 2BB")]


# ---- States ----------------------------------------------------------------

def apply_state(state):
    servers = [dict(s) for s in SERVERS]
    apps = [dict(a, users=dict(a["users"])) for a in APPS]
    dbs = [dict(d) for d in DATABASES]
    sheet_extra = {"Old Rota": True}  # a retired app still in the spreadsheet
    if state in ("changed", "removed", "broken"):
        for s in servers:
            if s["name"] == "portal-prd-web01":
                s["type"] = "t3.xlarge"            # resized in the cloud
                s["os"] = "Ubuntu 24.04.1"         # the asset tool sees an OS update
            if s["name"] in ("epr-prd-app01", "epr-prd-db01", "int-prd-app01"):
                s["patch"] = days_ago(2)           # patched this week
        for a in apps:
            if a["name"] == "Payroll":
                a["vendor"] = "Example Payroll Group"   # supplier renamed
                a["users"]["Clinical Services"] = 3      # spreading to another department
            if a["name"] == "Patient Portal":
                a["users"]["Clinical Services"] = 22     # usage grows
            if a["name"] == "Electronic Patient Record":
                a["patch"] = days_ago(2)
    if state in ("removed", "broken"):
        servers = [s for s in servers if s["name"] not in ("api-stg-app01", "rota-tst-app01")]
        for a in apps:
            a["servers"] = [n for n in a["servers"] if n not in ("api-stg-app01", "rota-tst-app01")]
        sheet_extra["Old Rota"] = False
    return servers, apps, dbs, sheet_extra


# ---- Writers ---------------------------------------------------------------

def users_for(apps):
    """A directory of staff by department, and the sign-ins that give each
    app its active users per department."""
    users, by_dept = [], {}
    n = 0
    for dept, count in DEPARTMENTS.items():
        for _ in range(count):
            n += 1
            uid = f"u{n:03d}"
            users.append({"id": uid, "userPrincipalName": f"{uid}@example-trust.nhs.uk", "department": dept})
            by_dept.setdefault(dept, []).append(uid)
    sign_ins = []
    for i, a in enumerate(apps):
        for dept, k in a["users"].items():
            for j, uid in enumerate(by_dept[dept][:k]):
                when = dt.datetime.combine(days_ago((i + j) % 9), dt.time(9, (j * 7) % 60), tzinfo=dt.timezone.utc)
                sign_ins.append({"appId": a["id"], "userId": uid, "createdDateTime": when.strftime("%Y-%m-%dT%H:%M:%SZ")})
    # Microsoft's own apps are skipped by the adapter, unless included.
    sign_ins.append({"appId": "app-teams", "userId": "u001", "createdDateTime": days_ago(0).isoformat() + "T08:00:00Z"})
    return users, sign_ins


def write_graph(apps):
    sps = []
    for a in apps:
        sp = {"id": "sp-" + a["id"], "appId": a["id"], "displayName": a["name"], "servicePrincipalType": "Application",
              "accountEnabled": True, "tags": ["WindowsAzureActiveDirectoryIntegratedApp"], "preferredSingleSignOnMode": "saml"}
        if a["own"]:
            sp["appOwnerOrganizationId"] = TENANT
            sp["tags"] = []
            sp["preferredSingleSignOnMode"] = None
        else:
            sp["appOwnerOrganizationId"] = "99999999-0000-0000-0000-000000000001"  # another publisher's tenant
            sp["verifiedPublisher"] = {"displayName": a["vendor"]}
            sp["homepage"] = "https://" + a["id"].replace("app-", "") + ".example.com"
        sps.append(sp)
    sps.append({"id": "sp-teams", "appId": "app-teams", "displayName": "Microsoft Teams", "servicePrincipalType": "Application",
                "appOwnerOrganizationId": MICROSOFT, "tags": ["WindowsAzureActiveDirectoryIntegratedApp"]})
    sps.append({"id": "sp-mi", "appId": "app-mi", "displayName": "backup-identity", "servicePrincipalType": "ManagedIdentity"})
    users, sign_ins = users_for(apps)
    return {"servicePrincipals": sps, "users": users, "signIns": sign_ins}


def graph_and_jamf(apps, state):
    g = write_graph(apps)
    g["detectedApps"], jamf = software(g["users"], state)
    return g, jamf


# ---- CMDB, inventory and device management --------------------------------

def write_servicenow(servers):
    """The trust's CMDB: on-premises servers, with a retired one that should
    be filtered out, the applications on them and what runs on what."""
    def ci(name):
        return "sn-" + name
    srv = [{"sys_id": ci(s["name"]), "name": s["name"].upper(), "ip_address": s["ip"], "os": s["os"], "os_version": "",
            "serial_number": s["serial"], "cpu_count": "4", "location": "Example Hospital data centre", "used_for": "Production",
            "support_group": "Infrastructure", "virtual": "true" if s["serial"].startswith("VM-") else "false", "install_status": "1"}
           for s in servers if s["cloud"] is None]
    srv.append({"sys_id": ci("mail-prd-01"), "name": "MAIL-PRD-01", "os": "Windows Server 2012 R2", "serial_number": "CZ1201OLD",
                "virtual": "false", "install_status": "7"})  # retired: not read by default
    names = {s["name"] for s in servers}
    appl = [{"sys_id": ci("epr-app"), "name": "EPR application server", "version": "2026.3", "manufacturer": "Example Health Systems",
             "support_group": "Clinical Systems", "install_status": "1"},
            {"sys_id": ci("int-app"), "name": "Integration Engine runtime", "version": "11.4", "manufacturer": "Example NHS Trust",
             "support_group": "Integration", "install_status": "1"}]
    business = [{"sys_id": ci("ba-epr"), "name": "Electronic Patient Record", "business_criticality": "1 - most critical",
                 "owned_by": "Chief Clinical Information Officer", "it_application_owner": "Clinical Systems", "install_status": "1"},
                {"sys_id": ci("ba-int"), "name": "Integration Engine", "business_criticality": "2 - somewhat critical",
                 "owned_by": "Head of Digital", "install_status": "1"}]
    dbs = [{"sys_id": ci("epr-db"), "name": "EPRPROD", "sys_class_name": "Oracle Instance", "version": "19c", "support_group": "Database team",
            "install_status": "1"}]
    rels = [(ci("epr-app"), "epr-prd-app01"), (ci("int-app"), "int-prd-app01"), (ci("epr-db"), "epr-prd-db01")]
    return {"cmdb_ci_server": srv, "cmdb_ci_appl": appl, "cmdb_ci_business_app": business, "cmdb_ci_db_instance": dbs,
            "cmdb_rel_ci": [{"parent": p, "child": ci(c), "type": "Runs on::Runs"} for p, c in rels if c in names]}


def write_lansweeper(servers, state):
    """What Lansweeper scanned: on-premises servers, network kit and PCs."""
    assets = [{"key": "ls-" + s["name"], "assetBasicInfo": {"name": s["name"].upper(), "type": "Windows" if "Windows" in s["os"] else "Linux",
               "ipAddress": s["ip"], "lastSeen": days_ago(1).isoformat() + "T06:00:00Z"},
               "operatingSystem": {"caption": ("Microsoft " + s["os"] + " Standard") if "Windows" in s["os"] else s["os"], "version": ""},
               "assetCustom": {"serialNumber": s["serial"], "location": "Example Hospital data centre"}}
              for s in servers if s["cloud"] is None]
    for name, typ, make, model, fw, ip in [("core-sw-01", "Switch", "Cisco", "C9300-48P", "17.9.4", "10.0.0.2"),
                                           ("edge-fw-01", "Firewall", "Fortinet", "FortiGate 100F", "7.2.8", "10.0.0.1"),
                                           ("ward-ap-01", "Access Point", "Aruba", "AP-515", "8.10.0.9", "10.0.3.10")]:
        assets.append({"key": "ls-" + name, "assetBasicInfo": {"name": name, "type": typ, "ipAddress": ip},
                       "assetCustom": {"manufacturer": make, "model": model, "firmwareVersion": fw, "location": "Example Hospital"}})
    for i in range(1, 4):  # PCs: not servers, so left out
        assets.append({"key": f"ls-ward-pc-{i:02d}", "assetBasicInfo": {"name": f"WARD-PC-{i:02d}", "type": "Windows"},
                       "operatingSystem": {"caption": "Microsoft Windows 11 Enterprise"}})
    if state == "broken":
        assets = assets[:1]  # a lost permission
    return {"assets": assets}


def software(users, state):
    """Windows PCs in Intune and Macs in Jamf, by user, with their software.
    Returns (detectedApps with their devices) for Graph and Jamf's inventory."""
    by_dept = {}
    for u in users:
        by_dept.setdefault(u["department"], []).append(u)
    epr_new = 29 if state != "base" else 25  # changed: more clinical PCs on the new version
    windows = []  # (user, [(name, version, publisher)])
    for dept, people in by_dept.items():
        if dept == "Digital Services":
            continue  # they use Macs
        for i, u in enumerate(people):
            apps = [("Adobe Acrobat Reader", "24.004", "Adobe"), ("Microsoft Visual C++ 2015-2022 Redistributable (x64)", "14.40", "Microsoft Corporation")]
            if dept in ("Clinical Services", "Pharmacy"):
                apps.append(("Electronic Patient Record Client", "2026.3" if (dept == "Clinical Services" and i < epr_new) or state != "base" else "2026.2", "Example Health Systems"))
            if dept == "Finance":
                apps.append(("Board Reporting", "3.1", "Example NHS Trust"))
            if u["id"] == "u001":
                apps.append(("Rare Tool", "0.9", "Someone"))
            windows.append((u, apps))
    detected = {}
    for u, apps in windows:
        for name, version, publisher in apps:
            d = detected.setdefault((name, version), {"id": f"da-{len(detected) + 1:03d}", "displayName": name, "version": version,
                                                       "publisher": publisher, "devices": []})
            d["devices"].append({"id": "pc-" + u["id"], "deviceName": "PC-" + u["id"].upper(), "userPrincipalName": u["userPrincipalName"]})
    for d in detected.values():
        d["deviceCount"] = len(d["devices"])
    macs = []
    for i, u in enumerate(by_dept.get("Digital Services", [])):
        apps = [{"name": "Safari.app", "version": "18.2", "bundleId": "com.apple.Safari"},
                {"name": "Visual Studio Code.app", "version": "1.96", "bundleId": "com.microsoft.VSCode"}]
        if i < 6:
            apps.append({"name": "Board Reporting.app", "version": "3.2" if state != "base" else "3.1", "bundleId": "uk.nhs.example.board"})
        macs.append({"id": str(100 + i), "general": {"name": "MAC-" + u["id"].upper()}, "userAndLocation": {"departmentId": "7"},
                     "applications": apps})
    jamf = {"computers": macs, "departments": [{"id": "7", "name": "Digital Services"}, {"id": "8", "name": "Unused department"}]}
    return list(detected.values()), jamf


def write_assets(servers, apps, state):
    rows = []
    for s in servers:
        if not s.get("asset"):
            continue
        rows.append({"id": "AST-" + s["serial"], "hostname": s["name"].upper(), "serial": s["serial"],
                     "operatingSystem": {"name": s["os"]}, "ipAddress": s["ip"],
                     "lastPatchDate": s["patch"].isoformat() if s["patch"] else None,
                     "kind": "Cloud instance" if s["cloud"] else "Virtual machine"})
    applications = [{"id": a["id"], "name": a["name"], "vendor": a["vendor"], "version": a["version"],
                     "lastPatchDate": a["patch"].isoformat() if a["patch"] else None,
                     "assets": ["AST-" + s["serial"] for s in servers if s["name"] in a["servers"] and s.get("asset")]}
                    for a in apps if a["servers"]]
    if state == "broken":
        rows = rows[:3]  # a lost permission: most of the estate is invisible
        applications = applications[:1]
    return rows, applications


def sql_str(v):
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    return "'" + str(v).replace("'", "''") + "'"


def write_steampipe(servers, dbs, state):
    aws = [s for s in servers if s["cloud"] == "aws"]
    az = [s for s in servers if s["cloud"] == "azure"]
    if state == "broken":
        aws, dbs = aws[:1], dbs[:1]
    out = ["-- Tables shaped like Steampipe's aws, azure plugins (columns as their table definitions).",
           "drop table if exists aws_ec2_instance, aws_rds_db_instance, azure_compute_virtual_machine;",
           """create table aws_ec2_instance (instance_id text, instance_type text, instance_state text, private_ip_address inet,
  public_ip_address inet, platform_details text, launch_time timestamptz, account_id text, region text, arn text, tags jsonb);""",
           """create table aws_rds_db_instance (db_instance_identifier text, arn text, engine text, engine_version text, class text,
  endpoint_address text, publicly_accessible boolean, storage_encrypted boolean, account_id text, region text, allocated_storage int);""",
           """create table azure_compute_virtual_machine (id text, name text, computer_name text, size text, os_type text, os_name text,
  os_version text, power_state text, private_ips jsonb, public_ips jsonb, resource_group text, subscription_id text, region text);"""]
    for s in aws:
        tags = json.dumps({"Name": s["name"], "Environment": "prd" if "-prd-" in s["name"] else "stg"} if s["name"] else {})
        platform = "Windows" if s["os"].startswith("Windows") else "Linux/UNIX"
        out.append("insert into aws_ec2_instance values (" + ", ".join(sql_str(v) for v in [
            s["id"], s["type"], "running", s["ip"], None, platform, "2026-03-01T09:00:00Z", AWS_ACCOUNT, "eu-west-2",
            f"arn:aws:ec2:eu-west-2:{AWS_ACCOUNT}:instance/{s['id']}", tags]) + ");")
    for d in dbs:
        out.append("insert into aws_rds_db_instance values (" + ", ".join(sql_str(v) for v in [
            d["id"], f"arn:aws:rds:eu-west-2:{AWS_ACCOUNT}:db:{d['id']}", d["engine"], d["version"], d["cls"],
            f"{d['id']}.abc123.eu-west-2.rds.amazonaws.com", d["public"], d["encrypted"], AWS_ACCOUNT, "eu-west-2", 100]) + ");")
    for s in az:
        vid = f"/subscriptions/{AZURE_SUB}/resourceGroups/rg-bi/providers/Microsoft.Compute/virtualMachines/{s['id']}"
        name, ver = (s["os"].rsplit(" ", 1) + [""])[:2]
        out.append("insert into azure_compute_virtual_machine values (" + ", ".join(sql_str(v) for v in [
            vid, s["id"], s["name"], s["type"], "Windows", name, ver, "running", json.dumps([s["ip"]]), json.dumps([]),
            "rg-bi", AZURE_SUB, "uksouth"]) + ");")
    return "\n".join(out) + "\n"


def cy(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    return json.dumps(v)


def props(d):
    return "{" + ", ".join(f"{k}: {cy(v)}" for k, v in d.items() if v is not None) + "}"


def write_cartography(servers, dbs, state):
    aws = [s for s in servers if s["cloud"] == "aws"]
    az = [s for s in servers if s["cloud"] == "azure"]
    if state == "broken":
        aws, dbs = aws[:1], dbs[:1]
    out = ["MATCH (n) DETACH DELETE n;",
           f"CREATE (:AWSAccount {props({'id': AWS_ACCOUNT, 'name': 'Example Trust production', 'inscope': True})});",
           f"CREATE (:AzureSubscription {props({'id': '/subscriptions/' + AZURE_SUB, 'name': 'Example Trust analytics', 'state': 'Enabled'})});"]
    for s in aws:
        inst = props({"id": s["id"], "instanceid": s["id"], "privateipaddress": s["ip"], "state": "running",
                      "instancetype": s["type"], "region": "eu-west-2",
                      "platform": "windows" if s["os"].startswith("Windows") else None})
        out.append(f"MATCH (a:AWSAccount {{id: {cy(AWS_ACCOUNT)}}}) CREATE (a)-[:RESOURCE]->(i:AWSEC2Instance {inst})"
                   + (f" CREATE (i)-[:TAGGED]->(:AWSTag {props({'key': 'Name', 'value': s['name']})})" if s["name"] else "") + ";")
    for d in dbs:
        out.append(f"MATCH (a:AWSAccount {{id: {cy(AWS_ACCOUNT)}}}) CREATE (a)-[:RESOURCE]->(:AWSRDSInstance " + props({
            "id": f"arn:aws:rds:eu-west-2:{AWS_ACCOUNT}:db:{d['id']}", "db_instance_identifier": d["id"], "engine": d["engine"],
            "engine_version": d["version"], "storage_encrypted": d["encrypted"], "publicly_accessible": d["public"],
            "endpoint_address": f"{d['id']}.abc123.eu-west-2.rds.amazonaws.com", "region": "eu-west-2", "multi_az": False}) + ");")
    web = next((s for s in aws if s["name"] == "portal-prd-web01"), None)
    if web:
        out.append(f"MATCH (a:AWSAccount {{id: {cy(AWS_ACCOUNT)}}}), (i:AWSEC2Instance {{id: {cy(web['id'])}}}) "
                   f"CREATE (a)-[:RESOURCE]->(:AWSDNSRecord {props({'id': 'Z1/portal.example.org/A', 'name': 'portal.example.org.', 'type': 'A', 'value': web['ip']})})-[:DNS_POINTS_TO]->(i);")
    for s in az:
        vid = f"/subscriptions/{AZURE_SUB}/resourceGroups/rg-bi/providers/Microsoft.Compute/virtualMachines/{s['id']}"
        out.append(f"MATCH (s:AzureSubscription {{id: {cy('/subscriptions/' + AZURE_SUB)}}}) CREATE (s)-[:RESOURCE]->(:AzureVirtualMachine "
                   + props({"id": vid, "name": s["id"], "computer_name": s["name"], "location": "uksouth", "size": s["type"],
                            "resourcegroup": "rg-bi"}) + ");")
    return "\n".join(out) + "\n"


def write_virtual(servers, state):
    """vCenter's API data, and a Hyper-V export file."""
    by = {s["name"]: s for s in servers}
    vms = [dict(vm="vm-%d" % (i + 1), name=n.upper(), host=h, hostname=n + ".example-trust.local", ip=by[n]["ip"], os=by[n]["os"])
           for i, (n, h) in enumerate(VCENTER_VMS.items()) if n in by]
    if state == "changed":
        for v in vms:
            if v["name"] == "EPR-PRD-DB01":
                v["host"] = "esx01"  # moved by vMotion
    vcenter = {"clusters": [{"cluster": "domain-c8", "name": "Production", "ha_enabled": True}],
               "hosts": [{"host": "host-11", "name": "esx01", "cluster": "domain-c8"}, {"host": "host-12", "name": "esx02", "cluster": "domain-c8"}],
               "vms": vms}
    hv = {"format": "taisclann-hyperv/1", "generatedAt": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
          "source": "hyperv", "clusters": [{"name": "HVCLUS01", "nodes": 2}],
          "hosts": [{"name": h, "cluster": "HVCLUS01", "os": "Windows Server 2022 Datacenter", "cpu": 64, "memoryGb": 512, "serialNumber": "HV-" + h.upper()}
                    for h in ("hv01", "hv02")],
          "vms": [{"id": "6f2a0000-0000-0000-0000-00000000000%d" % i, "name": n, "host": h, "cluster": "HVCLUS01", "cpu": 4, "memoryGb": 16,
                   "state": "Running", "os": by[n]["os"], "ipAddresses": [by[n]["ip"]]} for i, (n, h) in enumerate(HYPERV_VMS.items()) if n in by]}
    return vcenter, hv


def write_okta(state):
    users, _ = users_for([])
    by_dept = {}
    for u in users:
        by_dept.setdefault(u["department"], []).append(u["id"])
    apps = [{"id": a["id"], "name": a["label"].lower().replace(" ", "_"), "label": a["label"], "status": "ACTIVE", "signOnMode": "SAML_2_0"}
            for a in OKTA_APPS]
    apps.append({"id": "0oa0dash", "name": "okta_enduser", "label": "Okta Dashboard", "status": "ACTIVE", "signOnMode": "OPENID_CONNECT"})
    assigned, logs = {}, []
    for i, a in enumerate(OKTA_APPS):
        people = [uid for d, k in a["users"].items() for uid in by_dept[d][:k]]
        if state != "base" and a["label"] == "Learning Hub":
            people += by_dept["Finance"][:4]  # rolled out to Finance
        assigned[a["id"]] = people + by_dept["Digital Services"][:2]  # assigned, but not signing in
        for j, uid in enumerate(people):
            when = dt.datetime.combine(days_ago((i + j) % 12), dt.time(8, j % 60), tzinfo=dt.timezone.utc)
            logs.append({"published": when.strftime("%Y-%m-%dT%H:%M:%S.000Z"), "eventType": "user.authentication.sso",
                         "actor": {"id": uid, "type": "User"}, "outcome": {"result": "SUCCESS"},
                         "target": [{"id": a["id"], "type": "AppInstance", "displayName": a["label"]}]})
    return {"users": [{"id": u["id"], "status": "ACTIVE", "profile": {"login": u["userPrincipalName"], "department": u["department"]}} for u in users],
            "apps": apps, "assigned": assigned, "logs": logs}


def write_github(state):
    repos, props = [], []
    for r in REPOS:
        repo = {"id": r["id"], "name": r["name"], "full_name": "example-trust/" + r["name"], "html_url": "https://github.com/example-trust/" + r["name"],
                "language": r["lang"], "visibility": "private", "default_branch": "main", "archived": bool(r.get("archived")),
                "pushed_at": days_ago(r["id"] % 7 if state == "base" else 0).isoformat() + "T10:00:00Z",
                "topics": ["app-" + r["app"].lower().replace(" ", "-")] if r.get("topic") else []}
        repos.append(repo)
        if r["app"] and not r.get("topic"):
            props.append({"repository_name": r["name"], "properties": [{"property_name": "application", "value": r["app"]}]})
    return {"repos": repos, "properties": props}


def write_ods():
    return {"organisation": {"Name": "EXAMPLE NHS TRUST", "OrgId": {"root": "2.16.840.1.113883.2.1.3.2.4.18.48", "extension": ODS_CODE},
                             "Status": "Active", "GeoLoc": {"Location": {"AddrLn1": "1 HOSPITAL ROAD", "Town": "EXAMPLETON", "PostCode": "EX1 1AA"}}},
            "sites": [{"Name": n, "OrgId": c, "Status": "Active", "PostCode": pc, "PrimaryRoleId": "RO198", "PrimaryRoleDescription": "NHS TRUST SITE"}
                      for c, n, pc in ODS_SITES]}


def write_sheets(servers, apps, sheet_extra):
    """Spreadsheets as people really keep them: UK dates, odd headings, a gap."""
    os.makedirs(INPUTS, exist_ok=True)
    with open(os.path.join(INPUTS, "applications.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["App ID", "Application", "Supplier", "Hosting", "Owner", "Last Patched Date", "Active Users", "Notes"])
        for a in apps:
            owner = max(a["users"], key=a["users"].get)
            hosting = "In house" if a["own"] else ("Supplier hosted" if a["servers"] else "SaaS")
            w.writerow([a["id"].replace("app-", "APP-").upper(), a["name"], a["vendor"], hosting, owner,
                        uk(a["patch"]) if a["patch"] else "", sum(a["users"].values()), ""])
        if sheet_extra["Old Rota"]:
            w.writerow(["APP-OLDROTA", "Old Rota", "Rota Co", "In house", "HR", uk(days_ago(400)), 2, "Due to be retired"])
        w.writerow(["", "Ward whiteboard (paper)", "", "", "Clinical Services", "", "", "No ID: should be skipped"])
    with open(os.path.join(INPUTS, "patch-report.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f, delimiter=";")  # exported with semicolons
        w.writerow(["Hostname", "OS", "Last patched"])
        for s in servers:
            if s["patch"] and s["name"]:
                w.writerow([s["name"], s["os"], uk(s["patch"])])


def main():
    state = sys.argv[1] if len(sys.argv) > 1 else "base"
    if state not in ("base", "changed", "removed", "broken"):
        sys.exit("state must be base, changed, removed or broken")
    servers, apps, dbs, extra = apply_state(state)
    os.makedirs(RUN, exist_ok=True)
    assets, applications = write_assets(servers, apps, state)
    graph, jamf = graph_and_jamf(apps, state)
    vcenter, hyperv = write_virtual(servers, state)
    files = {
        "assets.json": json.dumps({"data": assets}, indent=1),
        "applications.json": json.dumps({"data": applications}, indent=1),
        "graph.json": json.dumps(graph, indent=1),
        "servicenow.json": json.dumps(write_servicenow(servers), indent=1),
        "lansweeper.json": json.dumps(write_lansweeper(servers, state), indent=1),
        "jamf.json": json.dumps(jamf, indent=1),
        "okta.json": json.dumps(write_okta(state), indent=1),
        "vcenter.json": json.dumps(vcenter, indent=1),
        "github.json": json.dumps(write_github(state), indent=1),
        "ods.json": json.dumps(write_ods(), indent=1),
        "steampipe.sql": write_steampipe(servers, dbs, state),
        "cartography.cypher": write_cartography(servers, dbs, state),
        "state.txt": state + "\n",
    }
    for name, body in files.items():
        tmp = os.path.join(RUN, name + ".tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(body)
        os.replace(tmp, os.path.join(RUN, name))
    write_sheets(servers, apps, extra)
    with open(os.path.join(INPUTS, "hyperv.json.tmp"), "w", encoding="utf-8") as f:
        json.dump(hyperv, f, indent=1)
    os.replace(os.path.join(INPUTS, "hyperv.json.tmp"), os.path.join(INPUTS, "hyperv.json"))
    print(f"Lab world set to '{state}': {len(servers)} servers, {len(apps)} applications, "
          f"{len(assets)} assets in the asset API.")


if __name__ == "__main__":
    main()
