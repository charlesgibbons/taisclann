# Starter packs and the organisation tree

## The organisation tree

Every Organisation fact sheet has a **Level**, and the tree comes from their "is part of" relations. **Organisation** in the menu draws it: each organisation with its level, head, headcount, and how many applications and SaaS services it uses and owns. Search finds a division, a team, a head or a department name, and shows the path down to it.

The level names are the options of the Organisation type's **Level** field. Taisclann starts with Organisation, Division, Department and Team; rename them under **Administration → Metamodel** to match your own, such as Trust, Division, Directorate and Specialty. A starter pack renames them for you.

**Department names in other systems** lists the names that discovery reports for an organisation. Entra ID, Okta and Intune report users' departments as their directories spell them, such as "HR" or "Clinical Services". When a discovered department has no organisation of the same name, it matches the one organisation that lists that name, so usage lands on the right part of the tree and rolls up to the levels above it.

## Starter packs

**Administration → Starter packs** (settings:manage) lists the packs built into Taisclann. A **demo** pack is a made-up organisation's estate, for seeing the reports, findings, the graph and discovery working before you add your own data. A **baseline** pack is structure to keep and fill in; none is built in yet.

| Pack | Sector | What it holds |
|---|---|---|
| Example Acute Trust | NHS acute trust | Example NHS Trust (ODS code RZZ, not a real trust): two hospitals, four clinical divisions and their specialties, the corporate directorates, 21 applications and 4 SaaS services, 24 servers, the interfaces between clinical systems (HL7 v2, FHIR, DICOM, MESH), and NHS governance fields: Information Asset Owner and Administrator, system manager, clinical safety officer and DCB0160 case, DTAC, whether a system supports an essential function in the Data Security and Protection Toolkit, the SIRO and the Caldicott Guardian |
| Example Pet Shop | Retail | Example Pets Ltd: six shops in two regions, grooming salons, a warehouse and an online shop, with tills, card payments, stock, warehouse and loyalty systems, and retail fields: data owner, PCI DSS scope and whether a system holds customers' personal data |

Each demo has problems to find, listed in its preview: servers out of support, unencrypted databases of sensitive data, critical systems with no owner or recovery time, over-deployed licences, contracts ending, unapproved SaaS and dangling DNS names.

The Example Acute Trust is described in full, with things to try, in [NHS_ACUTE_TRUST_EXAMPLE.md](NHS_ACUTE_TRUST_EXAMPLE.md). It shares its server and application names with the [discovery lab](../lab/README.md), so connecting the lab's sources after installing it shows discovery matching existing records, reporting differences for review and finding new ones. The lab's departments (Clinical Services, Digital Services, Finance, HR, Estates and Pharmacy) land on the pack's organisations through their department names.

### Installing

The preview shows what the pack adds: records by type, the organisation levels before and after, the fields it adds to each type, and the problems to find. A record with the same type and name as one you already have is not added again: the pack links to yours, and leaves it in place when it is removed. Installing needs metamodel:manage and inventory:write as well.

Each record a pack adds shows a **demo** tag beside its fields on its fact sheet. Dates in a pack are counted from the day it is installed, so a contract "ending in 45 days" always does.

### Removing

Removing a pack deletes the records and relations it added, but keeps:

- records changed since the pack added them (Taisclann's own lifecycle updates don't count);
- records that your own records link to.

The preview lists those, and the pack stays listed with what it kept, so you can remove it again later. **Remove everything** takes them too, with the relations to them; your own records stay. Fields the pack added go if no record still uses them, and the organisation levels go back to what they were if nobody has renamed them since. Discovered items that matched a demo record go back to the review queue. Removing needs inventory:delete as well.

Use a demo in a test instance, or remove it before you load real data.

### Writing a pack

Packs are YAML files in `backend/internal/packs/files/`, built into Taisclann. A pack names its levels, adds fields, and lists records:

```yaml
key: example-pack            # lowercase letters, digits and dashes
name: Example Pack
version: 1
kind: demo                   # demo or baseline
sector: Retail
summary: One line for the card.
description: A paragraph for the preview.
organisationLevels: [Company, Region, Store]
problems: [What the demo has been given to find]
fields:
  application:
    - {key: dataOwner, label: Data owner, type: text, group: Responsibilities}
records:
  - {ref: co, type: organisation, name: Example Ltd, level: Company}
  - {ref: north, type: organisation, parent: co, name: North, level: Region}
  - {ref: app.tills, type: application, name: Tills, lifecycleActive: "@today-6y",
     links: {used_by: [north], owned_by: [co]}}
```

`ref` names a record inside the pack, `parent` is an "is part of" relation, and `links` holds other relations by relation type. Every other key is a field. Dates such as `@today-2y+3m` are counted from the day of installing. Put quotes round values that contain a comma or a colon. The tests read every pack and refuse unknown types, relation types and refs, duplicate names, loops and levels the pack doesn't define.
