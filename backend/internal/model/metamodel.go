// Package model holds Taisclann's default metamodel: the fact sheet types,
// their suggested fields and the relation types between them.
//
// The metamodel is advisory. It is stored as ordinary documents in the
// "_factsheet_type" collection, so organisations can change it, and documents
// may carry any attributes whether or not the metamodel lists them.
package model

import "slices"

// Field describes a suggested attribute of a fact sheet type.
type Field struct {
	Key         string   `json:"key"`
	Label       string   `json:"label"`
	Type        string   `json:"type"` // text, textarea, select, number, date, tags, reference, url
	Options     []string `json:"options,omitempty"`
	RefType     string   `json:"refType,omitempty"` // for reference fields: target fact sheet type
	Recommended bool     `json:"recommended,omitempty"`
	Help        string   `json:"help,omitempty"`
	Group       string   `json:"group,omitempty"`
	// Sensitive values are encrypted a second time under the field key and
	// shown only to people with the sensitive:read permission.
	Sensitive bool `json:"sensitive,omitempty"`
}

// FactSheetType is one kind of inventory item.
type FactSheetType struct {
	Key         string  `json:"key"`
	Label       string  `json:"label"`
	Plural      string  `json:"plural"`
	Colour      string  `json:"colour"`
	Icon        string  `json:"icon"`
	Group       string  `json:"group"`
	Description string  `json:"description"`
	Fields      []Field `json:"fields"`
	Order       int     `json:"order"`
}

// RelationType is a directed relationship between two fact sheets.
type RelationType struct {
	Key     string `json:"key"`
	Label   string `json:"label"`   // from -> to, e.g. "depends on"
	Inverse string `json:"inverse"` // to -> from, e.g. "is depended on by"
}

// LifecyclePhases are ordered. LifecycleDateFields hold the date each phase
// starts; the current phase is the latest one whose date has passed.
var LifecyclePhases = []string{"Plan", "Phase in", "Active", "Phase out", "End of life"}

var LifecycleDateFields = []string{"lifecyclePlan", "lifecyclePhaseIn", "lifecycleActive", "lifecyclePhaseOut", "lifecycleEndOfLife"}

// LifecycleTypes are the fact sheet types that carry lifecycle dates.
var LifecycleTypes = []string{"application", "saas", "database", "server", "network_device"}

// LifecycleFields returns the date fields shown on lifecycle types.
func LifecycleFields() []Field {
	labels := []string{"Plan from", "Phase in from", "Active from", "Phase out from", "End of life from"}
	out := make([]Field, len(labels))
	for i, l := range labels {
		out[i] = Field{Key: LifecycleDateFields[i], Label: l, Type: "date", Group: "Lifecycle"}
	}
	out[0].Help = "Dates drive the roadmap and technology risk reports, and set the lifecycle status"
	out[4].Help = "Servers and devices use their support end date if this is blank"
	return out
}

// DiscoveryFields are attributes the built-in collectors set, per type.
func DiscoveryFields(typ string) []Field {
	g := "Discovery"
	switch typ {
	case "application", "saas":
		return []Field{
			{Key: "entraAppId", Label: "Entra application ID", Type: "text", Group: g},
			{Key: "ssoMode", Label: "Single sign-on mode", Type: "text", Group: g},
			{Key: "activeUsers", Label: "Active users (recent sign-ins)", Type: "number", Group: g},
			{Key: "lastUsed", Label: "Last used", Type: "date", Group: g},
			{Key: "lastPatched", Label: "Last patched", Type: "date", Group: g, Help: "The latest update or patch applied, from discovery or entered by hand"},
			{Key: "installedDevices", Label: "Installed on (managed devices)", Type: "number", Group: g, Help: "From Microsoft Intune"},
			{Key: "installedVersions", Label: "Versions installed (devices)", Type: "text", Group: g},
			{Key: "installedMacs", Label: "Installed on (Macs)", Type: "number", Group: g, Help: "From Jamf Pro"},
			{Key: "installedMacVersions", Label: "Versions installed (Macs)", Type: "text", Group: g},
			{Key: "sccmDevices", Label: "Installed on (Configuration Manager)", Type: "number", Group: g},
			{Key: "sccmVersions", Label: "Versions installed (Configuration Manager)", Type: "text", Group: g},
			{Key: "defenderDevices", Label: "Installed on (Defender)", Type: "number", Group: g},
			{Key: "vulnerabilities", Label: "Known vulnerabilities (Defender)", Type: "number", Group: g},
			{Key: "exposedDevices", Label: "Devices exposed", Type: "number", Group: g},
			{Key: "publicExploit", Label: "Public exploit exists", Type: "select", Options: []string{"Yes", "No"}, Group: g},
			{Key: "cves", Label: "CVE IDs", Type: "textarea", Group: g, Help: "Vulnerabilities found, from Defender or entered by hand; checked against CISA's Known Exploited Vulnerabilities list"},
			{Key: "cpe", Label: "CPE name", Type: "text", Group: "Security", Help: "The product's CPE name, such as cpe:2.3:a:vendor:product, for vulnerability lookups in the NVD. Set it under Administration → Security data"},
		}
	case "server":
		return []Field{
			{Key: "cloudResourceId", Label: "Cloud resource ID", Type: "text", Group: g},
			{Key: "instanceType", Label: "Instance type / size", Type: "text", Group: g},
			{Key: "publicIp", Label: "Public IP address", Type: "text", Group: g},
			{Key: "cloudState", Label: "Cloud state", Type: "text", Group: g},
			{Key: "lastPatched", Label: "Last patched", Type: "date", Group: g},
			{Key: "lastSeen", Label: "Last seen", Type: "date", Group: g},
			{Key: "missingUpdates", Label: "Missing security updates", Type: "number", Group: g, Help: "From Defender for Endpoint or the Taisclann probe"},
			{Key: "missingUpdateCves", Label: "Vulnerabilities the missing updates fix", Type: "number", Group: g},
			{Key: "cves", Label: "CVE IDs", Type: "textarea", Group: g, Help: "Vulnerabilities found, from Defender or the probe, or entered by hand; checked against CISA's Known Exploited Vulnerabilities list"},
			{Key: "pendingUpdates", Label: "Updates available", Type: "number", Group: g, Help: "All updates waiting to be installed, security or not (probe)"},
			{Key: "rebootRequired", Label: "Restart needed", Type: "select", Options: []string{"Yes", "No"}, Group: g, Help: "Updates are installed but not in use until the server restarts (probe)"},
			{Key: "updateManager", Label: "Update tool", Type: "text", Group: g},
			{Key: "lastBoot", Label: "Last started", Type: "date", Group: g},
			{Key: "fqdn", Label: "Fully qualified name", Type: "text", Group: g},
			{Key: "ipAddresses", Label: "All IP addresses", Type: "text", Group: g},
			{Key: "kernel", Label: "Kernel / build", Type: "text", Group: g},
			{Key: "architecture", Label: "Architecture", Type: "text", Group: g},
			{Key: "listeningPorts", Label: "Listening ports", Type: "textarea", Group: g, Help: "One per line: port, address it listens on, process (probe)"},
			{Key: "outboundConnections", Label: "Outbound connections", Type: "textarea", Group: g, Help: "Addresses this server connects to, one per line (probe)"},
			{Key: "services", Label: "Running services", Type: "textarea", Group: g},
			{Key: "software", Label: "Installed software", Type: "textarea", Group: g, Help: "One per line: name | version | where it came from (probe)"},
			{Key: "softwareCount", Label: "Programs installed", Type: "number", Group: g},
			{Key: "probeVersion", Label: "Probe version", Type: "text", Group: g},
		}
	case "database":
		return []Field{
			{Key: "cloudResourceId", Label: "Cloud resource ID", Type: "text", Group: g},
			{Key: "endpoint", Label: "Endpoint", Type: "text", Group: g},
			{Key: "publiclyAccessible", Label: "Publicly accessible", Type: "select", Options: []string{"Yes", "No"}, Group: g},
			{Key: "lastSeen", Label: "Last seen", Type: "date", Group: g},
			{Key: "cpe", Label: "CPE name", Type: "text", Group: "Security", Help: "The product's CPE name, for vulnerability lookups in the NVD"},
		}
	case "dns_record", "cloud_account":
		return []Field{{Key: "cloudResourceId", Label: "Cloud resource ID", Type: "text", Group: g}}
	}
	return nil
}

// DiscoveryTypes lists types with discovery fields.
var DiscoveryTypes = []string{"application", "saas", "server", "database", "dns_record", "cloud_account"}

// OrganisationKinds mirror LeanIX's Organization subtypes.
var OrganisationKinds = []string{"Business unit", "Region", "Legal entity", "Site", "Customer group"}

// OrganisationLevels are the default names for the levels of the
// organisation tree. A starter pack, or an administrator in the metamodel,
// renames them: a trust might use Trust, Division, Directorate, Specialty.
var OrganisationLevels = []string{"Organisation", "Division", "Department", "Team"}

// OrganisationTreeFields place an organisation in the tree and let discovered
// department names (from Entra ID, Okta or Intune) land on it.
func OrganisationTreeFields() []Field {
	return []Field{
		{Key: "level", Label: "Level", Type: "select", Options: OrganisationLevels, Recommended: true,
			Help: "Where it sits in the organisation tree. Rename the levels in the metamodel to match your own"},
		{Key: "departmentNames", Label: "Department names in other systems", Type: "tags",
			Help: "Names such as \"HR\" or \"Clinical Services\" that discovery reports for this organisation"},
	}
}

var (
	criticality = []string{"C1 Business critical", "C2 Important", "C3 Supporting", "C4 Non-essential"}
	lifecycle   = LifecyclePhases
	dataClass   = []string{"Public", "Internal", "Confidential", "Special category"}
	hosting     = []string{"On-premises", "Colocation", "IaaS", "PaaS", "SaaS", "Hybrid"}
)

func owner() []Field {
	return []Field{
		{Key: "businessOwner", Label: "Business owner", Type: "text", Recommended: true},
		{Key: "technicalOwner", Label: "Technical owner", Type: "text", Recommended: true},
	}
}

// DefaultFactSheetTypes is the starter metamodel, modelled on the sections of
// an IT estate register.
func DefaultFactSheetTypes() []FactSheetType {
	types := baseFactSheetTypes()
	for i := range types {
		if slices.Contains(LifecycleTypes, types[i].Key) {
			types[i].Fields = append(types[i].Fields, LifecycleFields()...)
		}
		types[i].Fields = append(types[i].Fields, DiscoveryFields(types[i].Key)...)
	}
	return types
}

func baseFactSheetTypes() []FactSheetType {
	return []FactSheetType{
		{Key: "business_capability", Label: "Business capability", Plural: "Business capabilities", Colour: "#003f5c", Icon: "layers", Group: "Business", Order: 10,
			Description: "What the organisation does, independent of systems.",
			Fields: []Field{
				{Key: "name", Label: "Name", Type: "text", Recommended: true},
				{Key: "description", Label: "Description", Type: "textarea", Recommended: true},
				{Key: "level", Label: "Level", Type: "select", Options: []string{"L1", "L2", "L3"}},
				{Key: "businessOwner", Label: "Business owner", Type: "text", Recommended: true},
			}},
		{Key: "organisation", Label: "Organisation", Plural: "Organisations", Colour: "#2a9d8f", Icon: "org", Group: "Business", Order: 5,
			Description: "Who uses and owns systems: a business unit, region, legal entity or customer group. Nest them with \"is part of\".",
			Fields: []Field{
				{Key: "name", Label: "Name", Type: "text", Recommended: true},
				{Key: "kind", Label: "Kind", Type: "select", Options: OrganisationKinds, Recommended: true,
					Help: "Keep to one or two kinds: every relation has to be maintained"},
				{Key: "description", Label: "Description", Type: "textarea", Recommended: true},
				{Key: "head", Label: "Head / accountable person", Type: "text", Recommended: true},
				{Key: "code", Label: "Code", Type: "text", Help: "e.g. cost centre or company number"},
				{Key: "location", Label: "Location", Type: "text"},
				{Key: "headcount", Label: "Headcount", Type: "number"},
				OrganisationTreeFields()[0], OrganisationTreeFields()[1],
			}},
		{Key: "application", Label: "Application", Plural: "Applications", Colour: "#2f6fdf", Icon: "app", Group: "Application", Order: 20,
			Description: "A business system or service used by people or other systems.",
			Fields: append([]Field{
				{Key: "name", Label: "Name", Type: "text", Recommended: true},
				{Key: "description", Label: "Description", Type: "textarea", Recommended: true},
				{Key: "criticality", Label: "Criticality", Type: "select", Options: criticality, Recommended: true},
				{Key: "lifecycle", Label: "Lifecycle", Type: "select", Options: lifecycle, Recommended: true, Help: "Set automatically once lifecycle dates are entered"},
				{Key: "dataClassification", Label: "Data classification", Type: "select", Options: dataClass, Recommended: true},
				{Key: "hosting", Label: "Hosting", Type: "select", Options: hosting, Recommended: true},
				{Key: "vendor", Label: "Vendor / supplier", Type: "text"},
				{Key: "version", Label: "Version", Type: "text"},
				{Key: "users", Label: "Users (approx.)", Type: "number"},
				{Key: "rtoHours", Label: "RTO (hours)", Type: "number", Help: "Recovery time objective"},
				{Key: "rpoHours", Label: "RPO (hours)", Type: "number", Help: "Recovery point objective"},
				{Key: "url", Label: "URL", Type: "url"},
				{Key: "tags", Label: "Tags", Type: "tags"},
			}, owner()...)},
		{Key: "interface", Label: "Interface", Plural: "Interfaces", Colour: "#7a5cc4", Icon: "swap", Group: "Application", Order: 25,
			Description: "A data flow or integration between applications.",
			Fields: []Field{
				{Key: "name", Label: "Name", Type: "text", Recommended: true},
				{Key: "protocol", Label: "Protocol / standard", Type: "text", Recommended: true, Help: "e.g. FHIR, HL7v2, SFTP, REST"},
				{Key: "frequency", Label: "Frequency", Type: "select", Options: []string{"Real-time", "Hourly", "Daily", "Weekly", "Ad hoc"}},
				{Key: "dataClassification", Label: "Data classification", Type: "select", Options: dataClass, Recommended: true},
				{Key: "description", Label: "Description", Type: "textarea"},
			}},
		{Key: "database", Label: "Database", Plural: "Databases", Colour: "#b8323f", Icon: "database", Group: "Technology", Order: 30,
			Description: "A database instance or data store that holds application data.",
			Fields: append([]Field{
				{Key: "name", Label: "Name", Type: "text", Recommended: true},
				{Key: "engine", Label: "Engine", Type: "text", Recommended: true},
				{Key: "engineVersion", Label: "Engine version", Type: "text", Recommended: true},
				{Key: "dataClassification", Label: "Data classification", Type: "select", Options: dataClass, Recommended: true},
				{Key: "sizeGb", Label: "Size (GB)", Type: "number"},
				{Key: "backup", Label: "Backup policy", Type: "text", Recommended: true},
				{Key: "encryptedAtRest", Label: "Encrypted at rest", Type: "select", Options: []string{"Yes", "No", "Unknown"}, Recommended: true},
			}, owner()...)},
		{Key: "server", Label: "Server", Plural: "Servers", Colour: "#ef8a17", Icon: "server", Group: "Technology", Order: 40,
			Description: "A physical host, virtual machine or cloud instance.",
			Fields: []Field{
				{Key: "name", Label: "Hostname", Type: "text", Recommended: true},
				{Key: "environment", Label: "Environment", Type: "reference", RefType: "environment", Recommended: true},
				{Key: "ipAddress", Label: "IP address", Type: "text", Recommended: true},
				{Key: "kind", Label: "Kind", Type: "select", Options: []string{"Physical", "Virtual machine", "Cloud instance", "Container host"}, Recommended: true},
				{Key: "os", Label: "Operating system", Type: "text", Recommended: true},
				{Key: "osVersion", Label: "OS version", Type: "text", Recommended: true},
				{Key: "role", Label: "Role", Type: "text"},
				{Key: "location", Label: "Site / region", Type: "text"},
				{Key: "cpu", Label: "vCPU / cores", Type: "number"},
				{Key: "memoryGb", Label: "Memory (GB)", Type: "number"},
				{Key: "serialNumber", Label: "Serial number", Type: "text"},
				{Key: "supportEnd", Label: "Warranty / support end", Type: "date", Recommended: true},
				{Key: "patchStatus", Label: "Patch status", Type: "select", Options: []string{"Current", "Behind", "Unsupported", "Unknown"}},
				{Key: "technicalOwner", Label: "Technical owner", Type: "text", Recommended: true},
			}},
		{Key: "cluster", Label: "Cluster", Plural: "Clusters", Colour: "#b5651d", Icon: "cluster", Group: "Technology", Order: 42,
			Description: "A group of hosts that runs workloads together: a vSphere or Hyper-V cluster, or a Kubernetes cluster.",
			Fields: []Field{
				{Key: "name", Label: "Name", Type: "text", Recommended: true},
				{Key: "kind", Label: "Kind", Type: "select", Options: []string{"vSphere", "Hyper-V", "Kubernetes", "Other"}, Recommended: true},
				{Key: "environment", Label: "Environment", Type: "reference", RefType: "environment", Recommended: true},
				{Key: "version", Label: "Version", Type: "text", Recommended: true},
				{Key: "hosts", Label: "Hosts / nodes", Type: "number"},
				{Key: "location", Label: "Site / region", Type: "text"},
				{Key: "highAvailability", Label: "High availability", Type: "select", Options: []string{"Yes", "No"}},
				{Key: "technicalOwner", Label: "Technical owner", Type: "text", Recommended: true},
			}},
		{Key: "network_device", Label: "Network device", Plural: "Network devices", Colour: "#00798c", Icon: "network", Group: "Technology", Order: 45,
			Description: "A router, switch, firewall, load balancer or wireless controller.",
			Fields: []Field{
				{Key: "name", Label: "Hostname", Type: "text", Recommended: true},
				{Key: "kind", Label: "Kind", Type: "select", Options: []string{"Router", "Switch", "Firewall", "Load balancer", "Wireless", "VPN"}, Recommended: true},
				{Key: "make", Label: "Make / model", Type: "text", Recommended: true},
				{Key: "firmware", Label: "Firmware", Type: "text", Recommended: true},
				{Key: "managementIp", Label: "Management IP", Type: "text"},
				{Key: "location", Label: "Site", Type: "text"},
				{Key: "supportEnd", Label: "Support end", Type: "date", Recommended: true},
			}},
		{Key: "cloud_account", Label: "Cloud account", Plural: "Cloud accounts", Colour: "#30638e", Icon: "cloud", Group: "Technology", Order: 50,
			Description: "An AWS account, Azure subscription or Google Cloud project.",
			Fields: []Field{
				{Key: "name", Label: "Name", Type: "text", Recommended: true},
				{Key: "provider", Label: "Provider", Type: "select", Options: []string{"AWS", "Azure", "Google Cloud", "Oracle Cloud", "Other"}, Recommended: true},
				{Key: "accountId", Label: "Account / subscription / project ID", Type: "text", Recommended: true},
				{Key: "purpose", Label: "Purpose", Type: "text"},
				{Key: "regions", Label: "Regions", Type: "tags"},
				{Key: "monthlySpend", Label: "Monthly spend", Type: "number"},
				{Key: "billingOwner", Label: "Billing owner", Type: "text", Recommended: true},
				{Key: "technicalOwner", Label: "Technical owner", Type: "text", Recommended: true},
			}},
		{Key: "environment", Label: "Environment", Plural: "Environments", Colour: "#4e8d3c", Icon: "env", Group: "Technology", Order: 55,
			Description: "A deployment environment with its DNS suffix and naming convention.",
			Fields: []Field{
				{Key: "name", Label: "Name", Type: "text", Recommended: true},
				{Key: "code", Label: "Short code", Type: "text", Recommended: true, Help: "Used in generated names, e.g. prd, stg, dev"},
				{Key: "dnsSuffix", Label: "DNS suffix", Type: "text", Recommended: true, Help: "e.g. prod.example.org"},
				{Key: "namingPattern", Label: "Server naming pattern", Type: "text", Recommended: true,
					Help: "Tokens: {app} {env} {role} {site} {nn} {nnn}. Example: {app}-{env}-{role}{nn}"},
				{Key: "networkRange", Label: "Network range(s)", Type: "tags"},
				{Key: "description", Label: "Description", Type: "textarea"},
			}},
		{Key: "dns_record", Label: "DNS record", Plural: "DNS records", Colour: "#8f2d56", Icon: "dns", Group: "Technology", Order: 56,
			Description: "A public or internal DNS name and what it points to.",
			Fields: []Field{
				{Key: "name", Label: "Fully qualified name", Type: "text", Recommended: true},
				{Key: "recordType", Label: "Type", Type: "select", Options: []string{"A", "AAAA", "CNAME", "MX", "TXT", "SRV", "NS", "PTR", "CAA"}, Recommended: true},
				{Key: "value", Label: "Value", Type: "text", Recommended: true},
				{Key: "ttl", Label: "TTL (seconds)", Type: "number"},
				{Key: "zone", Label: "Zone", Type: "text"},
				{Key: "environment", Label: "Environment", Type: "reference", RefType: "environment"},
				{Key: "visibility", Label: "Visibility", Type: "select", Options: []string{"Public", "Internal"}, Recommended: true},
			}},
		{Key: "repository", Label: "Code repository", Plural: "Code repositories", Colour: "#24292f", Icon: "code", Group: "Application", Order: 28,
			Description: "Source code in GitHub, GitLab or Azure DevOps, and the application it builds.",
			Fields: []Field{
				{Key: "name", Label: "Name", Type: "text", Recommended: true},
				{Key: "url", Label: "Address", Type: "url", Recommended: true},
				{Key: "platform", Label: "Platform", Type: "select", Options: []string{"GitHub", "GitLab", "Azure DevOps", "Other"}, Recommended: true},
				{Key: "language", Label: "Main language", Type: "text"},
				{Key: "visibility", Label: "Visibility", Type: "select", Options: []string{"Public", "Internal", "Private"}},
				{Key: "defaultBranch", Label: "Default branch", Type: "text"},
				{Key: "lastActivity", Label: "Last activity", Type: "date", Help: "The last push or change"},
				{Key: "archived", Label: "Archived", Type: "select", Options: []string{"Yes", "No"}},
				{Key: "owners", Label: "Owners", Type: "text", Help: "The teams or people responsible"},
			}},
		{Key: "saas", Label: "SaaS service", Plural: "SaaS services", Colour: "#5f0f40", Icon: "saas", Group: "Application", Order: 60,
			Description: "A software-as-a-service product in use, sanctioned or not.",
			Fields: []Field{
				{Key: "name", Label: "Name", Type: "text", Recommended: true},
				{Key: "purpose", Label: "Purpose", Type: "text", Recommended: true},
				{Key: "businessOwner", Label: "Business owner", Type: "text", Recommended: true},
				{Key: "seats", Label: "Users / seats", Type: "number"},
				{Key: "ssoIntegrated", Label: "SSO integrated", Type: "select", Options: []string{"Yes", "No", "Unknown"}, Recommended: true},
				{Key: "dataLocation", Label: "Data location", Type: "text", Recommended: true},
				{Key: "dataClassification", Label: "Data classification", Type: "select", Options: dataClass, Recommended: true},
				{Key: "sanctioned", Label: "Sanctioned", Type: "select", Options: []string{"Yes", "No", "Under review"}, Recommended: true},
			}},
		{Key: "licence", Label: "Licence", Plural: "Licences", Colour: "#9a6d38", Icon: "licence", Group: "Commercial", Order: 70,
			Description: "A software entitlement, to compare against what is deployed.",
			Fields: []Field{
				{Key: "name", Label: "Product", Type: "text", Recommended: true},
				{Key: "vendor", Label: "Vendor", Type: "text", Recommended: true},
				{Key: "metric", Label: "Licence metric", Type: "select", Options: []string{"Per user", "Per device", "Per core", "Subscription", "Enterprise", "Concurrent"}, Recommended: true},
				{Key: "entitlement", Label: "Entitlement (quantity)", Type: "number", Recommended: true},
				{Key: "deployed", Label: "Deployed / used (quantity)", Type: "number", Recommended: true},
				{Key: "annualCost", Label: "Annual cost", Type: "number"},
				{Key: "renewalDate", Label: "Renewal date", Type: "date", Recommended: true},
				{Key: "noticeDays", Label: "Notice period (days)", Type: "number"},
			}},
		{Key: "provider", Label: "Provider", Plural: "Providers", Colour: "#6c757d", Icon: "provider", Group: "Commercial", Order: 80,
			Description: "A supplier with a contract.",
			Fields: []Field{
				{Key: "name", Label: "Name", Type: "text", Recommended: true},
				{Key: "service", Label: "Service provided", Type: "text", Recommended: true},
				{Key: "contractEnd", Label: "Contract end", Type: "date", Recommended: true},
				{Key: "contractValue", Label: "Contract value", Type: "number"},
				{Key: "sla", Label: "SLA", Type: "text"},
				{Key: "contractOwner", Label: "Contract owner", Type: "text", Recommended: true},
			}},
	}
}

// DefaultRelationTypes lists the relationship vocabulary.
func DefaultRelationTypes() []RelationType {
	return []RelationType{
		{Key: "depends_on", Label: "depends on", Inverse: "is depended on by"},
		{Key: "runs_on", Label: "runs on", Inverse: "runs"},
		{Key: "hosted_in", Label: "is hosted in", Inverse: "hosts"},
		{Key: "deployed_in", Label: "is deployed in", Inverse: "contains"},
		{Key: "reads_from", Label: "reads from", Inverse: "is read by"},
		{Key: "writes_to", Label: "writes to", Inverse: "is written by"},
		{Key: "sends_data_to", Label: "sends data to", Inverse: "receives data from"},
		{Key: "authenticates_via", Label: "authenticates via", Inverse: "authenticates"},
		{Key: "connects_through", Label: "connects through", Inverse: "carries traffic for"},
		{Key: "resolves_to", Label: "resolves to", Inverse: "is named by"},
		{Key: "backed_up_by", Label: "is backed up by", Inverse: "backs up"},
		{Key: "licensed_by", Label: "is licensed by", Inverse: "licenses"},
		{Key: "supported_by", Label: "is supported by", Inverse: "supports"},
		{Key: "supports_capability", Label: "supports", Inverse: "is supported by application"},
		{Key: "part_of", Label: "is part of", Inverse: "includes"},
		{Key: "used_by", Label: "is used by", Inverse: "uses"},
		{Key: "owned_by", Label: "is owned by", Inverse: "owns"},
		{Key: "builds", Label: "builds", Inverse: "is built from"},
		{Key: "member_of", Label: "is a member of", Inverse: "has member"},
	}
}

// Collection names for system data. They start with an underscore so the
// generic inventory API refuses them.
const (
	CollUsers          = "_user"
	CollRoles          = "_role"
	CollSessions       = "_session"
	CollAudit          = "_audit"
	CollSettings       = "_setting"
	CollFactSheetTypes = "_factsheet_type"
	CollRelationTypes  = "_relation_type"
	CollOIDCState      = "_oidc_state"
	CollTokens         = "_api_token"
	CollDiscovered     = "_discovered"
	CollSources        = "_ingest_source"
	CollProvenance     = "_provenance"
	CollCollectors     = "_collector"
	CollRuns           = "_run"
	CollConnTests      = "_conn_test"
	CollIdPs           = "_identity_provider"
	CollIntel          = "_intel"
	CollProbes         = "_probe"
	CollProbeKeys      = "_probe_key"
	CollAgentGroups    = "_agent_group"
	CollDeployments    = "_deployment"
	CollHostKeys       = "_host_key"
	CollPacks          = "_pack"
	CollWebhooks       = "_webhook"
	CollDeliveries     = "_webhook_delivery"
	CollEventState     = "_event_state"
	CollEvents         = "_event"
	CollTickets        = "_ticket"
	CollCMDBLinks      = "_cmdb_link"
	CollCheckResults   = "_check_result"
	CollAlertSources   = "_alert_source"
	CollAlerts         = "_alert"
	CollSCIM           = "_scim_config"
	CollSCIMGroups     = "_scim_group"
	// CollRelations holds the dependency edges. It is an ordinary collection.
	CollRelations = "relation"
)
