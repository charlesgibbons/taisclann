package api

import (
	"errors"
	"net/http"
	"slices"
	"sort"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// The discovery set-up journey: a first-time guide from "we have these
// tools" to discovery running and reviewed. Only the choices people make are
// stored; every step's progress is worked out from the collectors,
// connections, runs and review queue as they are, so the journey cannot
// disagree with what is really set up.

// A tool an organisation may have, and what to connect for it.
type journeyTool struct {
	Key     string         `json:"key"`
	Label   string         `json:"label"`
	Group   string         `json:"group"`
	Help    string         `json:"help,omitempty"`
	Adapter string         `json:"adapter,omitempty"` // empty: nothing to connect yet
	Prefill map[string]any `json:"prefill,omitempty"` // starting values for the wizard
	Order   int            `json:"-"`
	Reason  string         `json:"-"`
}

// The catalogue, in the order the journey recommends connecting them:
// identity first (quick, and covers SaaS), then devices, cloud, inventory and
// the CMDB, then spreadsheets to fill the gaps.
var journeyTools = []journeyTool{
	{Key: "entra", Label: "Microsoft Entra ID or Microsoft 365", Group: "Identity and sign-in", Adapter: "entra", Order: 10,
		Reason: "Quick to connect, and finds the SaaS and applications people sign in to, who uses them and by department."},
	{Key: "okta", Label: "Okta", Group: "Identity and sign-in", Adapter: "okta", Order: 11,
		Reason: "The applications people sign in to through Okta, who is assigned, who used them in the last month and by department."},
	{Key: "google", Label: "Google Workspace", Group: "Identity and sign-in", Adapter: "google-workspace", Order: 12,
		Reason: "The third-party apps people have signed in to with their Google accounts, and the access they granted."},
	{Key: "m365", Label: "Microsoft 365 usage", Group: "Identity and sign-in", Adapter: "m365-usage", Order: 13,
		Reason: "How many people use Exchange, OneDrive, SharePoint and Teams each month."},
	{Key: "intune", Label: "Microsoft Intune", Group: "Devices", Adapter: "intune", Order: 20,
		Reason: "The software installed on Windows PCs, with versions and departments."},
	{Key: "jamf", Label: "Jamf Pro", Group: "Devices", Adapter: "jamf", Order: 21,
		Reason: "The software installed on Macs, with versions and departments."},
	{Key: "sccm", Label: "Microsoft Configuration Manager (SCCM)", Group: "Devices", Adapter: "sccm", Order: 22,
		Help:   "Needs a PowerShell script scheduled on Windows; the wizard has it.",
		Reason: "Servers with their latest update date, and the software installed across managed PCs."},
	{Key: "defender", Label: "Microsoft Defender for Endpoint", Group: "Devices", Adapter: "defender", Order: 23,
		Reason: "Which servers are missing updates, and installed software with its known vulnerabilities."},
	{Key: "aws", Label: "Amazon Web Services", Group: "Cloud", Adapter: "aws", Order: 30,
		Reason: "EC2 instances, RDS databases, Lambda functions, EKS clusters, S3 buckets and load balancers across your regions, read directly from AWS."},
	{Key: "azure", Label: "Microsoft Azure", Group: "Cloud", Adapter: "azure", Order: 31,
		Reason: "Virtual machines, databases, storage, AKS clusters, App Service apps and load balancers across your subscriptions, from Resource Graph."},
	{Key: "gcp", Label: "Google Cloud", Group: "Cloud", Adapter: "gcp", Order: 32,
		Reason: "Instances, Cloud SQL, buckets, GKE clusters, Cloud Run and Cloud Functions for your organisation, from Cloud Asset Inventory."},
	{Key: "cartography", Label: "Cartography (already running)", Group: "Cloud", Adapter: "cartography", Order: 33,
		Help:   "If you already run Cartography, it can stand in for the AWS, Azure and Google Cloud connections.",
		Reason: "Cloud accounts, servers, databases and DNS from the graph you already have."},
	{Key: "steampipeMcp", Label: "Steampipe, through its MCP server", Group: "Cloud", Adapter: "steampipe-mcp", Order: 34,
		Help:   "Runs on a collector built with the Steampipe MCP server (the collector-mcp image).",
		Reason: "Cloud servers and databases from Steampipe, with SQL you can change to reach any of its 150+ plugins."},
	{Key: "gcpAssetMcp", Label: "Google Cloud, through its Asset Inventory MCP server", Group: "Cloud", Adapter: "gcp-asset-mcp", Order: 34,
		Help:   "Google's own hosted MCP server; an alternative to the Google Cloud connection.",
		Reason: "Instances, Cloud SQL, GKE clusters and Cloud Run services for a project, folder or organisation."},
	{Key: "cloudqueryMcp", Label: "CloudQuery, through its MCP server", Group: "Cloud", Adapter: "cloudquery-mcp", Order: 34,
		Help:   "If you already sync your clouds with CloudQuery.",
		Reason: "AWS instances and databases, and Azure and Google Cloud virtual machines, from CloudQuery's database."},
	{Key: "vcenter", Label: "VMware vCenter", Group: "On-premises", Adapter: "vcenter", Order: 35,
		Reason: "Clusters, ESXi hosts and virtual machines, and which host each machine runs on."},
	{Key: "hyperv", Label: "Microsoft Hyper-V or SCVMM", Group: "On-premises", Adapter: "hyperv", Order: 36,
		Help:   "Needs a PowerShell script scheduled on Windows; the wizard has it.",
		Reason: "Hyper-V clusters, hosts and virtual machines."},
	{Key: "kubernetes", Label: "Kubernetes", Group: "On-premises", Adapter: "kubernetes", Order: 37,
		Help:   "On-premises or in the cloud (AKS, EKS, GKE).",
		Reason: "The applications running in each cluster, with their container images, and the nodes."},
	{Key: "lansweeper", Label: "Lansweeper", Group: "Inventory and CMDB", Adapter: "lansweeper", Order: 40,
		Reason: "On-premises servers and network devices that Lansweeper has scanned."},
	{Key: "servicenow", Label: "ServiceNow", Group: "Inventory and CMDB", Adapter: "servicenow", Order: 50,
		Reason: "What the CMDB already knows: servers, applications, business applications, databases and what runs on what."},
	{Key: "servicenowMcp", Label: "ServiceNow service maps (CMDB MCP server)", Group: "Inventory and CMDB", Adapter: "servicenow-mcp", Order: 50,
		Help:   "ServiceNow's own CMDB MCP server, alongside the ServiceNow connection.",
		Reason: "Application services and the servers in each one's service map: what runs on what, as ServiceNow maps it."},
	{Key: "netboxMcp", Label: "NetBox (MCP server)", Group: "Inventory and CMDB", Adapter: "netbox-mcp", Order: 52,
		Help:   "NetBox Labs' read-only MCP server, run beside your NetBox.",
		Reason: "Devices (servers, switches, routers, firewalls) and virtual machines, with their sites, makes and models."},
	{Key: "topdesk", Label: "TOPdesk", Group: "Inventory and CMDB", Adapter: "topdesk", Order: 51,
		Reason: "Servers and applications recorded in TOPdesk Asset Management."},
	{Key: "jiraAssets", Label: "Jira Service Management Assets", Group: "Inventory and CMDB", Adapter: "jira-assets", Order: 52,
		Reason: "Servers, applications and databases kept as Assets objects in Jira Service Management."},
	{Key: "itop", Label: "iTop", Group: "Inventory and CMDB", Adapter: "itop", Order: 53,
		Reason: "Servers, virtual machines, application solutions and database servers from iTop's CMDB."},
	{Key: "freshservice", Label: "Freshservice", Group: "Inventory and CMDB", Adapter: "freshservice", Order: 54,
		Reason: "Servers among Freshservice's assets, and the software it has discovered."},
	{Key: "bmcHelix", Label: "BMC Helix CMDB", Group: "Inventory and CMDB", Adapter: "bmc-helix", Order: 55,
		Reason: "Computer systems, applications and databases from the BMC CMDB."},
	{Key: "otherCmdb", Label: "Another CMDB or asset tool with an API", Group: "Inventory and CMDB", Adapter: "rest", Order: 60,
		Help:   "Ivanti, NetBox, Snipe-IT and others, described in YAML.",
		Reason: "Describe its API and how its records map to fact sheets."},
	{Key: "mcp", Label: "Any MCP server", Group: "Inventory and CMDB", Adapter: "mcp", Order: 61,
		Help:   "Model Context Protocol servers from GitHub, cloud providers, ticketing tools and others.",
		Reason: "Fixed, read-only tool calls on a schedule, mapped to fact sheets like an API."},
	{Key: "github", Label: "GitHub", Group: "Code", Adapter: "github", Order: 62,
		Reason: "Code repositories, and the applications they build."},
	{Key: "gitlab", Label: "GitLab", Group: "Code", Adapter: "gitlab", Order: 63,
		Reason: "Code repositories, and the applications they build."},
	{Key: "azureDevops", Label: "Azure DevOps", Group: "Code", Adapter: "azure-devops", Order: 64,
		Reason: "Code repositories, and the projects or applications they build."},
	{Key: "ods", Label: "NHS Organisation Data Service", Group: "NHS", Adapter: "nhs-ods", Order: 66,
		Help:   "For NHS organisations: your ODS code is all it needs.",
		Reason: "Your organisation and its sites, with ODS codes, for departments and locations."},
	{Key: "spreadsheets", Label: "Spreadsheets or exports", Group: "Spreadsheets", Adapter: "file", Order: 70,
		Help:   "An applications register, a patch report, a licence list: CSV, JSON or YAML.",
		Reason: "Fills the gaps the other sources leave, such as owners and patch dates."},
}

type journeyState struct {
	Tools       []string `json:"tools"`
	Skipped     []string `json:"skipped"` // plan items (tool keys) skipped for now
	ReviewDone  bool     `json:"reviewDone"`
	RulesDone   bool     `json:"rulesDone"`
	CompletedAt string   `json:"completedAt,omitempty"`
	Dismissed   bool     `json:"dismissed"`
	UpdatedAt   string   `json:"updatedAt,omitempty"`
}

const journeyDoc = "discovery-journey"

func (s *Server) loadJourney(r *http.Request) (journeyState, error) {
	var st journeyState
	d, err := s.Store.Get(r.Context(), model.CollSettings, journeyDoc)
	if errors.Is(err, store.ErrNotFound) {
		return journeyState{Tools: []string{}, Skipped: []string{}}, nil
	}
	if err != nil {
		return st, err
	}
	if err := adapter.Remarshal(d.Data, &st); err != nil {
		return st, err
	}
	if st.Tools == nil {
		st.Tools = []string{}
	}
	if st.Skipped == nil {
		st.Skipped = []string{}
	}
	return st, nil
}

type journeyConn struct {
	Name          string `json:"name"`
	DisplayName   string `json:"displayName"`
	LastRunStatus string `json:"lastRunStatus,omitempty"`
	AutoApprove   bool   `json:"autoApprove"`
}

type journeyItem struct {
	Tool        string         `json:"tool"`
	Label       string         `json:"label"`
	Adapter     string         `json:"adapter,omitempty"`
	Title       string         `json:"title,omitempty"`
	Reason      string         `json:"reason,omitempty"`
	Help        string         `json:"help,omitempty"`
	Prefill     map[string]any `json:"prefill,omitempty"`
	Status      string         `json:"status"` // todo, connected, running, failed, skipped, unsupported
	Connections []journeyConn  `json:"connections"`
}

func (s *Server) getJourney(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	st, err := s.loadJourney(r)
	if err != nil {
		storeErr(w, err)
		return
	}
	// Connections by adapter.
	srcs, err := store.ListAll(ctx, s.Store, model.CollSources, store.ListOptions{})
	if err != nil {
		storeErr(w, err)
		return
	}
	byAdapter := map[string][]journeyConn{}
	for _, d := range srcs {
		if d.Data["deleted"] == true || d.Data["enabled"] == false {
			continue
		}
		name := str(d.Data["displayName"])
		if name == "" {
			name = d.ID
		}
		aa, _ := d.Data["autoApprove"].(map[string]any)
		auto := false
		for _, v := range aa {
			auto = auto || (str(v) != "" && str(v) != "never")
		}
		byAdapter[str(d.Data["adapter"])] = append(byAdapter[str(d.Data["adapter"])],
			journeyConn{Name: d.ID, DisplayName: name, LastRunStatus: str(d.Data["lastRunStatus"]), AutoApprove: auto})
	}
	// The plan: the chosen tools, in the recommended order. Tools sharing an
	// adapter (Steampipe for each cloud) share its connections.
	tools := slices.Clone(journeyTools)
	sort.SliceStable(tools, func(i, j int) bool { return tools[i].Order < tools[j].Order })
	plan := []journeyItem{}
	for _, t := range tools {
		if !slices.Contains(st.Tools, t.Key) {
			continue
		}
		it := journeyItem{Tool: t.Key, Label: t.Label, Adapter: t.Adapter, Reason: t.Reason, Help: t.Help, Prefill: t.Prefill,
			Connections: byAdapter[t.Adapter]}
		if it.Connections == nil {
			it.Connections = []journeyConn{}
		}
		if a, ok := adapter.Get(t.Adapter); ok {
			it.Title = a.Manifest().Title
		}
		switch {
		case t.Adapter == "":
			it.Status = "unsupported"
		case len(it.Connections) > 0:
			it.Status = "connected"
			for _, c := range it.Connections {
				switch c.LastRunStatus {
				case "failed":
					it.Status = "failed"
				case "ok", "suspect":
					if it.Status != "failed" {
						it.Status = "running"
					}
				}
			}
		case slices.Contains(st.Skipped, t.Key):
			it.Status = "skipped"
		default:
			it.Status = "todo"
		}
		plan = append(plan, it)
	}
	// Collectors: needed unless the only source is uploaded spreadsheets.
	colls, _ := store.ListAll(ctx, s.Store, model.CollCollectors, store.ListOptions{})
	online, total := 0, 0
	now := time.Now().UTC()
	for _, c := range colls {
		if str(c.Data["status"]) == "disabled" {
			continue
		}
		total++
		if collectorStatus(c, now) == "online" {
			online++
		}
	}
	needCollector := false
	for _, it := range plan {
		if it.Adapter != "" && it.Adapter != "file" {
			needCollector = true
		}
	}
	// The review queue.
	recs, _ := store.ListAll(ctx, s.Store, model.CollDiscovered, store.ListOptions{})
	pending, approved, conflicts := 0, 0, 0
	for _, d := range recs {
		switch str(d.Data["status"]) {
		case "pending":
			pending++
		case "approved":
			approved++
			if c, _ := d.Data["conflicts"].(map[string]any); len(c) > 0 {
				conflicts++
			}
		}
	}
	connected := 0
	allDecided := len(plan) > 0
	for _, it := range plan {
		switch it.Status {
		case "todo":
			allDecided = false
		case "connected", "running", "failed":
			connected++
		}
	}
	steps := []map[string]any{
		{"key": "tools", "title": "What you have", "done": len(st.Tools) > 0},
		{"key": "collectors", "title": "Where collectors run", "done": len(plan) > 0 && (!needCollector || online > 0), "needed": needCollector},
		{"key": "connect", "title": "Connect your sources", "done": allDecided && connected > 0},
		{"key": "review", "title": "First review", "done": st.ReviewDone || (approved > 0 && pending == 0)},
		{"key": "rules", "title": "Review rules", "done": st.RulesDone},
		{"key": "done", "title": "Done", "done": st.CompletedAt != ""},
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"catalog": journeyTools, "state": st, "plan": plan, "steps": steps,
		"collectors": map[string]int{"total": total, "online": online},
		"review":     map[string]int{"pending": pending, "approved": approved, "conflicts": conflicts},
	})
}

func (s *Server) putJourney(w http.ResponseWriter, r *http.Request) {
	var in journeyState
	if !readJSON(w, r, &in, 64<<10) {
		return
	}
	known := map[string]bool{}
	for _, t := range journeyTools {
		known[t.Key] = true
	}
	for _, list := range [][]string{in.Tools, in.Skipped} {
		if len(list) > len(journeyTools) {
			writeErr(w, http.StatusBadRequest, "too many tools")
			return
		}
		for _, k := range list {
			if !known[k] {
				writeErr(w, http.StatusBadRequest, "unknown tool: "+k)
				return
			}
		}
	}
	if in.Tools == nil {
		in.Tools = []string{}
	}
	if in.Skipped == nil {
		in.Skipped = []string{}
	}
	if in.CompletedAt != "" {
		if _, err := time.Parse(time.RFC3339, in.CompletedAt); err != nil {
			writeErr(w, http.StatusBadRequest, "completedAt must be an RFC 3339 time")
			return
		}
	}
	in.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	ctx := r.Context()
	data := map[string]any{}
	if err := adapter.Remarshal(in, &data); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	actor := principal(r).UserID
	if _, err := s.Store.Get(ctx, model.CollSettings, journeyDoc); errors.Is(err, store.ErrNotFound) {
		_, err = s.Store.Create(ctx, model.CollSettings, journeyDoc, data, actor)
		if err != nil {
			storeErr(w, err)
			return
		}
	} else if _, err := s.Store.Update(ctx, model.CollSettings, journeyDoc, data, 0, actor); err != nil {
		storeErr(w, err)
		return
	}
	s.audit(r, "update", model.CollSettings, journeyDoc, "Discovery set-up", nil, map[string]any{"tools": in.Tools, "completed": in.CompletedAt != ""})
	s.getJourney(w, r)
}
