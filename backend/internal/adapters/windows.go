package adapters

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// Windows systems with no simple web API: Configuration Manager (SCCM) and
// Hyper-V or SCVMM. A PowerShell script, scheduled on Windows, exports them
// to JSON, and a collector reads the file. No Windows sign-in from the
// collector, and nothing to install on it.

//go:embed windows/Export-SccmInventory.ps1
var sccmScript string

//go:embed windows/Export-HyperVInventory.ps1
var hypervScript string

func init() {
	adapter.Register(sccmAdapter{})
	adapter.Register(hypervAdapter{})
}

func exportFields(def string) []adapter.Field {
	return []adapter.Field{
		{Key: "path", Label: "Export file", Type: "text", Required: true, Default: def, Group: "Connection",
			Help: "Where the collector finds the script's output: a path inside its /data/inputs folder"},
		{Key: "maxAgeHours", Label: "Oldest export to accept (hours)", Type: "number", Default: 48, Group: "Scope",
			Help: "An older file fails the run, so a stopped export is noticed rather than read as nothing having changed"},
	}
}

const maxExportBytes = 200 << 20

// readExport reads an export file, checks its format and age, and decodes it.
func readExport(cfg adapter.Config, format string, out any) (time.Time, error) {
	path := cfg.String("path")
	if path == "" {
		return time.Time{}, errors.New("the export file is required")
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return time.Time{}, fmt.Errorf("no export at %s yet: has the script run, and is its folder mounted into the collector?", path)
		}
		return time.Time{}, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxExportBytes+1))
	if err != nil {
		return time.Time{}, err
	}
	if len(raw) > maxExportBytes {
		return time.Time{}, fmt.Errorf("the export is larger than %d MB", maxExportBytes>>20)
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf")) // Windows PowerShell writes a byte-order mark
	var head struct{ Format, GeneratedAt string }
	if err := json.Unmarshal(raw, &head); err != nil {
		return time.Time{}, fmt.Errorf("the export is not JSON: %v", err)
	}
	if head.Format != format {
		return time.Time{}, fmt.Errorf("the export's format is %q; this connection reads %q", head.Format, format)
	}
	at, err := time.Parse(time.RFC3339, head.GeneratedAt)
	if err != nil {
		return time.Time{}, errors.New("the export has no valid generatedAt time")
	}
	if max := time.Duration(cfg.Int("maxAgeHours", 48)) * time.Hour; max > 0 && time.Since(at) > max {
		return at, fmt.Errorf("the export was made %s ago, more than the %s allowed: check the scheduled task", time.Since(at).Round(time.Hour), max)
	}
	return at, json.Unmarshal(raw, out)
}

func exportCheck(cfg adapter.Config, format string, summary func() string, out any) []adapter.Check {
	at, err := readExport(cfg, format, out)
	if err != nil {
		return []adapter.Check{{Name: "Export file", OK: false, Detail: err.Error()}}
	}
	return []adapter.Check{{Name: "Export file", OK: true, Detail: fmt.Sprintf("made %s; %s", at.UTC().Format("2 Jan 2006 15:04 UTC"), summary())}}
}

// ---- Configuration Manager --------------------------------------------------

type sccmAdapter struct{}

type sccmExport struct {
	SiteCode string `json:"siteCode"`
	Servers  []struct {
		Name, Domain, OS, OSVersion       string
		IPAddresses                       []string `json:"ipAddresses"`
		LastPatched, LastSeen             string
		Manufacturer, Model, SerialNumber string
	} `json:"servers"`
	Software []struct {
		Name, Publisher string
		Devices         int
		Versions        map[string]int
	} `json:"software"`
}

func (sccmAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "sccm", Title: "Microsoft Configuration Manager", Category: "Devices", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Servers with the date of their latest update, and the software installed across managed devices, from a scheduled PowerShell export.",
		Types:       []string{"server", "application"},
		Fields: append(exportFields("/data/inputs/sccm/inventory.json"),
			adapter.Field{Key: "minDevices", Label: "Minimum devices per product", Type: "number", Default: 5, Group: "Scope"},
			adapter.Field{Key: "exclude", Label: "Leave out names containing", Type: "list", Group: "Scope", Default: toAnyList(defaultSoftwareExclude)},
		),
		Permissions: []adapter.Permission{{Name: "Read-only Analyst", Detail: "The Configuration Manager security role for the account that runs the export script"}},
		Setup:       []adapter.Script{{Title: "Export-SccmInventory.ps1: schedule it daily on a machine that can reach the SMS Provider", Language: "powershell", Body: sccmScript}},
	}
}

func (sccmAdapter) Check(_ context.Context, cfg adapter.Config) []adapter.Check {
	var e sccmExport
	return exportCheck(cfg, "taisclann-sccm/1", func() string {
		return fmt.Sprintf("site %s, %d servers, %d products", e.SiteCode, len(e.Servers), len(e.Software))
	}, &e)
}

func (sccmAdapter) Collect(_ context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	var e sccmExport
	if _, err := readExport(cfg, "taisclann-sccm/1", &e); err != nil {
		return adapter.Result{}, err
	}
	site := strings.ToLower(e.SiteCode)
	var items []Item
	for _, s := range e.Servers {
		name := strings.ToLower(strings.TrimSpace(s.Name))
		if name == "" {
			continue
		}
		data := map[string]any{"name": name, "os": s.OS, "osVersion": s.OSVersion, "lastPatched": s.LastPatched, "lastSeen": s.LastSeen,
			"serialNumber": s.SerialNumber, "model": strings.TrimSpace(s.Manufacturer + " " + s.Model)}
		if len(s.IPAddresses) > 0 {
			data["ipAddress"] = s.IPAddresses[0]
		}
		m := []Match{{Field: "name", Value: name}}
		if s.SerialNumber != "" {
			m = append([]Match{{Field: "serialNumber", Value: s.SerialNumber}}, m...)
		}
		items = append(items, Item{Type: "server", Key: "sccm:" + site + ":" + name, Data: compact(data), Match: m})
	}
	o := softwareOpts(cfg)
	for _, p := range e.Software {
		if p.Devices < o.minDevices || o.excluded(p.Name) {
			continue
		}
		type vc struct {
			v string
			n int
		}
		var vs []vc
		for v, n := range p.Versions {
			if v != "" {
				vs = append(vs, vc{v, n})
			}
		}
		sort.Slice(vs, func(i, j int) bool { return vs[i].n > vs[j].n || (vs[i].n == vs[j].n && vs[i].v > vs[j].v) })
		parts := make([]string, len(vs))
		for i, x := range vs {
			parts[i] = fmt.Sprintf("%s (%d)", x.v, x.n)
		}
		// Its own fields, as devices co-managed with Intune would otherwise
		// be counted twice or disagree.
		items = append(items, Item{Type: "application", Key: "sccm:" + site + ":software:" + productKey(p.Name),
			Data:  compact(map[string]any{"name": p.Name, "vendor": p.Publisher, "sccmDevices": float64(p.Devices), "sccmVersions": strings.Join(parts, ", ")}),
			Match: []Match{{Field: "name", Value: p.Name}}})
	}
	return adapter.Result{Types: []string{"server", "application"}}, emitAll(out, items)
}

// ---- Hyper-V and SCVMM ------------------------------------------------------

type hypervAdapter struct{}

type hypervExport struct {
	Source   string `json:"source"`
	Clusters []struct {
		Name  string
		Nodes int
	} `json:"clusters"`
	Hosts []struct {
		Name, Cluster, OS, OSVersion, SerialNumber string
		CPU                                        float64
		MemoryGb                                   float64
	} `json:"hosts"`
	VMs []struct {
		ID, Name, Host, Cluster, State, OS string
		CPU                                float64
		MemoryGb                           float64
		IPAddresses                        []string `json:"ipAddresses"`
	} `json:"vms"`
}

func (hypervAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "hyperv", Title: "Hyper-V and SCVMM", Category: "On-premises", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Hyper-V clusters, hosts and virtual machines, with which host each machine runs on, from a scheduled PowerShell export (SCVMM or the hosts themselves).",
		Types:       []string{"server", "cluster"},
		Fields:      exportFields("/data/inputs/hyperv/inventory.json"),
		Permissions: []adapter.Permission{{Name: "Read-only VMM role, or Hyper-V Administrators", Detail: "For the account that runs the export script: a read-only administrator role in SCVMM, or (without SCVMM) membership of each host's Hyper-V Administrators group"}},
		Setup:       []adapter.Script{{Title: "Export-HyperVInventory.ps1: schedule it daily", Language: "powershell", Body: hypervScript}},
	}
}

func (hypervAdapter) Check(_ context.Context, cfg adapter.Config) []adapter.Check {
	var e hypervExport
	return exportCheck(cfg, "taisclann-hyperv/1", func() string {
		return fmt.Sprintf("from %s: %d clusters, %d hosts, %d machines", e.Source, len(e.Clusters), len(e.Hosts), len(e.VMs))
	}, &e)
}

func (hypervAdapter) Collect(_ context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	var e hypervExport
	if _, err := readExport(cfg, "taisclann-hyperv/1", &e); err != nil {
		return adapter.Result{}, err
	}
	var items []Item
	for _, c := range e.Clusters {
		items = append(items, Item{Type: "cluster", Key: "hyperv:cluster:" + strings.ToLower(c.Name), Match: []Match{{Field: "name", Value: c.Name}},
			Data: map[string]any{"name": strings.ToLower(c.Name), "kind": "Hyper-V", "hosts": float64(c.Nodes), "highAvailability": "Yes"}})
	}
	for _, h := range e.Hosts {
		name := strings.ToLower(h.Name)
		it := Item{Type: "server", Key: "hyperv:host:" + name, Match: []Match{{Field: "name", Value: name}},
			Data: compact(map[string]any{"name": name, "kind": "Physical", "role": "Hyper-V host", "os": h.OS, "osVersion": h.OSVersion,
				"cpu": h.CPU, "memoryGb": h.MemoryGb, "serialNumber": h.SerialNumber})}
		if h.Cluster != "" {
			it.Relations = []Relation{{Type: "member_of", ToType: "cluster", ToKey: "hyperv:cluster:" + strings.ToLower(h.Cluster)}}
		}
		items = append(items, it)
	}
	for _, v := range e.VMs {
		name := strings.ToLower(v.Name)
		data := map[string]any{"name": name, "kind": "Virtual machine", "cpu": v.CPU, "memoryGb": v.MemoryGb, "powerState": v.State, "os": v.OS}
		if len(v.IPAddresses) > 0 {
			data["ipAddress"] = v.IPAddresses[0]
		}
		it := Item{Type: "server", Key: "hyperv:vm:" + strings.ToLower(cmpOr(v.ID, name)), Data: compact(data), Match: []Match{{Field: "name", Value: name}}}
		if v.Host != "" {
			it.Relations = []Relation{{Type: "runs_on", ToType: "server", ToKey: "hyperv:host:" + strings.ToLower(v.Host)}}
		}
		items = append(items, it)
	}
	return adapter.Result{Types: []string{"server", "cluster"}}, emitAll(out, items)
}
