package probe

import (
	"encoding/json"
	"fmt"
	"strings"
)

// winResult is what windows.ps1 prints.
type winResult struct {
	MachineGUID    string            `json:"machineGuid"`
	Caption        string            `json:"caption"`
	Version        string            `json:"version"`
	DisplayVersion string            `json:"displayVersion"`
	UBR            string            `json:"ubr"`
	LastBoot       string            `json:"lastBoot"`
	Memory         float64           `json:"memory"`
	Manufacturer   string            `json:"manufacturer"`
	Model          string            `json:"model"`
	Serial         string            `json:"serial"`
	AssetTag       string            `json:"assetTag"`
	Domain         string            `json:"domain"`
	PartOfDomain   bool              `json:"partOfDomain"`
	Services       oneOrMany[string] `json:"services"`
	Sockets        oneOrMany[struct {
		S  string `json:"s"`
		LA string `json:"la"`
		LP int    `json:"lp"`
		RA string `json:"ra"`
		RP int    `json:"rp"`
		N  string `json:"n"`
	}] `json:"sockets"`
	Software oneOrMany[struct {
		N string `json:"n"`
		V string `json:"v"`
		P string `json:"p"`
	}] `json:"software"`
	Pending         *int              `json:"pending"`
	PendingSecurity *int              `json:"pendingSecurity"`
	CVEs            oneOrMany[string] `json:"cves"`
	LastPatched     string            `json:"lastPatched"`
	RebootRequired  *bool             `json:"rebootRequired"`
	Warnings        oneOrMany[string] `json:"warnings"`
}

// oneOrMany reads Windows PowerShell's JSON, which can write a one-item
// list as the item itself.
type oneOrMany[T any] []T

func (o *oneOrMany[T]) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "null" {
		*o = nil
		return nil
	}
	if strings.HasPrefix(s, "[") {
		var v []T
		if err := json.Unmarshal(b, &v); err != nil {
			return err
		}
		*o = v
		return nil
	}
	var one T
	if err := json.Unmarshal(b, &one); err != nil {
		return err
	}
	*o = []T{one}
	return nil
}

// ApplyWindows fills a report from windows.ps1's output.
func ApplyWindows(raw []byte, r *Report) error {
	raw = []byte(strings.TrimPrefix(strings.TrimSpace(string(raw)), "\ufeff"))
	var w winResult
	if err := json.Unmarshal(raw, &w); err != nil {
		return fmt.Errorf("reading the PowerShell result: %w", err)
	}
	if w.MachineGUID != "" {
		r.HostID = HostIDFrom(w.MachineGUID)
	}
	r.OS = strings.TrimSpace(strings.TrimPrefix(w.Caption, "Microsoft "))
	if r.OS == "" {
		r.OS = "Windows"
	}
	build := w.Version
	if w.UBR != "" {
		build += "." + w.UBR
	}
	r.OSVersion = strings.TrimSpace(strings.TrimSpace(w.DisplayVersion + " (build " + build + ")"))
	if build == "" {
		r.OSVersion = w.DisplayVersion
	}
	r.Kernel = w.Version
	r.LastBoot = w.LastBoot
	if w.Memory > 0 {
		r.MemoryGB = roundGB(w.Memory)
	}
	if usefulWinSerial(w.Serial) {
		r.Serial = strings.TrimSpace(w.Serial)
	}
	r.Kind = windowsKind(w.Manufacturer, w.Model, w.AssetTag)
	if w.PartOfDomain && w.Domain != "" && r.Hostname != "" {
		r.FQDN = strings.ToLower(r.Hostname + "." + w.Domain)
	}
	r.Services = append(r.Services, w.Services...)
	var socks []Socket
	for _, s := range w.Sockets {
		st := ""
		switch strings.ToLower(s.S) {
		case "listen", "2":
			st = "LISTEN"
		case "established", "5":
			st = "ESTABLISHED"
		default:
			continue
		}
		socks = append(socks, Socket{LocalIP: s.LA, LocalPort: s.LP, RemoteIP: s.RA, RemotePort: s.RP, State: st, Process: s.N})
	}
	r.Listeners, r.Connections = Classify(socks)
	for _, s := range w.Software {
		r.Software = append(r.Software, Software{Name: strings.TrimSpace(s.N), Version: strings.TrimSpace(s.V), Publisher: strings.TrimSpace(s.P), Source: "windows"})
	}
	p := &r.Patch
	p.Manager = "windows-update"
	if w.Pending != nil {
		p.Pending = *w.Pending
	}
	if w.PendingSecurity != nil {
		p.PendingSecurity = *w.PendingSecurity
	}
	p.CVEs = append(p.CVEs, w.CVEs...)
	p.LastPatched = w.LastPatched
	p.RebootRequired = w.RebootRequired
	for _, x := range w.Warnings {
		r.warn("%s", x)
	}
	return nil
}

func usefulWinSerial(s string) bool {
	return usefulSerial(s) && !strings.HasPrefix(strings.ToLower(s), "vmware-")
}

func windowsKind(manufacturer, model, assetTag string) string {
	all := strings.ToLower(manufacturer + " " + model)
	switch {
	case assetTag == "7783-7084-3265-9085-8269-3286-77", strings.Contains(all, "amazon ec2"), strings.Contains(all, "google"):
		return "Cloud instance"
	case strings.Contains(all, "virtual"), strings.Contains(all, "vmware"), strings.Contains(all, "qemu"), strings.Contains(all, "kvm"),
		strings.Contains(all, "xen"), strings.Contains(all, "virtualbox"), strings.Contains(all, "parallels"):
		return "Virtual machine"
	case all == " ":
		return ""
	}
	return "Physical"
}

func usefulSerial(s string) bool {
	l := strings.ToLower(strings.TrimSpace(s))
	if len(l) < 3 {
		return false
	}
	for _, junk := range []string{"none", "not specified", "to be filled", "default string", "system serial number", "0123456789", "n/a", "oem"} {
		if strings.Contains(l, junk) {
			return false
		}
	}
	return strings.Trim(l, "0 ") != ""
}
