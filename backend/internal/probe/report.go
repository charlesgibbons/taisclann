// Package probe is the Taisclann probe: a small program that runs on a
// server, reads what it can see there (the host, its services, listening
// ports and outbound connections, installed software and patch state) and
// sends it to Taisclann's ingest API. Nothing it sends reaches the register
// until a person approves it in the review queue.
//
// The probe only reads. It runs the operating system's own tools (systemctl,
// dpkg, rpm, PowerShell, launchctl and so on) and the files under /proc; it
// never changes the host, and it opens no port.
package probe

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Version is set at build time.
var Version = "dev"

// Report is everything the probe found on one host.
type Report struct {
	HostID       string       `json:"hostId"`
	Hostname     string       `json:"hostname"`
	FQDN         string       `json:"fqdn,omitempty"`
	IPs          []string     `json:"ips"`
	OS           string       `json:"os"`
	OSVersion    string       `json:"osVersion"`
	Kernel       string       `json:"kernel,omitempty"`
	Arch         string       `json:"architecture"`
	Kind         string       `json:"kind,omitempty"` // Physical, Virtual machine, Cloud instance, Container host
	CPU          int          `json:"cpu"`
	MemoryGB     float64      `json:"memoryGb,omitempty"`
	Serial       string       `json:"serialNumber,omitempty"`
	LastBoot     string       `json:"lastBoot,omitempty"` // YYYY-MM-DD
	Services     []string     `json:"services"`
	Listeners    []Listener   `json:"listeners"`
	Connections  []Connection `json:"connections"`
	Software     []Software   `json:"software"`
	Patch        Patch        `json:"patch"`
	Warnings     []string     `json:"warnings,omitempty"`
	CollectedAt  string       `json:"collectedAt"`
	ProbeVersion string       `json:"probeVersion"`
}

// Listener is a TCP port the host accepts connections on.
type Listener struct {
	Port    int    `json:"port"`
	Address string `json:"address"` // 0.0.0.0, ::, 127.0.0.1, or a specific address
	Process string `json:"process,omitempty"`
}

// Public says whether the listener accepts connections on every interface
// or on a routable address, rather than only on loopback.
func (l Listener) Public() bool {
	a := strings.Trim(l.Address, "[]")
	return !(strings.HasPrefix(a, "127.") || a == "::1" || a == "localhost")
}

// Connection is an outbound TCP connection the host keeps to another
// address: the host is the client.
type Connection struct {
	RemoteIP   string `json:"remoteIp"`
	RemotePort int    `json:"remotePort"`
	Process    string `json:"process,omitempty"`
}

// Software is one installed package or program.
type Software struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	// Source says where it was found: dpkg, rpm, apk (the distribution's
	// packages), windows (installed programs), macos (applications) or brew.
	Source    string `json:"source"`
	Publisher string `json:"publisher,omitempty"`
}

// Patch is the host's update state.
type Patch struct {
	Manager         string   `json:"manager,omitempty"` // apt, dnf, yum, zypper, apk, windows-update, softwareupdate
	Pending         int      `json:"pending"`           // updates available, -1 if unknown
	PendingSecurity int      `json:"pendingSecurity"`   // of which security updates, -1 if unknown
	CVEs            []string `json:"cves,omitempty"`    // fixed by the pending updates, where the manager says
	LastPatched     string   `json:"lastPatched,omitempty"`
	RebootRequired  *bool    `json:"rebootRequired,omitempty"`
}

// HostKey is the ingest key of the host's server item. Every item a probe
// sends starts with it, and Taisclann refuses any other.
func HostKey(hostID string) string { return "host:" + hostID }

// HostIDFrom derives a stable, non-reversible host ID from the machine's own
// identifier (machine-id, MachineGuid, IOPlatformUUID).
func HostIDFrom(machineID string) string {
	h := sha256.Sum256([]byte("taisclann-probe host v1\n" + strings.ToLower(strings.TrimSpace(machineID))))
	return hex.EncodeToString(h[:10])
}

// Item is what the ingest API takes.
type Item struct {
	Type      string         `json:"type"`
	Key       string         `json:"key"`
	Data      map[string]any `json:"data"`
	Match     []Match        `json:"match,omitempty"`
	Relations []Relation     `json:"relations,omitempty"`
}

type Match struct {
	Field string `json:"field"`
	Value string `json:"value"`
}

// Relation points at another item by key, or at whatever item or fact sheet
// matches a field (toMatch), such as the server with an IP address.
type Relation struct {
	Type    string  `json:"type"`
	ToType  string  `json:"toType"`
	ToKey   string  `json:"toKey,omitempty"`
	ToMatch []Match `json:"toMatch,omitempty"`
	Via     string  `json:"via,omitempty"`
}

// Limits keep a host's fact sheet well under Taisclann's 256 KB.
const (
	maxSoftware    = 3000
	maxSoftwareTxt = 140 << 10
	maxServices    = 400
	maxListeners   = 300
	maxConnections = 300
)

// dbEngines are the database engines recognised from a listening process.
var dbEngines = []struct {
	process []string
	engine  string
	pkg     []string // software names that carry its version
}{
	{[]string{"postgres", "postmaster"}, "PostgreSQL", []string{"postgresql", "postgresql-server", "postgres"}},
	{[]string{"mysqld"}, "MySQL", []string{"mysql-server", "mysql-community-server", "mysql"}},
	{[]string{"mariadbd", "mariadb"}, "MariaDB", []string{"mariadb-server", "mariadb"}},
	{[]string{"mongod"}, "MongoDB", []string{"mongodb-org-server", "mongodb-server", "mongodb"}},
	{[]string{"redis-server", "redis"}, "Redis", []string{"redis", "redis-server"}},
	{[]string{"sqlservr"}, "Microsoft SQL Server", []string{"microsoft sql server", "mssql-server"}},
	{[]string{"tnslsnr", "oracle"}, "Oracle Database", []string{"oracle database"}},
}

func procBase(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		p = p[i+1:]
	}
	return strings.TrimSuffix(p, ".exe")
}

func engineFor(process string) (string, []string) {
	b := procBase(process)
	for _, e := range dbEngines {
		for _, p := range e.process {
			if b == p || strings.HasPrefix(b, p+":") {
				return e.engine, e.pkg
			}
		}
	}
	return "", nil
}

// softwareVersion finds the version of the first package whose name starts
// with one of the given names.
func softwareVersion(sw []Software, names []string) string {
	for _, n := range names {
		for _, s := range sw {
			ln := strings.ToLower(s.Name)
			if ln == n || strings.HasPrefix(ln, n+"-") || strings.HasPrefix(ln, n+" ") || strings.HasPrefix(ln, n+"@") ||
				(strings.HasPrefix(ln, n) && len(ln) > len(n) && ln[len(n)] >= '0' && ln[len(n)] <= '9') {
				if s.Version != "" {
					return UpstreamVersion(s.Version)
				}
			}
		}
	}
	return ""
}

// UpstreamVersion strips a distribution's epoch and release from a package
// version: "1:10.11.6-0+deb12u1" becomes "10.11.6", "16.4-1.el9" "16.4".
func UpstreamVersion(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.Index(v, ":"); i >= 0 && i < 4 {
		v = v[i+1:]
	}
	for _, sep := range []string{"-", "+", "~"} {
		if i := strings.Index(v, sep); i > 0 {
			v = v[:i]
		}
	}
	return v
}

// SoftwareLine is how one program is written in the server's software field.
func SoftwareLine(s Software) string {
	return clean(s.Name) + " | " + clean(s.Version) + " | " + s.Source
}

func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '|' || r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// ListenerLine is how one listening port is written: "443/tcp 0.0.0.0 nginx".
func ListenerLine(l Listener) string {
	s := fmt.Sprintf("%d/tcp %s", l.Port, l.Address)
	if l.Process != "" {
		s += " " + clean(l.Process)
	}
	return s
}

// ConnectionLine is how one outbound connection is written: "10.0.0.5:5432 java".
func ConnectionLine(c Connection) string {
	s := fmt.Sprintf("%s:%d", c.RemoteIP, c.RemotePort)
	if strings.Contains(c.RemoteIP, ":") {
		s = fmt.Sprintf("[%s]:%d", c.RemoteIP, c.RemotePort)
	}
	if c.Process != "" {
		s += " " + clean(c.Process)
	}
	return s
}

func yesNo(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}

// Items turns a report into ingest items: the host as a server, each
// database engine it runs as a database, and its outbound connections as
// dependencies on the servers it talks to.
func Items(r Report) []Item {
	key := HostKey(r.HostID)
	today := time.Now().UTC().Format("2006-01-02")
	if t, err := time.Parse(time.RFC3339, r.CollectedAt); err == nil {
		today = t.UTC().Format("2006-01-02")
	}
	d := map[string]any{
		"name":         r.Hostname,
		"os":           r.OS,
		"osVersion":    r.OSVersion,
		"architecture": r.Arch,
		"lastSeen":     today,
		"probeVersion": r.ProbeVersion,
	}
	set := func(k string, v any) {
		switch t := v.(type) {
		case string:
			if t != "" {
				d[k] = t
			}
		case int:
			if t > 0 {
				d[k] = t
			}
		case float64:
			if t > 0 {
				d[k] = t
			}
		}
	}
	set("fqdn", r.FQDN)
	set("kernel", r.Kernel)
	set("kind", r.Kind)
	set("cpu", r.CPU)
	set("memoryGb", r.MemoryGB)
	set("serialNumber", r.Serial)
	set("lastBoot", r.LastBoot)
	if len(r.IPs) > 0 {
		d["ipAddress"] = r.IPs[0]
		d["ipAddresses"] = strings.Join(r.IPs, ", ")
	}

	// Patch state.
	p := r.Patch
	set("lastPatched", p.LastPatched)
	if p.Pending >= 0 && p.Manager != "" {
		d["pendingUpdates"] = p.Pending
	}
	if p.PendingSecurity >= 0 && p.Manager != "" {
		d["missingUpdates"] = p.PendingSecurity
		if p.PendingSecurity == 0 {
			d["patchStatus"] = "Current"
		} else {
			d["patchStatus"] = "Behind"
		}
	}
	if len(p.CVEs) > 0 {
		cves := append([]string{}, p.CVEs...)
		sort.Strings(cves)
		d["missingUpdateCves"] = len(cves)
		d["cves"] = strings.Join(cves, ", ")
	}
	if p.RebootRequired != nil {
		d["rebootRequired"] = yesNo(*p.RebootRequired)
	}
	if p.Manager != "" {
		d["updateManager"] = p.Manager
	}

	// Services, ports, connections and software, one per line.
	services := uniqSorted(r.Services, maxServices)
	if len(services) > 0 {
		d["services"] = strings.Join(services, "\n")
	}
	var lines []string
	for i, l := range sortListeners(r.Listeners) {
		if i >= maxListeners {
			break
		}
		lines = append(lines, ListenerLine(l))
	}
	if len(lines) > 0 {
		d["listeningPorts"] = strings.Join(lines, "\n")
	}
	lines = nil
	for i, c := range r.Connections {
		if i >= maxConnections {
			break
		}
		lines = append(lines, ConnectionLine(c))
	}
	if len(lines) > 0 {
		d["outboundConnections"] = strings.Join(lines, "\n")
	}
	sw := append([]Software{}, r.Software...)
	sort.Slice(sw, func(a, b int) bool {
		if !strings.EqualFold(sw[a].Name, sw[b].Name) {
			return strings.ToLower(sw[a].Name) < strings.ToLower(sw[b].Name)
		}
		return sw[a].Version < sw[b].Version
	})
	d["softwareCount"] = len(sw)
	var b strings.Builder
	for i, s := range sw {
		line := SoftwareLine(s)
		if i >= maxSoftware || b.Len()+len(line)+1 > maxSoftwareTxt {
			fmt.Fprintf(&b, "… and %d more", len(sw)-i)
			break
		}
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(line)
	}
	if b.Len() > 0 {
		d["software"] = b.String()
	}

	host := Item{Type: "server", Key: key, Data: d}
	if r.Serial != "" {
		host.Match = append(host.Match, Match{"serialNumber", r.Serial})
	}
	host.Match = append(host.Match, Match{"name", r.Hostname})
	if r.FQDN != "" && !strings.EqualFold(r.FQDN, r.Hostname) {
		host.Match = append(host.Match, Match{"name", r.FQDN})
	}
	if len(r.IPs) > 0 {
		host.Match = append(host.Match, Match{"ipAddress", r.IPs[0]})
	}

	// Dependencies: one per remote address, naming the ports used.
	own := map[string]bool{}
	for _, ip := range r.IPs {
		own[ip] = true
	}
	via := map[string][]string{}
	var order []string
	for _, c := range r.Connections {
		if own[c.RemoteIP] {
			continue
		}
		if _, ok := via[c.RemoteIP]; !ok {
			order = append(order, c.RemoteIP)
		}
		p := fmt.Sprintf("%d/tcp", c.RemotePort)
		if !contains(via[c.RemoteIP], p) {
			via[c.RemoteIP] = append(via[c.RemoteIP], p)
		}
	}
	for _, ip := range order {
		host.Relations = append(host.Relations, Relation{Type: "depends_on", ToType: "server",
			ToMatch: []Match{{"ipAddress", ip}}, Via: strings.Join(via[ip], ", ")})
		if len(host.Relations) >= 200 {
			break
		}
	}
	items := []Item{host}

	// Database engines it runs.
	seen := map[string]bool{}
	for _, l := range sortListeners(r.Listeners) {
		engine, pkgs := engineFor(l.Process)
		if engine == "" {
			continue
		}
		k := fmt.Sprintf("%s:db:%s:%d", key, strings.ToLower(strings.ReplaceAll(engine, " ", "-")), l.Port)
		if seen[k] {
			continue
		}
		seen[k] = true
		dd := map[string]any{"name": fmt.Sprintf("%s on %s (%d)", engine, r.Hostname, l.Port), "engine": engine,
			"endpoint": fmt.Sprintf("%s:%d", firstOr(r.FQDN, r.Hostname), l.Port), "lastSeen": today}
		if v := softwareVersion(r.Software, pkgs); v != "" {
			dd["engineVersion"] = v
		}
		items = append(items, Item{Type: "database", Key: k, Data: dd,
			Relations: []Relation{{Type: "runs_on", ToType: "server", ToKey: key}}})
	}
	return items
}

func firstOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func uniqSorted(in []string, max int) []string {
	m := map[string]bool{}
	var out []string
	for _, s := range in {
		s = clean(s)
		if s == "" || m[s] {
			continue
		}
		m[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// sortListeners orders by port, then address, and drops duplicates.
func sortListeners(in []Listener) []Listener {
	out := append([]Listener{}, in...)
	sort.Slice(out, func(a, b int) bool {
		if out[a].Port != out[b].Port {
			return out[a].Port < out[b].Port
		}
		return out[a].Address < out[b].Address
	})
	var res []Listener
	for i, l := range out {
		if i > 0 && l.Port == out[i-1].Port && l.Address == out[i-1].Address {
			continue
		}
		res = append(res, l)
	}
	return res
}
