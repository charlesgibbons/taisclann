//go:build linux

package probe

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func readFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func gatherOS(ctx context.Context, r *Report, opts Options) {
	if id := firstOr(readFile("/etc/machine-id"), readFile("/var/lib/dbus/machine-id")); id != "" {
		r.HostID = HostIDFrom(id)
	}
	if f, err := os.Open("/etc/os-release"); err == nil {
		m := ParseOSRelease(f)
		f.Close()
		r.OS = firstOr(m["NAME"], "Linux")
		r.OSVersion = firstOr(m["VERSION"], m["VERSION_ID"])
		if r.OSVersion == "" {
			r.OSVersion = m["PRETTY_NAME"]
		}
	} else {
		r.OS = "Linux"
	}
	r.Kernel = readFile("/proc/sys/kernel/osrelease")
	if f, err := os.Open("/proc/meminfo"); err == nil {
		r.MemoryGB = ParseMeminfo(f)
		f.Close()
	}
	if up := strings.Fields(readFile("/proc/uptime")); len(up) > 0 {
		if s, err := strconv.ParseFloat(up[0], 64); err == nil {
			r.LastBoot = time.Now().Add(-time.Duration(s * float64(time.Second))).UTC().Format("2006-01-02")
		}
	}
	r.Kind = linuxKind(r)
	if s := readFile("/sys/class/dmi/id/product_serial"); usefulSerial(s) {
		r.Serial = s
	}

	// Services.
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		// Not booted with systemd: services are named from their ports.
	} else if out, err := run(ctx, 30*time.Second, "systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--plain", "--no-pager"); err == nil {
		r.Services = ParseSystemctl(bytes.NewReader(out))
	} else if err != errNotFound {
		r.warn("could not list services: %v", err)
	}

	// Sockets, with the process that owns each.
	var socks []Socket
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		if f, err := os.Open(p); err == nil {
			socks = append(socks, ParseProcNetTCP(f)...)
			f.Close()
		}
	}
	owners := socketOwners()
	if len(owners) == 0 && os.Geteuid() != 0 {
		r.warn("not running as root, so the processes behind other users' ports are not named")
	}
	for i := range socks {
		socks[i].Process = owners[socks[i].Inode]
	}
	r.Listeners, r.Connections = Classify(socks)

	if opts.Software {
		linuxSoftware(ctx, r)
	}
	if opts.Patch {
		linuxPatch(ctx, r)
	}
}

func linuxKind(r *Report) string {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		r.warn("the probe is running inside a container, so it sees the container rather than the host")
		return ""
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		r.warn("the probe is running inside a container, so it sees the container rather than the host")
		return ""
	}
	vendor := strings.ToLower(readFile("/sys/class/dmi/id/sys_vendor"))
	product := strings.ToLower(readFile("/sys/class/dmi/id/product_name"))
	bios := strings.ToLower(readFile("/sys/class/dmi/id/bios_vendor"))
	tag := readFile("/sys/class/dmi/id/chassis_asset_tag")
	all := vendor + " " + product + " " + bios
	switch {
	case tag == "7783-7084-3265-9085-8269-3286-77", // Azure
		strings.Contains(all, "amazon ec2"), strings.Contains(all, "google"), strings.Contains(all, "digitalocean"),
		strings.Contains(all, "hetzner"), strings.Contains(all, "openstack"), strings.Contains(all, "alibaba"),
		strings.Contains(all, "oraclecloud"), strings.Contains(all, "scaleway"), strings.Contains(all, "civo"):
		return "Cloud instance"
	case strings.Contains(all, "vmware"), strings.Contains(all, "qemu"), strings.Contains(all, "kvm"), strings.Contains(all, "xen"),
		strings.Contains(all, "virtualbox"), strings.Contains(all, "innotek"), strings.Contains(all, "bochs"), strings.Contains(all, "parallels"),
		strings.Contains(product, "virtual machine"), strings.Contains(all, "proxmox"):
		return "Virtual machine"
	case vendor == "" && product == "":
		if strings.Contains(readFile("/proc/cpuinfo"), "hypervisor") {
			return "Virtual machine"
		}
		return ""
	}
	return "Physical"
}

// socketOwners maps socket inodes to the names of the processes that hold
// them, from /proc/<pid>/fd. Without root, only the probe's own user's.
func socketOwners() map[string]string {
	out := map[string]string{}
	pids, _ := filepath.Glob("/proc/[0-9]*")
	for _, p := range pids {
		fds, err := os.ReadDir(p + "/fd")
		if err != nil {
			continue
		}
		var comm string
		for _, fd := range fds {
			link, err := os.Readlink(p + "/fd/" + fd.Name())
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			if comm == "" {
				comm = readFile(p + "/comm")
				if comm == "" {
					comm = "?"
				}
			}
			out[strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")] = comm
		}
	}
	return out
}

func linuxSoftware(ctx context.Context, r *Report) {
	if out, err := run(ctx, 2*time.Minute, "dpkg-query", "-W", "-f=${Package}\t${Version}\t${Status}\n"); err == nil {
		r.Software = append(r.Software, ParseTabbed(bytes.NewReader(out), "dpkg")...)
	} else if err != errNotFound {
		r.warn("could not list dpkg packages: %v", err)
	}
	if out, err := run(ctx, 2*time.Minute, "rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"); err == nil {
		r.Software = append(r.Software, ParseTabbed(bytes.NewReader(out), "rpm")...)
	} else if err != errNotFound {
		r.warn("could not list rpm packages: %v", err)
	}
	if out, err := run(ctx, time.Minute, "apk", "info", "-v"); err == nil {
		r.Software = append(r.Software, ParseApk(bytes.NewReader(out))...)
	}
}

func linuxPatch(ctx context.Context, r *Report) {
	p := &r.Patch
	switch {
	case have("apt-get"):
		p.Manager = "apt"
		out, err := run(ctx, 3*time.Minute, "apt-get", "-s", "-o", "Debug::NoLocking=1", "dist-upgrade")
		if err != nil {
			r.warn("could not check for apt updates: %v", err)
		} else {
			p.Pending, p.PendingSecurity = ParseAptSimulate(bytes.NewReader(out))
		}
		if st, err := os.Stat("/var/lib/apt/lists"); err == nil && time.Since(st.ModTime()) > 8*24*time.Hour {
			r.warn("the apt package lists were last refreshed on %s, so newer updates may be missing from the count", st.ModTime().Format("2 January 2006"))
		}
		for _, lf := range []string{"/var/log/dpkg.log", "/var/log/dpkg.log.1"} {
			if f, err := os.Open(lf); err == nil {
				if d := ParseDpkgLog(f); d > p.LastPatched {
					p.LastPatched = d
				}
				f.Close()
			}
		}
		_, err = os.Stat("/var/run/reboot-required")
		reboot := err == nil
		p.RebootRequired = &reboot
	case have("dnf") || have("yum"):
		tool := "dnf"
		if !have("dnf") {
			tool = "yum"
		}
		p.Manager = tool
		cache := []string{"-q", "-C"}
		out, err := run(ctx, 3*time.Minute, tool, append(cache, "check-update")...)
		if exitCode(err) != 100 && err != nil {
			// No metadata cached yet: let it fetch.
			cache = []string{"-q"}
			out, err = run(ctx, 5*time.Minute, tool, append(cache, "check-update")...)
		}
		if err == nil || exitCode(err) == 100 {
			p.Pending = ParseDnfList(bytes.NewReader(out))
		} else {
			r.warn("could not check for %s updates: %v", tool, err)
		}
		sec := "--security"
		args := append(append([]string{}, cache...), "updateinfo", "list", sec)
		if tool == "yum" {
			args = append(append([]string{}, cache...), "updateinfo", "list", "security")
		}
		if out, err := run(ctx, 3*time.Minute, tool, args...); err == nil {
			p.PendingSecurity = ParseDnfList(bytes.NewReader(out))
			info := append(append([]string{}, cache...), "updateinfo", "info", sec)
			if tool == "yum" {
				info = append(append([]string{}, cache...), "updateinfo", "info", "security")
			}
			if out, err := run(ctx, 3*time.Minute, tool, info...); err == nil {
				p.CVEs = ParseDnfUpdateinfo(bytes.NewReader(out))
			}
		} else {
			r.warn("could not list security updates (%s updateinfo): %v", tool, err)
		}
		if p.Pending >= 0 && p.PendingSecurity > p.Pending {
			p.PendingSecurity = p.Pending
		}
		if out, err := run(ctx, time.Minute, "rpm", "-qa", "--last"); err == nil {
			p.LastPatched = ParseRpmLast(bytes.NewReader(out))
		}
		if _, err := run(ctx, time.Minute, "needs-restarting", "-r"); err == nil {
			f := false
			p.RebootRequired = &f
		} else if exitCode(err) == 1 {
			t := true
			p.RebootRequired = &t
		}
	case have("zypper"):
		p.Manager = "zypper"
		if out, err := run(ctx, 3*time.Minute, "zypper", "-q", "--non-interactive", "--no-refresh", "list-updates"); err == nil {
			p.Pending = countTableRows(out, "v ")
		}
		if out, err := run(ctx, 3*time.Minute, "zypper", "-q", "--non-interactive", "--no-refresh", "list-patches", "--category", "security"); err == nil {
			p.PendingSecurity = countTableRows(out, "")
			p.CVEs = ParseDnfUpdateinfo(bytes.NewReader(out))
		}
		if out, err := run(ctx, time.Minute, "rpm", "-qa", "--last"); err == nil {
			p.LastPatched = ParseRpmLast(bytes.NewReader(out))
		}
		_, err := os.Stat("/run/reboot-needed")
		reboot := err == nil
		p.RebootRequired = &reboot
	case have("apk"):
		p.Manager = "apk"
		if out, err := run(ctx, 2*time.Minute, "apk", "version", "-l", "<"); err == nil {
			n := 0
			for _, l := range strings.Split(string(out), "\n") {
				if strings.Contains(l, "<") {
					n++
				}
			}
			p.Pending = n
		}
		if st, err := os.Stat("/lib/apk/db/installed"); err == nil {
			p.LastPatched = st.ModTime().UTC().Format("2006-01-02")
		}
	}
}

func have(name string) bool {
	_, err := lookPath(name)
	return err == nil
}

// countTableRows counts zypper's table rows that start with prefix and,
// for patches, say "needed".
func countTableRows(out []byte, prefix string) int {
	n := 0
	for _, l := range strings.Split(string(out), "\n") {
		if !strings.Contains(l, "|") || strings.HasPrefix(strings.TrimSpace(l), "Repository") || strings.HasPrefix(l, "--") {
			continue
		}
		if prefix != "" && strings.HasPrefix(l, prefix) {
			n++
		} else if prefix == "" && strings.Contains(l, "| needed") {
			n++
		}
	}
	return n
}
