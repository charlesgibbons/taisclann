//go:build darwin

package probe

import (
	"bytes"
	"context"
	"strconv"
	"strings"
	"time"
)

func gatherOS(ctx context.Context, r *Report, opts Options) {
	if out, err := run(ctx, 30*time.Second, "ioreg", "-rd1", "-c", "IOPlatformExpertDevice"); err == nil {
		uuid, serial := ParseIoreg(bytes.NewReader(out))
		if uuid != "" {
			r.HostID = HostIDFrom(uuid)
		}
		if usefulSerial(serial) {
			r.Serial = serial
		}
	}
	r.OS = "macOS"
	if out, err := run(ctx, 10*time.Second, "sw_vers", "-productVersion"); err == nil {
		r.OSVersion = firstLine(out)
		if b, err := run(ctx, 10*time.Second, "sw_vers", "-buildVersion"); err == nil && firstLine(b) != "" {
			r.OSVersion += " (" + firstLine(b) + ")"
		}
	}
	if out, err := run(ctx, 10*time.Second, "uname", "-r"); err == nil {
		r.Kernel = firstLine(out)
	}
	if out, err := run(ctx, 10*time.Second, "sysctl", "-n", "hw.memsize"); err == nil {
		if n, err := strconv.ParseFloat(firstLine(out), 64); err == nil {
			r.MemoryGB = roundGB(n)
		}
	}
	if out, err := run(ctx, 10*time.Second, "sysctl", "-n", "kern.boottime"); err == nil {
		r.LastBoot = ParseBoottime(string(out))
	}
	r.Kind = "Physical"
	if out, err := run(ctx, 10*time.Second, "sysctl", "-n", "kern.hv_vmm_present"); err == nil && firstLine(out) == "1" {
		r.Kind = "Virtual machine"
	}

	if out, err := run(ctx, 30*time.Second, "launchctl", "list"); err == nil {
		r.Services = appleServices(ParseLaunchctl(bytes.NewReader(out)))
	}
	if out, err := run(ctx, time.Minute, "lsof", "-nP", "-iTCP", "-sTCP:LISTEN,ESTABLISHED", "-F", "pcnT"); err == nil || len(out) > 0 {
		r.Listeners, r.Connections = Classify(ParseLsof(bytes.NewReader(out)))
	} else {
		r.warn("could not list TCP sockets: %v", err)
	}

	if opts.Software {
		if out, err := run(ctx, 5*time.Minute, "system_profiler", "-json", "-detailLevel", "mini", "SPApplicationsDataType"); err == nil {
			r.Software = append(r.Software, ParseApplications(out)...)
		} else {
			r.warn("could not list applications: %v", err)
		}
		r.Software = append(r.Software, BrewCellar("/opt/homebrew/Cellar", "/usr/local/Cellar")...)
	}
	if !opts.Patch {
		return
	}

	p := &r.Patch
	p.Manager = "softwareupdate"
	if out, err := run(ctx, 5*time.Minute, "softwareupdate", "-l"); err == nil || len(out) > 0 {
		pending, sec, restart := ParseSoftwareUpdate(bytes.NewReader(out))
		p.Pending, p.PendingSecurity, p.RebootRequired = pending, sec, &restart
		if strings.Contains(string(out), "No new software available") {
			p.Pending, p.PendingSecurity = 0, 0
		}
	} else {
		r.warn("could not check for updates: %v", err)
	}
	if out, err := run(ctx, 2*time.Minute, "system_profiler", "-json", "SPInstallHistoryDataType"); err == nil {
		p.LastPatched = ParseInstallHistory(out)
	}
}
