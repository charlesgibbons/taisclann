package probe

import (
	"bufio"
	"io"
	"strconv"
	"strings"
	"time"
)

// ParseTabbed reads "name<TAB>version" lines (dpkg-query, rpm).
func ParseTabbed(r io.Reader, source string) []Software {
	var out []Software
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) < 2 || strings.TrimSpace(f[0]) == "" {
			continue
		}
		s := Software{Name: strings.TrimSpace(f[0]), Version: strings.TrimSpace(f[1]), Source: source}
		// dpkg's status: only "install ok installed" (or "hold ok installed").
		if len(f) > 2 {
			if st := strings.TrimSpace(f[2]); st != "" && !strings.HasSuffix(st, " installed") {
				continue
			}
		}
		out = append(out, s)
	}
	return out
}

// ParseApk reads `apk info -v` lines: "musl-1.2.4-r2".
func ParseApk(r io.Reader) []Software {
	var out []Software
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "WARNING") {
			continue
		}
		// The version starts at the last '-' followed by a digit before "-r<n>".
		name, ver := line, ""
		if i := strings.LastIndex(line, "-r"); i > 0 {
			if j := strings.LastIndex(line[:i], "-"); j > 0 {
				name, ver = line[:j], line[j+1:]
			}
		}
		out = append(out, Software{Name: name, Version: ver, Source: "apk"})
	}
	return out
}

// ParseAptSimulate counts the upgrades in `apt-get -s dist-upgrade` output,
// and those from a security pocket.
func ParseAptSimulate(r io.Reader) (pending, security int) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "Inst ") {
			continue
		}
		pending++
		if strings.Contains(line, "-security") || strings.Contains(line, "Debian-Security") {
			security++
		}
	}
	return
}

// ParseDnfUpdateinfo reads `dnf updateinfo info --security` (or yum's):
// the advisories' CVE IDs.
func ParseDnfUpdateinfo(r io.Reader) []string {
	seen := map[string]bool{}
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		for _, f := range strings.FieldsFunc(sc.Text(), func(c rune) bool { return c == ' ' || c == ',' }) {
			f = strings.Trim(f, ",;:()[]")
			if strings.HasPrefix(f, "CVE-") && len(f) >= 13 && !seen[f] {
				seen[f] = true
				out = append(out, f)
			}
		}
	}
	return out
}

// ParseDnfList counts the packages in `dnf -q updateinfo list --security`
// or `dnf -q check-update` output: one package per line.
func ParseDnfList(r io.Reader) int {
	n := 0
	pkgs := map[string]bool{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || strings.HasPrefix(sc.Text(), "Last metadata") || strings.HasPrefix(sc.Text(), "Obsoleting") || strings.HasSuffix(f[0], ":") {
			continue
		}
		// updateinfo lists "<advisory> <severity> <package>"; check-update "<package> <version> <repo>".
		pkg := f[0]
		if len(f) >= 3 && (strings.Contains(f[1], "Sec.") || strings.HasPrefix(f[1], "Important") || strings.HasPrefix(f[1], "Moderate") ||
			strings.HasPrefix(f[1], "Low") || strings.HasPrefix(f[1], "Critical") || strings.HasPrefix(f[1], "security") || strings.HasPrefix(f[1], "None")) {
			pkg = f[2]
		}
		pkg = rpmName(pkg)
		if !pkgs[pkg] {
			pkgs[pkg] = true
			n++
		}
	}
	return n
}

// rpmName reduces "openssl-1:3.0.7-28.el9.x86_64" or "openssl.x86_64" to
// "openssl", so one package counts once however it is listed.
func rpmName(s string) string {
	for _, arch := range []string{".x86_64", ".noarch", ".aarch64", ".i686", ".ppc64le", ".s390x", ".src"} {
		s = strings.TrimSuffix(s, arch)
	}
	// name-[epoch:]version-release: drop the last two hyphenated parts
	// when the first of them starts with a digit or an epoch.
	parts := strings.Split(s, "-")
	if len(parts) >= 3 {
		v := parts[len(parts)-2]
		if v != "" && (v[0] >= '0' && v[0] <= '9') {
			return strings.Join(parts[:len(parts)-2], "-")
		}
	}
	return s
}

// ParseRpmLast reads the first line of `rpm -qa --last`: the most recent
// install, "kernel-5.14.0-427.el9.x86_64  Tue 12 Nov 2024 09:12:33 AM UTC".
func ParseRpmLast(r io.Reader) string {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 {
			continue
		}
		rest := strings.Join(f[1:], " ")
		for _, layout := range []string{"Mon 02 Jan 2006 03:04:05 PM MST", "Mon 02 Jan 2006 15:04:05 MST", "Mon Jan 2 15:04:05 2006",
			"Mon 02 Jan 2006 03:04:05 PM", "Mon 2 Jan 2006 15:04:05 MST", "Mon Jan _2 15:04:05 2006"} {
			if t, err := time.Parse(layout, rest); err == nil {
				return t.UTC().Format("2006-01-02")
			}
		}
		// Fall back to the first thing that looks like a day, month and year.
		for i := 1; i+2 < len(f); i++ {
			if t, err := time.Parse("02 Jan 2006", strings.Join(f[i:i+3], " ")); err == nil {
				return t.Format("2006-01-02")
			}
			if t, err := time.Parse("Jan 2 2006", f[i]+" "+f[i+1]+" "+lastYear(f)); err == nil {
				return t.Format("2006-01-02")
			}
		}
		return ""
	}
	return ""
}

func lastYear(f []string) string {
	for i := len(f) - 1; i >= 0; i-- {
		if n, err := strconv.Atoi(f[i]); err == nil && n > 1990 && n < 3000 {
			return f[i]
		}
	}
	return ""
}

// ParseDpkgLog finds the date of the last "upgrade" or "install" in
// /var/log/dpkg.log.
func ParseDpkgLog(r io.Reader) string {
	last := ""
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 3 && (f[2] == "upgrade" || f[2] == "install") && len(f[0]) == 10 {
			if f[0] > last {
				last = f[0]
			}
		}
	}
	return last
}

// ParseSystemctl reads `systemctl list-units --type=service --state=running
// --no-legend --plain --no-pager`: the running services' names.
func ParseSystemctl(r io.Reader) []string {
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		name := strings.TrimPrefix(f[0], "●")
		name = strings.TrimSuffix(strings.TrimSpace(name), ".service")
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

// ParseLaunchctl reads `launchctl list`: "PID Status Label", running where
// there is a PID.
func ParseLaunchctl(r io.Reader) []string {
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || f[0] == "PID" || f[0] == "-" {
			continue
		}
		if _, err := strconv.Atoi(f[0]); err != nil {
			continue
		}
		out = append(out, f[2])
	}
	return out
}

// ParseOSRelease reads /etc/os-release.
func ParseOSRelease(r io.Reader) map[string]string {
	m := map[string]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if uq, err := strconv.Unquote(v); err == nil {
			v = uq
		} else {
			v = strings.Trim(v, `"'`)
		}
		m[strings.TrimSpace(k)] = v
	}
	return m
}

// ParseMeminfo returns MemTotal in GB, to one decimal place.
func ParseMeminfo(r io.Reader) float64 {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[0] == "MemTotal:" {
			kb, _ := strconv.ParseFloat(f[1], 64)
			return roundGB(kb * 1024)
		}
	}
	return 0
}

func roundGB(bytes float64) float64 {
	gb := bytes / (1 << 30)
	return float64(int(gb*10+0.5)) / 10
}

// ParseSoftwareUpdate reads `softwareupdate -l` (macOS): pending updates,
// those that look like security updates, and whether any needs a restart.
func ParseSoftwareUpdate(r io.Reader) (pending, security int, restart bool) {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "* Label:"):
			pending++
			l := strings.ToLower(line)
			if strings.Contains(l, "security") || strings.Contains(l, "rapid security") || strings.Contains(l, "xprotect") ||
				strings.Contains(l, "macos") {
				security++
			}
		case strings.HasPrefix(line, "Title:"):
			if strings.Contains(strings.ToLower(line), "restart") {
				restart = true
			}
		}
	}
	return
}
