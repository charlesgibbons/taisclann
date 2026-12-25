package probe

import (
	"bufio"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var ioregRe = regexp.MustCompile(`"(IOPlatformUUID|IOPlatformSerialNumber)"\s*=\s*"([^"]+)"`)

// ParseIoreg reads `ioreg -rd1 -c IOPlatformExpertDevice`.
func ParseIoreg(r io.Reader) (uuid, serial string) {
	b, _ := io.ReadAll(r)
	for _, m := range ioregRe.FindAllStringSubmatch(string(b), -1) {
		if m[1] == "IOPlatformUUID" {
			uuid = m[2]
		} else {
			serial = m[2]
		}
	}
	return
}

var bootRe = regexp.MustCompile(`sec\s*=\s*(\d+)`)

// ParseBoottime reads `sysctl -n kern.boottime`: "{ sec = 1734000000, usec = 0 } ...".
func ParseBoottime(s string) string {
	m := bootRe.FindStringSubmatch(s)
	if m == nil {
		return ""
	}
	sec, _ := strconv.ParseInt(m[1], 10, 64)
	return time.Unix(sec, 0).UTC().Format("2006-01-02")
}

// ParseApplications reads `system_profiler SPApplicationsDataType -json`.
func ParseApplications(raw []byte) []Software {
	var v struct {
		Apps []struct {
			Name         string `json:"_name"`
			Version      string `json:"version"`
			ObtainedFrom string `json:"obtained_from"`
			Path         string `json:"path"`
			Info         string `json:"info"`
		} `json:"SPApplicationsDataType"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []Software
	for _, a := range v.Apps {
		// Apple's own apps come and go with macOS itself.
		if a.ObtainedFrom == "apple" || strings.HasPrefix(a.Path, "/System/") || a.Name == "" {
			continue
		}
		k := a.Name + "\x00" + a.Version
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, Software{Name: a.Name, Version: a.Version, Source: "macos"})
	}
	return out
}

// ParseInstallHistory finds the latest install date in
// `system_profiler SPInstallHistoryDataType -json`.
func ParseInstallHistory(raw []byte) string {
	var v struct {
		Items []struct {
			Name string `json:"_name"`
			Date string `json:"install_date"`
		} `json:"SPInstallHistoryDataType"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return ""
	}
	last := ""
	for _, it := range v.Items {
		if len(it.Date) >= 10 && it.Date[:10] > last {
			last = it.Date[:10]
		}
	}
	return last
}

// BrewCellar lists Homebrew's installed formulae from its Cellar folders:
// Homebrew refuses to run as root, and the probe runs as root.
func BrewCellar(dirs ...string) []Software {
	var out []Software
	for _, d := range dirs {
		formulae, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, f := range formulae {
			if !f.IsDir() {
				continue
			}
			vers, _ := os.ReadDir(filepath.Join(d, f.Name()))
			best := ""
			for _, v := range vers {
				if v.IsDir() && v.Name() > best {
					best = v.Name()
				}
			}
			if best != "" {
				out = append(out, Software{Name: f.Name(), Version: best, Source: "brew"})
			}
		}
	}
	return out
}

// appleServices drops Apple's own launchd jobs.
func appleServices(in []string) []string {
	var out []string
	for _, s := range in {
		if strings.HasPrefix(s, "com.apple.") || strings.HasPrefix(s, "application.com.apple.") {
			continue
		}
		out = append(out, s)
	}
	return out
}

func firstLine(b []byte) string {
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	if sc.Scan() {
		return strings.TrimSpace(sc.Text())
	}
	return ""
}
