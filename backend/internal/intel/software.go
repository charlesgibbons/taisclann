package intel

import (
	"regexp"
	"strings"
)

// Software is one line of a server's "software" field, as the probe writes
// it: "name | version | source".
type Software struct {
	Name, Version, Source string
}

// ParseSoftware reads a server's software field.
func ParseSoftware(v any) []Software {
	text, _ := v.(string)
	var out []Software
	for _, line := range strings.Split(text, "\n") {
		f := strings.Split(line, "|")
		if len(f) < 2 {
			continue
		}
		s := Software{Name: strings.TrimSpace(f[0]), Version: strings.TrimSpace(f[1])}
		if len(f) > 2 {
			s.Source = strings.TrimSpace(f[2])
		}
		if s.Name != "" {
			out = append(out, s)
		}
	}
	return out
}

// FromDistribution says the software came from a Linux distribution's
// packages. Distributions backport security fixes without changing the
// upstream version, so their versions cannot be looked up in the NVD or
// endoflife.date: the distribution's own security updates (the server's
// missing updates) and the operating system's end of life cover them.
func (s Software) FromDistribution() bool {
	switch s.Source {
	case "dpkg", "rpm", "apk":
		return true
	}
	return false
}

type softwareRule struct {
	re      *regexp.Regexp
	cpe     string
	segs    int  // keep at most this many version parts (0: all)
	fromNam bool // the version is in the name ("Python 3.12.7 (64-bit)")
}

// The programs whose CPE names are known, by the names Windows, macOS and
// Homebrew give them. Only products whose version numbers are the ones the
// NVD uses.
var softwareRules = []softwareRule{
	{regexp.MustCompile(`(?i)^google chrome$`), "cpe:2.3:a:google:chrome", 0, false},
	{regexp.MustCompile(`(?i)^(mozilla )?firefox( \(|$| esr)`), "cpe:2.3:a:mozilla:firefox", 0, false},
	{regexp.MustCompile(`(?i)^microsoft edge$`), "cpe:2.3:a:microsoft:edge_chromium", 0, false},
	{regexp.MustCompile(`(?i)^7-zip\b`), "cpe:2.3:a:7-zip:7-zip", 2, false},
	{regexp.MustCompile(`(?i)^notepad\+\+`), `cpe:2.3:a:notepad-plus-plus:notepad\+\+`, 3, false},
	{regexp.MustCompile(`(?i)^vlc( media player)?$`), "cpe:2.3:a:videolan:vlc_media_player", 3, false},
	{regexp.MustCompile(`(?i)^putty\b`), "cpe:2.3:a:simon_tatham:putty", 2, false},
	{regexp.MustCompile(`(?i)^winscp\b`), "cpe:2.3:a:winscp:winscp", 3, false},
	{regexp.MustCompile(`(?i)^wireshark\b`), "cpe:2.3:a:wireshark:wireshark", 3, false},
	{regexp.MustCompile(`(?i)^git( version [\d.]+)?$`), "cpe:2.3:a:git-scm:git", 3, false},
	{regexp.MustCompile(`(?i)^node\.?js$|^node(@\d+)?$`), "cpe:2.3:a:nodejs:node.js", 3, false},
	{regexp.MustCompile(`(?i)^python \d+\.\d+\.\d+`), "cpe:2.3:a:python:python", 3, true},
	{regexp.MustCompile(`(?i)^python@\d`), "cpe:2.3:a:python:python", 3, false},
	{regexp.MustCompile(`(?i)^filezilla( client)?\b`), "cpe:2.3:a:filezilla-project:filezilla_client", 3, false},
	{regexp.MustCompile(`(?i)^keepass password safe`), "cpe:2.3:a:dominik_reichl:keepass", 3, false},
	{regexp.MustCompile(`(?i)^teamviewer\b`), "cpe:2.3:a:teamviewer:teamviewer", 3, false},
	{regexp.MustCompile(`(?i)^anydesk\b`), "cpe:2.3:a:anydesk:anydesk", 3, false},
	{regexp.MustCompile(`(?i)^(microsoft )?visual studio code\b`), "cpe:2.3:a:microsoft:visual_studio_code", 3, false},
	{regexp.MustCompile(`(?i)^docker desktop$|^docker$`), "cpe:2.3:a:docker:desktop", 3, false},
	{regexp.MustCompile(`(?i)^vmware tools$`), "cpe:2.3:a:vmware:tools", 3, false},
	{regexp.MustCompile(`(?i)^openssl(@[\d.]+)?\b`), "cpe:2.3:a:openssl:openssl", 3, false},
	{regexp.MustCompile(`(?i)^apache tomcat\b|^tomcat(@\d+)?$`), "cpe:2.3:a:apache:tomcat", 3, false},
	{regexp.MustCompile(`(?i)^httpd$`), "cpe:2.3:a:apache:http_server", 3, false},
	{regexp.MustCompile(`(?i)^nginx$`), "cpe:2.3:a:f5:nginx", 3, false},
	{regexp.MustCompile(`(?i)^postgresql(@\d+| \d+)?\b`), "cpe:2.3:a:postgresql:postgresql", 2, false},
	{regexp.MustCompile(`(?i)^mysql( server|@[\d.]+)?\b`), "cpe:2.3:a:oracle:mysql", 3, false},
	{regexp.MustCompile(`(?i)^mariadb(@[\d.]+)?$`), "cpe:2.3:a:mariadb:mariadb", 3, false},
	{regexp.MustCompile(`(?i)^redis$`), "cpe:2.3:a:redis:redis", 3, false},
	{regexp.MustCompile(`(?i)^curl$`), "cpe:2.3:a:haxx:curl", 3, false},
	{regexp.MustCompile(`(?i)^sqlite$`), "cpe:2.3:a:sqlite:sqlite", 3, false},
	{regexp.MustCompile(`(?i)^wget$`), "cpe:2.3:a:gnu:wget", 3, false},
	{regexp.MustCompile(`(?i)^ffmpeg$`), "cpe:2.3:a:ffmpeg:ffmpeg", 2, false},
	{regexp.MustCompile(`(?i)^libxml2$`), "cpe:2.3:a:xmlsoft:libxml2", 3, false},
	{regexp.MustCompile(`(?i)^php(@[\d.]+)?$`), "cpe:2.3:a:php:php", 3, false},
	{regexp.MustCompile(`(?i)^slack$`), "cpe:2.3:a:slack:slack", 3, false},
}

var leadingVersion = regexp.MustCompile(`^\d+(\.\d+){0,3}`)
var nameVersion = regexp.MustCompile(`\d+\.\d+\.\d+`)

// SoftwareMatch is the NVD match string for a program, where it is one the
// rules know. Distribution packages never match.
func SoftwareMatch(s Software) (string, bool) {
	if s.FromDistribution() {
		return "", false
	}
	for _, r := range softwareRules {
		if !r.re.MatchString(s.Name) {
			continue
		}
		v := s.Version
		if r.fromNam {
			v = nameVersion.FindString(s.Name)
		}
		v = leadingVersion.FindString(strings.TrimSpace(v))
		if v == "" {
			return "", false
		}
		if r.segs > 0 {
			parts := strings.Split(v, ".")
			if len(parts) > r.segs {
				v = strings.Join(parts[:r.segs], ".")
			}
		}
		return MatchString(r.cpe, v)
	}
	return "", false
}

// SoftwareProduct finds a program's product at endoflife.date. Distribution
// packages never match.
func SoftwareProduct(s Software) (Product, bool) {
	if s.FromDistribution() {
		return Product{}, false
	}
	return Match("application", map[string]any{"name": s.Name, "version": s.Version})
}
