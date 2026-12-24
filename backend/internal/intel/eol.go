package intel

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Product is a register item's product and release cycle at endoflife.date.
type Product struct {
	Slug  string // endoflife.date's name for the product
	Cycle string // the release cycle, such as "9" or "22.04"
	Label string // how to name it in a finding
	Name  string // the release's own name, where it has one (SQL Server 2019)
}

// Display names the release in a finding.
func (p Product) Display() string {
	if p.Name != "" {
		return p.Name
	}
	return p.Label + " " + p.Cycle
}

type eolRule struct {
	re    *regexp.Regexp
	slug  string
	label string
	cycle func(m []string) string
}

func group(i int) func([]string) string { return func(m []string) string { return m[i] } }

// SQL Server releases: endoflife.date names them by version number (15.0),
// people and cloud databases by year or version.
var sqlServerYears = map[string]string{"11": "2012", "12": "2014", "13": "2016", "14": "2017", "15": "2019", "16": "2022", "17": "2025"}
var sqlServerVersions = map[string]string{"2012": "11", "2014": "12", "2016": "13", "2017": "14", "2019": "15", "2022": "16", "2025": "17"}

// The products recognised, from the operating system, database engine or
// product name and version that discovery and people record. Only products
// whose names say exactly which release they are.
var eolRules = []eolRule{
	{regexp.MustCompile(`(?i)windows\s*server\s*(20\d\d)(\s*r2)?\b`), "windows-server", "Windows Server", func(m []string) string {
		if strings.TrimSpace(m[2]) != "" {
			return m[1] + "-r2"
		}
		return m[1]
	}},
	{regexp.MustCompile(`(?i)(?:red\s*hat\s*enterprise\s*linux|\brhel)\D{0,12}?(\d+)\b`), "rhel", "Red Hat Enterprise Linux", group(1)},
	{regexp.MustCompile(`(?i)ubuntu\D{0,12}?(\d\d\.\d\d)`), "ubuntu", "Ubuntu", group(1)},
	{regexp.MustCompile(`(?i)debian\D{0,12}?(\d+)\b`), "debian", "Debian", group(1)},
	{regexp.MustCompile(`(?i)centos\s*stream\D{0,6}?(\d+)\b`), "centos-stream", "CentOS Stream", group(1)},
	{regexp.MustCompile(`(?i)centos(?:\s*linux)?\D{0,6}?(\d+)\b`), "centos", "CentOS Linux", group(1)},
	{regexp.MustCompile(`(?i)rocky\s*linux\D{0,6}?(\d+)\b`), "rocky-linux", "Rocky Linux", group(1)},
	{regexp.MustCompile(`(?i)alma\s*linux\D{0,6}?(\d+)\b`), "almalinux", "AlmaLinux", group(1)},
	{regexp.MustCompile(`(?i)oracle\s*linux\D{0,6}?(\d+)\b`), "oracle-linux", "Oracle Linux", group(1)},
	{regexp.MustCompile(`(?i)amazon\s*linux\s*(2023|2)\b`), "amazon-linux", "Amazon Linux", group(1)},
	{regexp.MustCompile(`(?i)(?:suse\s*linux\s*enterprise\s*server|\bsles)\D{0,6}?(\d+)(?:\s*sp\s*(\d+))?`), "sles", "SUSE Linux Enterprise Server", func(m []string) string {
		if m[2] != "" {
			return m[1] + "." + m[2]
		}
		return m[1]
	}},
	{regexp.MustCompile(`(?i)(?:^|\s|-)postgres(?:ql)?\D{0,6}?(\d+)(?:\.(\d+))?`), "postgresql", "PostgreSQL", func(m []string) string {
		if n, _ := strconv.Atoi(m[1]); n < 10 && m[2] != "" {
			return m[1] + "." + m[2] // 9.6 and earlier are numbered by minor version
		}
		return m[1]
	}},
	{regexp.MustCompile(`(?i)mariadb\D{0,6}?(\d+\.\d+)`), "mariadb", "MariaDB", group(1)},
	{regexp.MustCompile(`(?i)mysql\D{0,6}?(\d+\.\d+)`), "mysql", "MySQL", group(1)},
	{regexp.MustCompile(`(?i)(?:sql\s*server|sqlserver|mssql)\D{0,12}?(20\d\d)\b`), "mssqlserver", "Microsoft SQL Server", func(m []string) string {
		if v := sqlServerVersions[m[1]]; v != "" {
			return v + ".0"
		}
		return ""
	}},
	{regexp.MustCompile(`(?i)(?:sql\s*server|sqlserver|mssql)\D{0,12}?\b(1[1-7])\.\d`), "mssqlserver", "Microsoft SQL Server", func(m []string) string { return m[1] + ".0" }},
	{regexp.MustCompile(`(?i)mongo(?:db)?\D{0,6}?(\d+\.\d+)`), "mongodb", "MongoDB", group(1)},
	{regexp.MustCompile(`(?i)\bredis\D{0,6}?(\d+\.\d+)`), "redis", "Redis", group(1)},
	{regexp.MustCompile(`(?i)oracle\s*(?:database|db)?\s*(\d{2})c?\b`), "oracle-database", "Oracle Database", group(1)},
	{regexp.MustCompile(`(?i)\btomcat\D{0,6}?(\d+)\b`), "tomcat", "Apache Tomcat", group(1)},
	{regexp.MustCompile(`(?i)node(?:\.?js)?\s*v?(\d+)\.`), "nodejs", "Node.js", group(1)},
	{regexp.MustCompile(`(?i)\bphp\D{0,6}?(\d+\.\d+)`), "php", "PHP", group(1)},
	{regexp.MustCompile(`(?i)\bpython\D{0,6}?(\d+\.\d+)`), "python", "Python", group(1)},
	{regexp.MustCompile(`(?i)\bkubernetes\D{0,6}?v?(\d+\.\d+)`), "kubernetes", "Kubernetes", group(1)},
	{regexp.MustCompile(`(?i)\besxi\D{0,6}?(\d+\.\d+)`), "esxi", "VMware ESXi", group(1)},
}

// ProductText is what is matched for a fact sheet: its operating system,
// engine or name, with its version.
func ProductText(typ string, data map[string]any) string {
	j := func(keys ...string) string {
		var parts []string
		for _, k := range keys {
			if v := strings.TrimSpace(str(data[k])); v != "" {
				parts = append(parts, v)
			}
		}
		return strings.Join(parts, " ")
	}
	switch typ {
	case "server":
		return j("os", "osVersion")
	case "database":
		return j("engine", "engineVersion")
	case "application":
		return j("name", "version")
	case "cluster":
		return j("kind", "version")
	}
	return ""
}

// Match finds a fact sheet's product at endoflife.date.
func Match(typ string, data map[string]any) (Product, bool) {
	text := ProductText(typ, data)
	if text == "" {
		return Product{}, false
	}
	for _, r := range eolRules {
		if m := r.re.FindStringSubmatch(text); m != nil {
			if c := r.cycle(m); c != "" {
				p := Product{Slug: r.slug, Cycle: c, Label: r.label}
				if r.slug == "mssqlserver" {
					p.Name = r.label + " " + sqlServerYears[strings.TrimSuffix(c, ".0")]
				}
				if r.slug == "windows-server" && strings.HasSuffix(c, "-r2") {
					p.Name = r.label + " " + strings.TrimSuffix(c, "-r2") + " R2"
				}
				return p, true
			}
		}
	}
	return Product{}, false
}

func norm(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' {
			b.WriteRune(r)
		}
	}
	return strings.TrimSuffix(b.String(), ".0")
}

// Lookup finds a product's cycle in the cached feed. Where the feed splits
// a release by service pack ("13.0", "13.0-sp3"), the register rarely says
// which is installed, so the latest end of life among them is used: the
// best case, so a finding is never early.
func (s *Snapshot) Lookup(p Product) (Cycle, bool) {
	if s == nil {
		return Cycle{}, false
	}
	want := norm(p.Cycle)
	prefix := strings.ToLower(p.Cycle) + "-sp"
	var best Cycle
	found := false
	for _, c := range s.EOL[p.Slug] {
		if norm(c.Cycle) != want && !strings.HasPrefix(strings.ToLower(c.Cycle), prefix) {
			continue
		}
		if !found || later(c, best) {
			best, found = c, true
		}
	}
	return best, found
}

// later says whether a's end of life is after b's. Not yet set counts as
// latest; ended with no date as earliest.
func later(a, b Cycle) bool {
	rank := func(c Cycle) string {
		switch {
		case c.EOL != "":
			return c.EOL
		case c.Ended:
			return "0"
		}
		return "9"
	}
	return rank(a) > rank(b)
}

// EndOfLife says when a cycle's support ends: a date, or zero with ended set
// when the feed only says it has ended.
func (c Cycle) EndOfLife() (time.Time, bool) {
	t, err := time.Parse("2006-01-02", c.EOL)
	return t, err == nil
}

// CVEsIn reads the CVE IDs in a "cves" field.
func CVEsIn(v any) []string {
	var out []string
	add := func(s string) {
		for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' }) {
			if f = strings.ToUpper(strings.TrimSpace(f)); strings.HasPrefix(f, "CVE-") {
				out = append(out, f)
			}
		}
	}
	switch t := v.(type) {
	case string:
		add(t)
	case []any:
		for _, x := range t {
			add(str(x))
		}
	}
	return out
}
