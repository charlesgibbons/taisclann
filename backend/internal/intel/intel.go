// Package intel keeps outside security data that findings use: end-of-life
// dates from endoflife.date, CISA's Known Exploited Vulnerabilities (KEV)
// catalogue, and vulnerabilities from the NVD for products with a CPE name.
//
// Every feed is off until an administrator turns it on. Feeds are fetched by
// the Taisclann server (through any HTTPS proxy in its environment), cached
// in the encrypted database, and can be imported from files instead, for
// networks with no internet access. What each feed sends out:
//
//   - KEV: nothing (one download of the whole catalogue).
//   - endoflife.date: the names of the products found in the register
//     (such as "rhel" or "postgresql"), one request each.
//   - NVD: the CPE names (vendor, product and version) set on fact sheets.
package intel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

const (
	DefaultKEVURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultEOLURL = "https://endoflife.date/api"
	DefaultNVDURL = "https://services.nvd.nist.gov/rest/json"
)

// Settings say which feeds are on, and where they come from (a mirror, say).
type Settings struct {
	KEV       bool   `json:"kev"`
	EOL       bool   `json:"eol"`
	NVD       bool   `json:"nvd"`
	KEVURL    string `json:"kevUrl"`
	EOLURL    string `json:"eolUrl"`
	NVDURL    string `json:"nvdUrl"`
	NVDAPIKey string `json:"-"` // stored, never returned
	HasNVDKey bool   `json:"hasNvdApiKey"`
	// Offline: never fetch; use only files imported by hand.
	Offline bool `json:"offline"`
}

// mirror, when set, is the control plane's feed mirror (TAISCLANN_FEED_MIRROR),
// which stands in for the public sources: one copy of each feed serves every
// customer's instance, with one NVD API key and one rate limit. Addresses an
// administrator sets in Taisclann still win.
var mirror string

// SetMirror sets the feed mirror, once, at start-up.
func SetMirror(m string) { mirror = strings.TrimRight(m, "/") }

// MirrorPaths are where a mirror serves each feed, below its address.
const (
	MirrorKEVPath = "/kev.json"
	MirrorEOLPath = "/eol"
	MirrorNVDPath = "/nvd"
)

func (s Settings) withDefaults() Settings {
	kev, eol, nvd := DefaultKEVURL, DefaultEOLURL, DefaultNVDURL
	if mirror != "" {
		kev, eol, nvd = mirror+MirrorKEVPath, mirror+MirrorEOLPath, mirror+MirrorNVDPath
	}
	if s.KEVURL == "" {
		s.KEVURL = kev
	}
	if s.EOLURL == "" {
		s.EOLURL = eol
	}
	if s.NVDURL == "" {
		s.NVDURL = nvd
	}
	s.HasNVDKey = s.NVDAPIKey != ""
	return s
}

// Any reports whether any feed is on.
func (s Settings) Any() bool { return s.KEV || s.EOL || s.NVD }

func str(v any) string { s, _ := v.(string); return s }

// LoadSettings reads the feed settings.
func LoadSettings(ctx context.Context, st store.Store) Settings {
	d, err := st.Get(ctx, model.CollIntel, "settings")
	if err != nil {
		return Settings{}.withDefaults()
	}
	return Settings{KEV: d.Data["kev"] == true, EOL: d.Data["eol"] == true, NVD: d.Data["nvd"] == true, Offline: d.Data["offline"] == true,
		KEVURL: str(d.Data["kevUrl"]), EOLURL: str(d.Data["eolUrl"]), NVDURL: str(d.Data["nvdUrl"]),
		NVDAPIKey: str(d.Data["nvdApiKey"])}.withDefaults()
}

// SaveSettings stores the settings. An empty API key keeps the current one;
// clearKey removes it.
func SaveSettings(ctx context.Context, st store.Store, s Settings, clearKey bool, actor string) (Settings, error) {
	cur := LoadSettings(ctx, st)
	if s.NVDAPIKey == "" && !clearKey {
		s.NVDAPIKey = cur.NVDAPIKey
	}
	for _, u := range []string{s.KEVURL, s.EOLURL, s.NVDURL} {
		if u != "" {
			if err := checkURL(u); err != nil {
				return cur, err
			}
		}
	}
	data := map[string]any{"kev": s.KEV, "eol": s.EOL, "nvd": s.NVD, "offline": s.Offline, "kevUrl": s.KEVURL, "eolUrl": s.EOLURL,
		"nvdUrl": s.NVDURL, "nvdApiKey": s.NVDAPIKey}
	if _, err := st.Get(ctx, model.CollIntel, "settings"); errors.Is(err, store.ErrNotFound) {
		_, err = st.Create(ctx, model.CollIntel, "settings", data, actor)
		if err != nil {
			return cur, err
		}
	} else if _, err := st.Update(ctx, model.CollIntel, "settings", data, 0, actor); err != nil {
		return cur, err
	}
	return LoadSettings(ctx, st), nil
}

func checkURL(raw string) error {
	if mirror != "" && strings.HasPrefix(raw, mirror+"/") {
		return nil // set by the operator; may be plain http inside a cluster
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%q is not an address", raw)
	}
	local := u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1"
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return fmt.Errorf("%s must use https://", raw)
	}
	return nil
}

// ---- What is cached ---------------------------------------------------------

// KEVEntry is one vulnerability in CISA's catalogue.
type KEVEntry struct {
	Name       string `json:"name"`
	Vendor     string `json:"vendor"`
	Product    string `json:"product"`
	DateAdded  string `json:"dateAdded"`
	DueDate    string `json:"dueDate"`
	Ransomware bool   `json:"ransomware"`
}

// Cycle is one release cycle of a product, from endoflife.date.
type Cycle struct {
	Cycle string `json:"cycle"`
	EOL   string `json:"eol"`   // a date, or "" if not set
	Ended bool   `json:"ended"` // true when the feed says it has ended but gives no date
}

// CVE is one vulnerability affecting a CPE, from the NVD.
type CVE struct {
	ID        string  `json:"id"`
	Score     float64 `json:"score"`
	Severity  string  `json:"severity"`
	Published string  `json:"published"`
}

// Snapshot is everything cached, for findings to use.
type Snapshot struct {
	KEV        map[string]KEVEntry
	KEVUpdated string
	EOL        map[string][]Cycle // by endoflife.date product
	NVD        map[string][]CVE   // by CPE match string
	NVDChecked map[string]string  // by CPE match string: when checked
}

// LoadEnabled reads the cached data of the feeds that are on.
func LoadEnabled(ctx context.Context, st store.Store) (*Snapshot, error) {
	set := LoadSettings(ctx, st)
	if !set.Any() {
		return nil, nil
	}
	s, err := Load(ctx, st)
	if err != nil {
		return nil, err
	}
	if !set.KEV {
		s.KEV = map[string]KEVEntry{}
	}
	if !set.EOL {
		s.EOL = map[string][]Cycle{}
	}
	if !set.NVD {
		s.NVD = map[string][]CVE{}
	}
	return s, nil
}

// Load reads the cached feeds.
func Load(ctx context.Context, st store.Store) (*Snapshot, error) {
	docs, err := store.ListAll(ctx, st, model.CollIntel, store.ListOptions{})
	if err != nil {
		return nil, err
	}
	s := &Snapshot{KEV: map[string]KEVEntry{}, EOL: map[string][]Cycle{}, NVD: map[string][]CVE{}, NVDChecked: map[string]string{}}
	for _, d := range docs {
		switch {
		case d.ID == "kev":
			_ = remarshal(d.Data["vulns"], &s.KEV)
			s.KEVUpdated = str(d.Data["updatedAt"])
		case strings.HasPrefix(d.ID, "eol:"):
			var cs []Cycle
			_ = remarshal(d.Data["cycles"], &cs)
			s.EOL[strings.TrimPrefix(d.ID, "eol:")] = cs
		case strings.HasPrefix(d.ID, "nvd:"):
			var cs []CVE
			_ = remarshal(d.Data["cves"], &cs)
			s.NVD[str(d.Data["cpe"])] = cs
			s.NVDChecked[str(d.Data["cpe"])] = str(d.Data["updatedAt"])
		}
	}
	return s, nil
}

func remarshal(in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

func toMap(v any) map[string]any {
	var m map[string]any
	_ = remarshal(v, &m)
	return m
}

func put(ctx context.Context, st store.Store, id string, data map[string]any) error {
	if _, err := st.Get(ctx, model.CollIntel, id); errors.Is(err, store.ErrNotFound) {
		_, err = st.Create(ctx, model.CollIntel, id, data, "intel")
		return err
	}
	_, err := st.Update(ctx, model.CollIntel, id, data, 0, "intel")
	return err
}

// ---- Parsing the feeds (also used for file imports) -------------------------

// ParseKEV reads CISA's catalogue JSON.
func ParseKEV(raw []byte) (map[string]KEVEntry, string, error) {
	var f struct {
		CatalogVersion  string `json:"catalogVersion"`
		Vulnerabilities []struct {
			CveID                      string `json:"cveID"`
			VendorProject              string `json:"vendorProject"`
			Product                    string `json:"product"`
			VulnerabilityName          string `json:"vulnerabilityName"`
			DateAdded                  string `json:"dateAdded"`
			DueDate                    string `json:"dueDate"`
			KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, "", fmt.Errorf("not CISA's KEV catalogue JSON: %v", err)
	}
	if len(f.Vulnerabilities) == 0 {
		return nil, "", errors.New("the KEV catalogue has no vulnerabilities in it")
	}
	out := map[string]KEVEntry{}
	for _, v := range f.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(v.CveID))
		if !strings.HasPrefix(id, "CVE-") {
			continue
		}
		out[id] = KEVEntry{Name: v.VulnerabilityName, Vendor: v.VendorProject, Product: v.Product, DateAdded: v.DateAdded,
			DueDate: v.DueDate, Ransomware: strings.EqualFold(v.KnownRansomwareCampaignUse, "Known")}
	}
	return out, f.CatalogVersion, nil
}

// ParseEOL reads one product's cycles from endoflife.date's API.
func ParseEOL(raw []byte) ([]Cycle, error) {
	var rows []map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, fmt.Errorf("not an endoflife.date product: %v", err)
	}
	var out []Cycle
	for _, r := range rows {
		c := Cycle{}
		switch v := r["cycle"].(type) {
		case string:
			c.Cycle = v
		case float64:
			c.Cycle = strconv.FormatFloat(v, 'f', -1, 64)
		}
		switch v := r["eol"].(type) {
		case string:
			if _, err := time.Parse("2006-01-02", v); err == nil {
				c.EOL = v
			}
		case bool:
			c.Ended = v
		}
		if c.Cycle != "" {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the product has no release cycles")
	}
	return out, nil
}

// ParseNVD reads an NVD CVE API page.
func ParseNVD(raw []byte) ([]CVE, int, error) {
	var f struct {
		TotalResults    int `json:"totalResults"`
		Vulnerabilities []struct {
			CVE struct {
				ID        string `json:"id"`
				Published string `json:"published"`
				Metrics   map[string][]struct {
					CVSSData struct {
						BaseScore    float64 `json:"baseScore"`
						BaseSeverity string  `json:"baseSeverity"`
					} `json:"cvssData"`
					BaseSeverity string `json:"baseSeverity"` // CVSS v2 keeps it here
				} `json:"metrics"`
			} `json:"cve"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, 0, fmt.Errorf("not an NVD response: %v", err)
	}
	var out []CVE
	for _, v := range f.Vulnerabilities {
		c := CVE{ID: v.CVE.ID}
		if len(v.CVE.Published) >= 10 {
			c.Published = v.CVE.Published[:10]
		}
		// The newest CVSS version available.
		for _, k := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
			if ms := v.CVE.Metrics[k]; len(ms) > 0 {
				c.Score = ms[0].CVSSData.BaseScore
				c.Severity = strings.ToUpper(ms[0].CVSSData.BaseSeverity + ms[0].BaseSeverity)
				break
			}
		}
		out = append(out, c)
	}
	return out, f.TotalResults, nil
}

// ---- Fetching ---------------------------------------------------------------

// Feeds fetches and caches the feeds.
type Feeds struct {
	Store  store.Store
	Client *http.Client
	// Sleep waits between NVD requests (its rate limit); tests replace it.
	Sleep func(time.Duration)
	Now   func() time.Time
}

func (f Feeds) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now().UTC()
}

func (f Feeds) get(ctx context.Context, u string, headers map[string]string) ([]byte, error) {
	if err := checkURL(u); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Taisclann (https://github.com/charlesgibbons/taisclann)")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	hc := f.Client
	if hc == nil {
		hc = &http.Client{Timeout: time.Minute}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return raw, fmt.Errorf("%s returned %s", req.URL.Host, resp.Status)
	}
	return raw, nil
}

// FeedStatus is how one feed's last refresh went.
type FeedStatus struct {
	OK     bool   `json:"ok"`
	At     string `json:"at"`
	Detail string `json:"detail"`
}

// SaveKEV caches a catalogue, from the feed or a file.
func SaveKEV(ctx context.Context, st store.Store, raw []byte, source string, now time.Time) (int, error) {
	vulns, version, err := ParseKEV(raw)
	if err != nil {
		return 0, err
	}
	return len(vulns), put(ctx, st, "kev", map[string]any{"vulns": toMap(vulns), "catalogVersion": version,
		"count": len(vulns), "updatedAt": now.Format(time.RFC3339), "source": source})
}

// SaveEOL caches one product's cycles, from the feed or a file.
func SaveEOL(ctx context.Context, st store.Store, product string, raw []byte, source string, now time.Time) (int, error) {
	if !validProduct(product) {
		return 0, fmt.Errorf("%q is not an endoflife.date product name", product)
	}
	cs, err := ParseEOL(raw)
	if err != nil {
		return 0, err
	}
	var anyCycles []any
	_ = remarshal(cs, &anyCycles)
	return len(cs), put(ctx, st, "eol:"+product, map[string]any{"cycles": anyCycles, "updatedAt": now.Format(time.RFC3339), "source": source})
}

func validProduct(p string) bool {
	if p == "" || len(p) > 60 {
		return false
	}
	for _, r := range p {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.') {
			return false
		}
	}
	return true
}

// Refresh fetches the feeds that are on: KEV, the endoflife.date products
// the register uses, and NVD results for CPEs not checked for a week. It
// returns each feed's status, which is also stored.
func (f Feeds) Refresh(ctx context.Context, products, cpes []string) map[string]FeedStatus {
	set := LoadSettings(ctx, f.Store)
	if set.Offline {
		return map[string]FeedStatus{}
	}
	now := f.now()
	at := now.Format(time.RFC3339)
	status := map[string]FeedStatus{}
	if set.KEV {
		raw, err := f.get(ctx, set.KEVURL, nil)
		n := 0
		if err == nil {
			n, err = SaveKEV(ctx, f.Store, raw, set.KEVURL, now)
		}
		status["kev"] = result(at, err, fmt.Sprintf("%d known exploited vulnerabilities", n))
	}
	if set.EOL {
		var fails []string
		got := 0
		for _, p := range products {
			raw, err := f.get(ctx, strings.TrimRight(set.EOLURL, "/")+"/"+url.PathEscape(p)+".json", nil)
			if err == nil {
				_, err = SaveEOL(ctx, f.Store, p, raw, set.EOLURL, now)
			}
			if err != nil {
				fails = append(fails, p+": "+err.Error())
				continue
			}
			got++
		}
		st := FeedStatus{OK: len(fails) == 0, At: at, Detail: fmt.Sprintf("%d of %d products", got, len(products))}
		if len(fails) > 0 {
			st.Detail += "; " + strings.Join(fails[:min(3, len(fails))], "; ")
		}
		status["eol"] = st
	}
	if set.NVD {
		status["nvd"] = f.refreshNVD(ctx, set, cpes, now)
	}
	if len(status) > 0 {
		m := map[string]any{}
		_ = remarshal(status, &m)
		if prev, err := f.Store.Get(ctx, model.CollIntel, "status"); err == nil {
			for k, v := range prev.Data {
				if _, ok := m[k]; !ok && k != "lastRun" {
					m[k] = v
				}
			}
		}
		m["lastRun"] = at
		_ = put(ctx, f.Store, "status", m)
	}
	return status
}

func result(at string, err error, ok string) FeedStatus {
	if err != nil {
		return FeedStatus{OK: false, At: at, Detail: err.Error()}
	}
	return FeedStatus{OK: true, At: at, Detail: ok}
}

// nvdPerRun caps the NVD lookups in one refresh, as its rate limit is low.
const nvdPerRun = 100

func (f Feeds) refreshNVD(ctx context.Context, set Settings, cpes []string, now time.Time) FeedStatus {
	snap, _ := Load(ctx, f.Store)
	headers := map[string]string{}
	wait := 6500 * time.Millisecond // 5 requests in 30 seconds without a key
	if set.NVDAPIKey != "" {
		headers["apiKey"] = set.NVDAPIKey
		wait = 700 * time.Millisecond // 50 in 30 seconds
	}
	sleep := f.Sleep
	if sleep == nil {
		sleep = func(d time.Duration) {
			select {
			case <-ctx.Done():
			case <-time.After(d):
			}
		}
	}
	var due []string
	for _, c := range cpes {
		if t, err := time.Parse(time.RFC3339, snap.NVDChecked[c]); err == nil && now.Sub(t) < 7*24*time.Hour {
			continue
		}
		due = append(due, c)
	}
	sort.Strings(due)
	checked, failed := 0, 0
	var lastErr error
	for i, c := range due {
		if i >= nvdPerRun || ctx.Err() != nil {
			break
		}
		if i > 0 {
			sleep(wait)
		}
		q := url.Values{"virtualMatchString": {c}, "resultsPerPage": {"2000"}}
		raw, err := f.get(ctx, strings.TrimRight(set.NVDURL, "/")+"/cves/2.0?"+q.Encode(), headers)
		var cves []CVE
		if err == nil {
			cves, _, err = ParseNVD(raw)
		}
		if err != nil {
			failed++
			lastErr = err
			continue
		}
		sort.Slice(cves, func(a, b int) bool { return cves[a].Score > cves[b].Score })
		if len(cves) > 500 {
			cves = cves[:500]
		}
		var anyCVEs []any
		_ = remarshal(cves, &anyCVEs)
		if anyCVEs == nil {
			anyCVEs = []any{}
		}
		sum := sha256.Sum256([]byte(c))
		if err := put(ctx, f.Store, "nvd:"+hex.EncodeToString(sum[:12]), map[string]any{"cpe": c, "cves": anyCVEs,
			"updatedAt": now.Format(time.RFC3339)}); err != nil {
			failed++
			lastErr = err
			continue
		}
		checked++
	}
	st := FeedStatus{OK: failed == 0, At: now.Format(time.RFC3339),
		Detail: fmt.Sprintf("%d products checked, %d up to date", checked, len(cpes)-len(due))}
	if len(due) > nvdPerRun {
		st.Detail += fmt.Sprintf(", %d left for the next refresh", len(due)-nvdPerRun)
	}
	if lastErr != nil {
		st.Detail += fmt.Sprintf("; %d failed (%v)", failed, lastErr)
	}
	return st
}

// CPEProduct is a product in the NVD's CPE dictionary.
type CPEProduct struct {
	CPE   string `json:"cpe"` // cpe:2.3:part:vendor:product
	Title string `json:"title"`
}

// SearchCPE looks products up in the NVD's CPE dictionary by keywords, for a
// person to choose from.
func (f Feeds) SearchCPE(ctx context.Context, keywords string) ([]CPEProduct, error) {
	set := LoadSettings(ctx, f.Store)
	if !set.NVD || set.Offline {
		return nil, errors.New("turn the NVD feed on first, with fetching allowed")
	}
	keywords = strings.TrimSpace(keywords)
	if len(keywords) < 2 || len(keywords) > 100 {
		return nil, errors.New("give a product name to search for")
	}
	headers := map[string]string{}
	if set.NVDAPIKey != "" {
		headers["apiKey"] = set.NVDAPIKey
	}
	q := url.Values{"keywordSearch": {keywords}, "resultsPerPage": {"200"}}
	raw, err := f.get(ctx, strings.TrimRight(set.NVDURL, "/")+"/cpes/2.0?"+q.Encode(), headers)
	if err != nil {
		return nil, err
	}
	var r struct {
		Products []struct {
			CPE struct {
				CPEName    string `json:"cpeName"`
				Deprecated bool   `json:"deprecated"`
				Titles     []struct {
					Title string `json:"title"`
					Lang  string `json:"lang"`
				} `json:"titles"`
			} `json:"cpe"`
		} `json:"products"`
	}
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("not an NVD response: %v", err)
	}
	seen := map[string]bool{}
	var out []CPEProduct
	for _, p := range r.Products {
		if p.CPE.Deprecated {
			continue
		}
		parts := strings.Split(p.CPE.CPEName, ":")
		if len(parts) < 5 {
			continue
		}
		base := strings.Join(parts[:5], ":")
		if seen[base] {
			continue
		}
		seen[base] = true
		title := ""
		for _, t := range p.CPE.Titles {
			if t.Lang == "en" {
				title = t.Title
			}
		}
		// The title names a version; keep the product part.
		if parts[5] != "*" && parts[5] != "-" {
			title = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(title), parts[5]))
		}
		out = append(out, CPEProduct{CPE: base, Title: title})
		if len(out) == 20 {
			break
		}
	}
	return out, nil
}

// MatchString is the CPE to look up for a fact sheet: its CPE name, with the
// version filled in if the name leaves it open. ok is false without a version.
func MatchString(cpe, version string) (string, bool) {
	cpe = strings.TrimSpace(cpe)
	parts := strings.Split(cpe, ":")
	if len(parts) < 5 || parts[0] != "cpe" || parts[1] != "2.3" || (parts[2] != "a" && parts[2] != "h" && parts[2] != "o") || parts[3] == "" || parts[4] == "" {
		return "", false
	}
	if len(parts) > 13 {
		return "", false
	}
	for len(parts) < 13 {
		parts = append(parts, "*")
	}
	if parts[5] == "*" || parts[5] == "" {
		v := strings.TrimSpace(version)
		if v == "" || strings.ContainsAny(v, ": ,") {
			return "", false
		}
		parts[5] = strings.ToLower(v)
	}
	return strings.Join(parts, ":"), true
}
