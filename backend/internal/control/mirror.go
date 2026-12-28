package control

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/intel"
)

// Mirror serves one shared copy of the public security feeds (CISA KEV,
// endoflife.date and the NVD) to every tenant's instance, which read it
// through TAISCLANN_FEED_MIRROR. It fetches each feed once for all of them,
// holds the NVD API key and keeps to NVD's rate limit, and goes on serving
// the last good copy when a source is down.
//
// The mirror is public data only. It sees which products and CPEs tenants
// ask about, but answers are shared and nothing records who asked.
type Mirror struct {
	KEVURL, EOLURL, NVDURL string
	NVDAPIKey              string
	HTTP                   *http.Client
	// MaxAge for each feed before it is fetched again.
	KEVMaxAge, EOLMaxAge, NVDMaxAge time.Duration
	MaxEntries                      int

	mu    sync.Mutex
	cache map[string]*cached
	nvdMu sync.Mutex // NVD requests one at a time, spaced out
	last  time.Time
	sleep func(time.Duration)
	now   func() time.Time
}

type cached struct {
	body    []byte
	fetched time.Time
	used    time.Time
}

func (m *Mirror) defaults() {
	if m.KEVURL == "" {
		m.KEVURL = intel.DefaultKEVURL
	}
	if m.EOLURL == "" {
		m.EOLURL = intel.DefaultEOLURL
	}
	if m.NVDURL == "" {
		m.NVDURL = intel.DefaultNVDURL
	}
	if m.HTTP == nil {
		m.HTTP = &http.Client{Timeout: 2 * time.Minute}
	}
	if m.KEVMaxAge == 0 {
		m.KEVMaxAge = 6 * time.Hour
	}
	if m.EOLMaxAge == 0 {
		m.EOLMaxAge = 24 * time.Hour
	}
	if m.NVDMaxAge == 0 {
		m.NVDMaxAge = 24 * time.Hour
	}
	if m.MaxEntries == 0 {
		m.MaxEntries = 20000
	}
	if m.cache == nil {
		m.cache = map[string]*cached{}
	}
	if m.sleep == nil {
		m.sleep = time.Sleep
	}
	if m.now == nil {
		m.now = time.Now
	}
}

var productRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._+-]{0,80}$`)

// Only the query parameters Taisclann uses pass to NVD.
var nvdParams = map[string]bool{"cpeName": true, "cpeMatchString": true, "keywordSearch": true, "cveId": true,
	"resultsPerPage": true, "startIndex": true, "lastModStartDate": true, "lastModEndDate": true, "virtualMatchString": true}

func (m *Mirror) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.defaults()
	m.mu.Unlock()
	if r.Method != http.MethodGet {
		http.Error(w, "GET only", http.StatusMethodNotAllowed)
		return
	}
	p := r.URL.Path
	var key, src string
	var maxAge time.Duration
	nvd := false
	switch {
	case p == "/healthz":
		w.Write([]byte("ok"))
		return
	case p == intel.MirrorKEVPath:
		key, src, maxAge = "kev", m.KEVURL, m.KEVMaxAge
	case strings.HasPrefix(p, intel.MirrorEOLPath+"/") && strings.HasSuffix(p, ".json"):
		prod := strings.TrimSuffix(strings.TrimPrefix(p, intel.MirrorEOLPath+"/"), ".json")
		if !productRe.MatchString(prod) {
			http.Error(w, "unknown product", http.StatusNotFound)
			return
		}
		key, src, maxAge = "eol:"+prod, strings.TrimRight(m.EOLURL, "/")+"/"+url.PathEscape(prod)+".json", m.EOLMaxAge
	case p == intel.MirrorNVDPath+"/cves/2.0" || p == intel.MirrorNVDPath+"/cpes/2.0":
		q := url.Values{}
		for k, vs := range r.URL.Query() {
			if nvdParams[k] && len(vs) > 0 {
				q.Set(k, vs[0])
			}
		}
		enc := canonical(q)
		key = "nvd:" + strings.TrimPrefix(p, intel.MirrorNVDPath) + "?" + enc
		src, maxAge, nvd = strings.TrimRight(m.NVDURL, "/")+strings.TrimPrefix(p, intel.MirrorNVDPath)+"?"+enc, m.NVDMaxAge, true
	default:
		http.Error(w, "not a feed", http.StatusNotFound)
		return
	}
	body, age, err := m.get(r.Context(), key, src, maxAge, nvd)
	if err != nil {
		http.Error(w, "the source is unavailable: "+err.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Taisclann-Mirror-Age", strconv.Itoa(int(age.Seconds())))
	w.Write(body)
}

func canonical(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(q.Get(k)))
	}
	return strings.Join(parts, "&")
}

var errNotFound = errors.New("not found at the source")

func (m *Mirror) get(ctx context.Context, key, src string, maxAge time.Duration, nvd bool) ([]byte, time.Duration, error) {
	m.mu.Lock()
	c := m.cache[key]
	now := m.now()
	if c != nil {
		c.used = now
	}
	m.mu.Unlock()
	if c != nil && now.Sub(c.fetched) < maxAge {
		return c.body, now.Sub(c.fetched), nil
	}
	body, err := m.fetch(ctx, src, nvd)
	if err != nil {
		if c != nil && !errors.Is(err, errNotFound) {
			return c.body, now.Sub(c.fetched), nil // the last good copy
		}
		return nil, 0, err
	}
	m.mu.Lock()
	m.cache[key] = &cached{body: body, fetched: now, used: now}
	m.trim()
	m.mu.Unlock()
	return body, 0, nil
}

// trim drops the least recently used entries past MaxEntries.
func (m *Mirror) trim() {
	if len(m.cache) <= m.MaxEntries {
		return
	}
	type kv struct {
		k string
		t time.Time
	}
	all := make([]kv, 0, len(m.cache))
	for k, c := range m.cache {
		all = append(all, kv{k, c.used})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].t.Before(all[j].t) })
	for _, e := range all[:len(all)-m.MaxEntries] {
		delete(m.cache, e.k)
	}
}

func (m *Mirror) fetch(ctx context.Context, src string, nvd bool) ([]byte, error) {
	if nvd {
		m.nvdMu.Lock()
		defer m.nvdMu.Unlock()
		gap := 6 * time.Second // NVD: 5 requests in 30 seconds without a key
		if m.NVDAPIKey != "" {
			gap = 700 * time.Millisecond // 50 in 30 seconds with one
		}
		if wait := gap - m.now().Sub(m.last); wait > 0 {
			m.sleep(wait)
		}
		defer func() { m.last = m.now() }()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Taisclann feed mirror (https://github.com/charlesgibbons/taisclann)")
	if nvd && m.NVDAPIKey != "" {
		req.Header.Set("apiKey", m.NVDAPIKey)
	}
	resp, err := m.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New(resp.Status)
	}
	return body, nil
}
