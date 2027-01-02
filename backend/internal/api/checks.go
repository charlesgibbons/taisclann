package api

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/analysis"
	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/model"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Continuous security checks, each result a finding on the record it is
// about. All are off until an administrator turns them on.
//
//   - tls: the certificate and TLS version of each public DNS name (port 443);
//   - dns: DNS names that could be taken over (a CNAME to a cloud service
//     name that no longer exists);
//   - osv: packages the probe found on Debian, Ubuntu and Alpine servers,
//     against the OSV vulnerability database (names and versions only are
//     sent to api.osv.dev);
//   - trivy and nuclei: results sent by the optional scanner container
//     (deploy/scanners), which runs them sandboxed and posts what they find.
//
// Results are kept in _check_result, one per check and record, replaced by
// each run.

type checkSettings struct {
	Enabled    bool   `json:"enabled"`
	TLS        bool   `json:"tls"`
	DNS        bool   `json:"dns"`
	OSV        bool   `json:"osv"`
	EveryHours int    `json:"everyHours"`
	OSVURL     string `json:"osvUrl,omitempty"`
	// Names: which DNS names the TLS check reads: "public" (the default)
	// or "all".
	Names string `json:"names"`
}

type checkState struct {
	mu      sync.Mutex
	running bool
	lastAt  string
	lastErr string
	// Tests replace these.
	dial     func(ctx context.Context, host string) (*tls.ConnectionState, error)
	resolver interface {
		LookupCNAME(ctx context.Context, host string) (string, error)
		LookupHost(ctx context.Context, host string) ([]string, error)
	}
}

func (s *Server) loadCheckSettings(ctx context.Context) checkSettings {
	cs := checkSettings{TLS: true, DNS: true, OSV: true, EveryHours: 24, Names: "public"}
	if d, err := s.Store.Get(ctx, model.CollSettings, "checks"); err == nil {
		_ = remarshal(d.Data, &cs)
	}
	if cs.EveryHours < 1 {
		cs.EveryHours = 24
	}
	return cs
}

func (s *Server) getCheckSettings(w http.ResponseWriter, r *http.Request) {
	s.checks.mu.Lock()
	state := map[string]any{"running": s.checks.running, "lastAt": s.checks.lastAt, "lastError": s.checks.lastErr}
	s.checks.mu.Unlock()
	counts := map[string]int{}
	if docs, err := store.ListAll(r.Context(), s.Store, model.CollCheckResults, store.ListOptions{}); err == nil {
		for _, d := range docs {
			counts[str(d.Data["kind"])]++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"settings": s.loadCheckSettings(r.Context()), "state": state, "findings": counts})
}

func (s *Server) putCheckSettings(w http.ResponseWriter, r *http.Request) {
	var cs checkSettings
	if !readJSON(w, r, &cs, 16<<10) {
		return
	}
	if cs.EveryHours < 1 || cs.EveryHours > 24*30 {
		writeErr(w, http.StatusBadRequest, "run the checks every 1 to 720 hours")
		return
	}
	if cs.Names == "" {
		cs.Names = "public"
	}
	if cs.Names != "public" && cs.Names != "all" {
		writeErr(w, http.StatusBadRequest, "names is public or all")
		return
	}
	if cs.OSVURL != "" && !strings.HasPrefix(cs.OSVURL, "https://") {
		writeErr(w, http.StatusBadRequest, "the OSV address must be https://")
		return
	}
	var data map[string]any
	_ = remarshal(cs, &data)
	ctx := r.Context()
	if _, err := s.Store.Update(ctx, model.CollSettings, "checks", data, 0, principal(r).UserID); err != nil {
		if _, err := s.Store.Create(ctx, model.CollSettings, "checks", data, principal(r).UserID); err != nil {
			storeErr(w, err)
			return
		}
	}
	s.audit(r, "update", model.CollSettings, "checks", "Security checks", nil, map[string]any{"enabled": cs.Enabled})
	writeJSON(w, http.StatusOK, cs)
}

func (s *Server) runChecksNow(w http.ResponseWriter, r *http.Request) {
	cs := s.loadCheckSettings(r.Context())
	if !cs.Enabled {
		writeErr(w, http.StatusBadRequest, "turn the security checks on first")
		return
	}
	res, err := s.RunChecks(r.Context())
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	s.audit(r, "checks_run", model.CollSettings, "checks", "Security checks", nil, nil)
	writeJSON(w, http.StatusOK, res)
}

// checkResult is one finding from a check.
type checkResult struct {
	Kind, Type, DocID, DocName string
	Severity                   analysis.Severity
	Title, Detail              string
}

// RunChecks runs the checks that are on, replacing their earlier results.
func (s *Server) RunChecks(ctx context.Context) (map[string]int, error) {
	s.checks.mu.Lock()
	if s.checks.running {
		s.checks.mu.Unlock()
		return nil, errors.New("the checks are already running")
	}
	s.checks.running = true
	s.checks.mu.Unlock()
	defer func() {
		s.checks.mu.Lock()
		s.checks.running = false
		s.checks.lastAt = time.Now().UTC().Format(time.RFC3339)
		s.checks.mu.Unlock()
	}()
	cs := s.loadCheckSettings(ctx)
	out := map[string]int{}
	var errs []string
	run := func(kind string, on bool, f func(context.Context, checkSettings) ([]checkResult, error)) {
		if !on {
			return
		}
		res, err := f(ctx, cs)
		if err != nil {
			errs = append(errs, kind+": "+err.Error())
			return // keep the earlier results rather than clear them
		}
		s.replaceResults(ctx, kind, res)
		out[kind] = len(res)
	}
	run("tls", cs.TLS, s.checkTLS)
	run("dns", cs.DNS, s.checkDanglingDNS)
	run("osv", cs.OSV, s.checkOSV)
	s.checks.mu.Lock()
	s.checks.lastErr = strings.Join(errs, "; ")
	s.checks.mu.Unlock()
	if len(errs) > 0 {
		slog.Warn("security checks", "errors", strings.Join(errs, "; "))
	}
	s.hooks().findingsDue.Store(true)
	return out, nil
}

func resultID(kind, typ, id string) string { return kind + ":" + typ + ":" + id }

func (s *Server) replaceResults(ctx context.Context, kind string, res []checkResult) {
	old, _ := store.ListAll(ctx, s.Store, model.CollCheckResults, store.ListOptions{Filter: map[string]string{"kind": kind}})
	keep := map[string]bool{}
	now := time.Now().UTC().Format(time.RFC3339)
	for _, r := range res {
		// One result per check, record and title (a name can have an
		// expiring certificate and an old TLS version).
		id := resultID(kind, r.Type, r.DocID) + ":" + strings.ToLower(strings.Join(strings.Fields(r.Title), "-"))
		if keep[id] {
			continue
		}
		keep[id] = true
		data := map[string]any{"kind": kind, "type": r.Type, "docId": r.DocID, "docName": r.DocName, "severity": string(r.Severity),
			"title": r.Title, "detail": r.Detail, "at": now}
		if _, err := s.Store.Update(ctx, model.CollCheckResults, id, data, 0, "system"); err != nil {
			_, _ = s.Store.Create(ctx, model.CollCheckResults, id, data, "system")
		}
	}
	for _, d := range old {
		if !keep[d.ID] {
			_ = s.Store.Delete(ctx, model.CollCheckResults, d.ID)
		}
	}
}

// checkFindings turns the kept results into findings.
func (s *Server) checkFindings(ctx context.Context) []analysis.Finding {
	docs, err := store.ListAll(ctx, s.Store, model.CollCheckResults, store.ListOptions{})
	if err != nil {
		return nil
	}
	var out []analysis.Finding
	for _, d := range docs {
		kind := str(d.Data["kind"])
		out = append(out, analysis.Finding{ID: "check:" + d.ID, Rule: "check-" + kind, Severity: analysis.Severity(str(d.Data["severity"])),
			Title: str(d.Data["title"]), Detail: str(d.Data["detail"]), Type: str(d.Data["type"]), DocID: str(d.Data["docId"]),
			DocName: str(d.Data["docName"]), Analyser: "checks"})
	}
	return out
}

// ---- TLS -------------------------------------------------------------------

func (s *Server) tlsState(ctx context.Context, host string) (*tls.ConnectionState, error) {
	if s.checks.dial != nil {
		return s.checks.dial(ctx, host)
	}
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second},
		Config: &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}} // verified below, to report why
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, "443"))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	st := c.(*tls.Conn).ConnectionState()
	return &st, nil
}

var hostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

func (s *Server) checkTLS(ctx context.Context, cs checkSettings) ([]checkResult, error) {
	recs, err := store.ListAll(ctx, s.Store, "dns_record", store.ListOptions{})
	if err != nil {
		return nil, nil // no DNS records type: nothing to check
	}
	var out []checkResult
	seen := map[string]bool{}
	now := time.Now()
	for _, d := range recs {
		name := strings.ToLower(strings.TrimSuffix(str(d.Data["name"]), "."))
		rt := strings.ToUpper(str(d.Data["recordType"]))
		if !hostName.MatchString(name) || seen[name] || (rt != "" && rt != "A" && rt != "AAAA" && rt != "CNAME") {
			continue
		}
		if cs.Names != "all" && !strings.EqualFold(str(d.Data["visibility"]), "Public") {
			continue
		}
		seen[name] = true
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		st, err := s.tlsState(cctx, name)
		cancel()
		if err != nil || len(st.PeerCertificates) == 0 {
			continue // nothing listening on 443 is not a finding
		}
		leaf := st.PeerCertificates[0]
		add := func(sev analysis.Severity, title, detail string) {
			out = append(out, checkResult{Kind: "tls", Type: "dns_record", DocID: d.ID, DocName: name, Severity: sev, Title: title, Detail: detail})
		}
		days := int(leaf.NotAfter.Sub(now).Hours() / 24)
		pool := x509.NewCertPool()
		for _, c := range st.PeerCertificates[1:] {
			pool.AddCert(c)
		}
		_, verr := leaf.Verify(x509.VerifyOptions{DNSName: name, Intermediates: pool, CurrentTime: now})
		var hostErr x509.HostnameError
		switch {
		case now.After(leaf.NotAfter):
			add(analysis.High, "Certificate has expired", fmt.Sprintf("The certificate for %s expired on %s. Browsers refuse the site.", name, leaf.NotAfter.Format("2 January 2006")))
		case errors.As(verr, &hostErr):
			add(analysis.High, "Certificate does not match the name", fmt.Sprintf("The certificate on %s is for %s.", name, strings.Join(leaf.DNSNames, ", ")))
		case verr != nil:
			add(analysis.Medium, "Certificate is not trusted", fmt.Sprintf("%s: %s. It may be self-signed, or missing its intermediate certificate.", name, verr.Error()))
		case days < 14:
			add(analysis.High, "Certificate expires within two weeks", fmt.Sprintf("The certificate for %s expires on %s (%d days).", name, leaf.NotAfter.Format("2 January 2006"), days))
		case days < 30:
			add(analysis.Medium, "Certificate expires within a month", fmt.Sprintf("The certificate for %s expires on %s (%d days). Renewal should be automatic: check it is.", name, leaf.NotAfter.Format("2 January 2006"), days))
		}
		if st.Version < tls.VersionTLS12 {
			add(analysis.Medium, "Old TLS version accepted", fmt.Sprintf("%s agreed TLS %s. Turn off TLS 1.0 and 1.1.", name, tls.VersionName(st.Version)))
		}
	}
	return out, nil
}

// ---- DNS names that could be taken over ------------------------------------

// takeoverSuffixes are services where a name pointing at a deleted resource
// can be claimed by someone else creating a resource of that name.
var takeoverSuffixes = []string{".azurewebsites.net", ".cloudapp.net", ".cloudapp.azure.com", ".trafficmanager.net", ".blob.core.windows.net",
	".azureedge.net", ".azure-api.net", ".s3.amazonaws.com", ".s3-website", ".elasticbeanstalk.com", ".herokuapp.com", ".herokudns.com",
	".github.io", ".netlify.app", ".pantheonsite.io", ".ghost.io", ".myshopify.com", ".zendesk.com", ".fastly.net", ".wpengine.com"}

func (s *Server) lookup() interface {
	LookupCNAME(ctx context.Context, host string) (string, error)
	LookupHost(ctx context.Context, host string) ([]string, error)
} {
	if s.checks.resolver != nil {
		return s.checks.resolver
	}
	return net.DefaultResolver
}

func (s *Server) checkDanglingDNS(ctx context.Context, cs checkSettings) ([]checkResult, error) {
	recs, err := store.ListAll(ctx, s.Store, "dns_record", store.ListOptions{})
	if err != nil {
		return nil, nil
	}
	var out []checkResult
	for _, d := range recs {
		if !strings.EqualFold(str(d.Data["recordType"]), "CNAME") {
			continue
		}
		name := strings.ToLower(strings.TrimSuffix(str(d.Data["name"]), "."))
		target := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(str(d.Data["value"])), "."))
		if !hostName.MatchString(target) {
			continue
		}
		cloud := slices.ContainsFunc(takeoverSuffixes, func(suf string) bool { return strings.Contains(target+".", suf+".") || strings.HasSuffix(target, suf) })
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		_, err := s.lookup().LookupHost(cctx, target)
		cancel()
		var dnsErr *net.DNSError
		if err == nil || !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			continue // it resolves, or the lookup failed for another reason
		}
		sev, why := analysis.Medium, "It points at a name that does not exist: remove the record, or point it somewhere that does."
		if cloud {
			sev, why = analysis.High, "It points at a cloud service name that no longer exists, so anyone who creates a resource of that name would receive its traffic (a subdomain takeover). Remove the record, or recreate the resource."
		}
		out = append(out, checkResult{Kind: "dns", Type: "dns_record", DocID: d.ID, DocName: name, Severity: sev,
			Title: "DNS name could be taken over", Detail: fmt.Sprintf("%s is a CNAME to %s. %s", name, target, why)})
	}
	return out, nil
}

// ---- OSV -------------------------------------------------------------------

// osvEcosystem gives OSV's ecosystem for a server's operating system, or "".
func osvEcosystem(osName, osVersion string) string {
	o := strings.ToLower(osName)
	v := strings.TrimSpace(osVersion)
	num := regexp.MustCompile(`\d+(\.\d+)?`).FindString(v)
	switch {
	case strings.Contains(o, "debian") && num != "":
		return "Debian:" + strings.Split(num, ".")[0]
	case strings.Contains(o, "ubuntu") && num != "":
		eco := "Ubuntu:" + num
		if strings.Contains(strings.ToUpper(v), "LTS") {
			eco += ":LTS"
		}
		return eco
	case strings.Contains(o, "alpine") && num != "":
		return "Alpine:v" + num
	}
	return ""
}

type osvQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version string `json:"version"`
}

func (s *Server) checkOSV(ctx context.Context, cs checkSettings) ([]checkResult, error) {
	servers, err := store.ListAll(ctx, s.Store, "server", store.ListOptions{})
	if err != nil {
		return nil, nil
	}
	base := cs.OSVURL
	if base == "" {
		base = "https://api.osv.dev"
	}
	type ask struct {
		server store.Doc
		pkg    string
	}
	var queries []osvQuery
	var asks []ask
	for _, d := range servers {
		eco := osvEcosystem(str(d.Data["os"]), str(d.Data["osVersion"]))
		if eco == "" {
			continue
		}
		sc := bufio.NewScanner(strings.NewReader(str(d.Data["software"])))
		for sc.Scan() {
			parts := strings.Split(sc.Text(), " | ")
			if len(parts) != 3 || (parts[2] != "dpkg" && parts[2] != "apk") || parts[1] == "" {
				continue
			}
			var q osvQuery
			q.Package.Name, q.Package.Ecosystem, q.Version = parts[0], eco, parts[1]
			queries = append(queries, q)
			asks = append(asks, ask{d, parts[0] + " " + parts[1]})
		}
	}
	byServer := map[string][]string{}
	vulns := map[string]map[string]bool{}
	names := map[string]string{}
	client := &http.Client{Timeout: time.Minute}
	for start := 0; start < len(queries); start += 1000 {
		end := min(start+1000, len(queries))
		body, _ := json.Marshal(map[string]any{"queries": queries[start:end]})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(base, "/")+"/v1/querybatch", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "Taisclann/"+Version)
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("OSV: %w", err)
		}
		var r struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
			} `json:"results"`
		}
		err = json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 64<<20)).Decode(&r)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || err != nil {
			return nil, fmt.Errorf("OSV answered %d", resp.StatusCode)
		}
		for i, res := range r.Results {
			if len(res.Vulns) == 0 || start+i >= len(asks) {
				continue
			}
			a := asks[start+i]
			names[a.server.ID] = str(a.server.Data["name"])
			byServer[a.server.ID] = append(byServer[a.server.ID], a.pkg)
			if vulns[a.server.ID] == nil {
				vulns[a.server.ID] = map[string]bool{}
			}
			for _, v := range res.Vulns {
				vulns[a.server.ID][v.ID] = true
			}
		}
	}
	var out []checkResult
	for id, pkgs := range byServer {
		n := len(vulns[id])
		sev := analysis.Medium
		if n >= 20 {
			sev = analysis.High
		}
		sample := pkgs
		if len(sample) > 5 {
			sample = append(sample[:5:5], "…")
		}
		out = append(out, checkResult{Kind: "osv", Type: "server", DocID: id, DocName: names[id], Severity: sev,
			Title:  "Installed packages have known vulnerabilities",
			Detail: fmt.Sprintf("%d packages have %d known vulnerabilities in the OSV database, such as %s. Updating them usually fixes these.", len(pkgs), n, strings.Join(sample, ", "))})
	}
	return out, nil
}

// ---- results from the scanner container (Trivy, Nuclei) --------------------

// POST /api/checks/results: the scanner container sends Trivy or Nuclei
// output for a record, found by its name. A run for a kind replaces that
// kind's earlier results for the records it names.
func (s *Server) postCheckResults(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Tool    string          `json:"tool"` // trivy | nuclei
		Type    string          `json:"type"` // the fact sheet type of the target
		Target  string          `json:"target"`
		Results json.RawMessage `json:"results"`
	}
	if !readJSON(w, r, &b, 32<<20) {
		return
	}
	ctx := r.Context()
	if b.Tool != "trivy" && b.Tool != "nuclei" {
		writeErr(w, http.StatusBadRequest, "tool is trivy or nuclei")
		return
	}
	if !store.ValidCollection(b.Type) || strings.HasPrefix(b.Type, "_") {
		writeErr(w, http.StatusBadRequest, "give the fact sheet type of the target")
		return
	}
	d, err := store.FindOne(ctx, s.Store, b.Type, "name", b.Target)
	if err != nil {
		writeErr(w, http.StatusNotFound, "no "+b.Type+" called "+b.Target)
		return
	}
	var res *checkResult
	switch b.Tool {
	case "trivy":
		res, err = trivyResult(b.Results)
	case "nuclei":
		res, err = nucleiResult(b.Results)
	}
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	id := resultID(b.Tool, b.Type, d.ID)
	if res == nil {
		_ = s.Store.Delete(ctx, model.CollCheckResults, id)
		writeJSON(w, http.StatusOK, map[string]any{"finding": false})
		return
	}
	res.Type, res.DocID, res.DocName = b.Type, d.ID, str(d.Data["name"])
	data := map[string]any{"kind": b.Tool, "type": res.Type, "docId": res.DocID, "docName": res.DocName, "severity": string(res.Severity),
		"title": res.Title, "detail": res.Detail, "at": time.Now().UTC().Format(time.RFC3339)}
	if _, err := s.Store.Update(ctx, model.CollCheckResults, id, data, 0, "system"); err != nil {
		_, _ = s.Store.Create(ctx, model.CollCheckResults, id, data, "system")
	}
	s.hooks().findingsDue.Store(true)
	writeJSON(w, http.StatusOK, map[string]any{"finding": true, "severity": res.Severity})
}

var sevOrder = map[string]int{"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "critical": 4, "high": 3, "medium": 2, "low": 1}

// trivyResult sums a Trivy JSON report (trivy image --format json).
func trivyResult(raw json.RawMessage) (*checkResult, error) {
	var rep struct {
		ArtifactName string `json:"ArtifactName"`
		Results      []struct {
			Target          string `json:"Target"`
			Vulnerabilities []struct {
				VulnerabilityID string `json:"VulnerabilityID"`
				Severity        string `json:"Severity"`
				FixedVersion    string `json:"FixedVersion"`
			} `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		return nil, errors.New("results are not a Trivy JSON report")
	}
	count := map[string]int{}
	fixable := 0
	for _, r := range rep.Results {
		for _, v := range r.Vulnerabilities {
			count[strings.ToUpper(v.Severity)]++
			if v.FixedVersion != "" {
				fixable++
			}
		}
	}
	crit, high := count["CRITICAL"], count["HIGH"]
	if crit+high == 0 {
		return nil, nil // medium and low alone are not findings
	}
	sev := analysis.Medium
	if crit > 0 {
		sev = analysis.High
	}
	return &checkResult{Kind: "trivy", Severity: sev, Title: "Image has critical or high vulnerabilities",
		Detail: fmt.Sprintf("Trivy found %d critical and %d high vulnerabilities in %s; %d have a fixed version. Rebuild it on updated packages.", crit, high, rep.ArtifactName, fixable)}, nil
}

// nucleiResult sums Nuclei's JSON lines (nuclei -jsonl).
func nucleiResult(raw json.RawMessage) (*checkResult, error) {
	var lines []string
	if err := json.Unmarshal(raw, &lines); err != nil {
		var list []json.RawMessage
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, errors.New("results are Nuclei's JSON lines (as a list)")
		}
		for _, l := range list {
			lines = append(lines, string(l))
		}
	}
	best := 0
	var names []string
	for _, l := range lines {
		var f struct {
			TemplateID string `json:"template-id"`
			Info       struct {
				Name     string `json:"name"`
				Severity string `json:"severity"`
			} `json:"info"`
		}
		if json.Unmarshal([]byte(l), &f) != nil {
			continue
		}
		rank := sevOrder[f.Info.Severity]
		if rank < 2 {
			continue // info and low are noise here
		}
		best = max(best, rank)
		names = append(names, f.Info.Name+" ("+f.Info.Severity+")")
	}
	if best == 0 {
		return nil, nil
	}
	sev := analysis.Medium
	if best >= 3 {
		sev = analysis.High
	}
	if len(names) > 6 {
		names = append(names[:6:6], "and "+strconv.Itoa(len(names)-6)+" more")
	}
	return &checkResult{Kind: "nuclei", Severity: sev, Title: "Web scan found weaknesses",
		Detail: "Nuclei found: " + strings.Join(names, "; ") + "."}, nil
}

// RunChecksOnSchedule runs the checks while the server runs, when they are on.
func (s *Server) RunChecksOnSchedule(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	for {
		cs := s.loadCheckSettings(ctx)
		s.checks.mu.Lock()
		last, _ := time.Parse(time.RFC3339, s.checks.lastAt)
		s.checks.mu.Unlock()
		if cs.Enabled && time.Since(last) > time.Duration(cs.EveryHours)*time.Hour {
			if _, err := s.RunChecks(ctx); err != nil {
				slog.Warn("security checks", "err", err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func checkRoutes(s *Server, mux *http.ServeMux) {
	mux.HandleFunc("GET /api/checks", need(auth.PermSettings, s.getCheckSettings))
	mux.HandleFunc("PUT /api/checks", need(auth.PermSettings, s.putCheckSettings))
	mux.HandleFunc("POST /api/checks/run", need(auth.PermSettings, s.runChecksNow))
	mux.HandleFunc("POST /api/checks/results", need(auth.PermIngest, s.postCheckResults))
}
