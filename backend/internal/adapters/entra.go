package adapters

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"
)

// Entra ID collector.
//
// Reads Microsoft Graph with an app registration (client credentials) that
// has these application permissions, all read-only:
//
//	Application.Read.All  enterprise applications (service principals)
//	AuditLog.Read.All     sign-in logs, for usage by department (needs Entra ID P1)
//	User.Read.All         users' departments
//
// It produces:
//
//	enterprise apps from other publishers   -> saas
//	app registrations owned by your tenant  -> application
//	departments with active users           -> organisation (kind Business unit)
//	application "is used by" department     (from recent sign-ins)
//
// Microsoft's own first-party applications are skipped unless ENTRA_INCLUDE_MICROSOFT=true.

// Microsoft's tenants that own first-party applications.
var microsoftTenants = []string{"f8cdef31-a31e-4b4a-93e4-5f571e91255a", "72f988bf-86f1-41af-91ab-2d7cd011db47"}

type EntraOptions struct {
	TenantID         string
	ClientID         string
	ClientSecret     string
	AuthorityURL     string // default https://login.microsoftonline.com
	GraphURL         string // default https://graph.microsoft.com
	Scope            string // the token's scope; default GraphURL + "/.default"
	SignInDays       int    // look-back for usage; 0 disables usage
	MaxSignIns       int
	MinDeptUsers     int // departments need at least this many active users of an app
	IncludeMicrosoft bool
	HTTP             *http.Client
}

type graph struct {
	opt   EntraOptions
	token string
	hc    *http.Client
}

func (g *graph) authenticate(ctx context.Context) error {
	form := url.Values{
		"client_id":     {g.opt.ClientID},
		"client_secret": {g.opt.ClientSecret},
		"scope":         {cmpOr(g.opt.Scope, strings.TrimRight(g.opt.GraphURL, "/")+"/.default")},
		"grant_type":    {"client_credentials"},
	}
	u := strings.TrimRight(g.opt.AuthorityURL, "/") + "/" + url.PathEscape(g.opt.TenantID) + "/oauth2/v2.0/token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := g.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var t struct {
		AccessToken string `json:"access_token"`
		Error       string `json:"error"`
		Desc        string `json:"error_description"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&t); err != nil {
		return err
	}
	if t.AccessToken == "" {
		return fmt.Errorf("Entra ID refused the client credentials: %s %s", t.Error, firstLine(t.Desc))
	}
	g.token = t.AccessToken
	return nil
}

func firstLine(s string) string {
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		return s[:i]
	}
	return s
}

var errForbidden = errors.New("forbidden")

// list follows @odata.nextLink pages, calling fn for each value, up to max items.
func (g *graph) list(ctx context.Context, path string, max int, fn func(json.RawMessage)) error {
	next := strings.TrimRight(g.opt.GraphURL, "/") + path
	n := 0
	for next != "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, next, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+g.token)
		req.Header.Set("Accept", "application/json")
		resp, err := g.hc.Do(req)
		if err != nil {
			return err
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusTooManyRequests:
			wait := 10 * time.Second
			if ra := resp.Header.Get("Retry-After"); ra != "" {
				if d, err := time.ParseDuration(ra + "s"); err == nil && d < 5*time.Minute {
					wait = d
				}
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
			continue
		case resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusUnauthorized:
			return fmt.Errorf("%w: %s", errForbidden, path)
		case resp.StatusCode != http.StatusOK:
			return fmt.Errorf("Graph returned %s for %s", resp.Status, path)
		}
		var page struct {
			Value []json.RawMessage `json:"value"`
			Next  string            `json:"@odata.nextLink"`
		}
		if err := json.Unmarshal(raw, &page); err != nil {
			return err
		}
		for _, v := range page.Value {
			fn(v)
			n++
			if max > 0 && n >= max {
				return nil
			}
		}
		next = page.Next
		// Only follow nextLinks on the same Graph host.
		if next != "" && !strings.HasPrefix(next, strings.TrimRight(g.opt.GraphURL, "/")+"/") {
			return fmt.Errorf("unexpected nextLink host")
		}
	}
	return nil
}

type servicePrincipal struct {
	ID                        string   `json:"id"`
	AppID                     string   `json:"appId"`
	DisplayName               string   `json:"displayName"`
	AppOwnerOrganizationID    string   `json:"appOwnerOrganizationId"`
	ServicePrincipalType      string   `json:"servicePrincipalType"`
	Tags                      []string `json:"tags"`
	Homepage                  string   `json:"homepage"`
	PreferredSingleSignOnMode string   `json:"preferredSingleSignOnMode"`
	AccountEnabled            *bool    `json:"accountEnabled"`
	PublisherName             string   `json:"publisherName"`
	VerifiedPublisher         struct {
		DisplayName string `json:"displayName"`
	} `json:"verifiedPublisher"`
}

// CollectEntra reads Entra ID and returns a batch.
func CollectEntra(ctx context.Context, opt EntraOptions) (Batch, error) {
	if opt.TenantID == "" || opt.ClientID == "" || opt.ClientSecret == "" {
		return Batch{}, errors.New("tenant ID, client ID and client secret are required")
	}
	if opt.AuthorityURL == "" {
		opt.AuthorityURL = "https://login.microsoftonline.com"
	}
	if opt.GraphURL == "" {
		opt.GraphURL = "https://graph.microsoft.com"
	}
	if opt.MaxSignIns <= 0 {
		opt.MaxSignIns = 100000
	}
	if opt.MinDeptUsers <= 0 {
		opt.MinDeptUsers = 3
	}
	hc := opt.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 2 * time.Minute}
	}
	g := &graph{opt: opt, hc: hc}
	if err := g.authenticate(ctx); err != nil {
		return Batch{}, err
	}
	b := Batch{Types: []string{"application", "saas", "organisation"}}

	// 1. Enterprise applications.
	sps := map[string]servicePrincipal{} // by appId
	sel := "id,appId,displayName,appOwnerOrganizationId,servicePrincipalType,tags,homepage,preferredSingleSignOnMode,accountEnabled,publisherName,verifiedPublisher"
	err := g.list(ctx, "/v1.0/servicePrincipals?$select="+sel+"&$top=999", 0, func(raw json.RawMessage) {
		var sp servicePrincipal
		if json.Unmarshal(raw, &sp) != nil || sp.ServicePrincipalType != "Application" || sp.AppID == "" {
			return
		}
		ownTenant := strings.EqualFold(sp.AppOwnerOrganizationID, opt.TenantID)
		listed := slices.Contains(sp.Tags, "WindowsAzureActiveDirectoryIntegratedApp")
		if !ownTenant && !listed {
			return // not shown as an enterprise application
		}
		if !opt.IncludeMicrosoft && slices.Contains(microsoftTenants, strings.ToLower(sp.AppOwnerOrganizationID)) {
			return
		}
		sps[sp.AppID] = sp
	})
	if err != nil {
		if errors.Is(err, errForbidden) {
			return b, errors.New("Graph refused to list enterprise applications: grant the app registration Application.Read.All (application permission) and admin consent")
		}
		return b, err
	}

	// 2. Usage by department from recent sign-ins (optional).
	usage := map[string]map[string]map[string]bool{} // appId -> department -> users
	active := map[string]map[string]bool{}           // appId -> users
	lastUsed := map[string]string{}                  // appId -> latest sign-in (RFC 3339)
	if opt.SignInDays > 0 {
		depts := map[string]string{}
		err := g.list(ctx, "/v1.0/users?$select=id,department&$top=999", 0, func(raw json.RawMessage) {
			var u struct{ ID, Department string }
			if json.Unmarshal(raw, &u) == nil && strings.TrimSpace(u.Department) != "" {
				depts[u.ID] = strings.TrimSpace(u.Department)
			}
		})
		if err != nil {
			slog.Warn("cannot read users' departments; usage by department skipped (grant User.Read.All)", "err", err)
		}
		since := time.Now().UTC().AddDate(0, 0, -opt.SignInDays).Format("2006-01-02T15:04:05Z")
		q := "/v1.0/auditLogs/signIns?$filter=" + url.QueryEscape("createdDateTime ge "+since) + "&$select=appId,userId,createdDateTime&$top=1000"
		err = g.list(ctx, q, opt.MaxSignIns, func(raw json.RawMessage) {
			var s struct{ AppID, UserID, CreatedDateTime string }
			if json.Unmarshal(raw, &s) != nil || s.AppID == "" || s.UserID == "" {
				return
			}
			if _, ok := sps[s.AppID]; !ok {
				return
			}
			if s.CreatedDateTime > lastUsed[s.AppID] {
				lastUsed[s.AppID] = s.CreatedDateTime
			}
			if active[s.AppID] == nil {
				active[s.AppID] = map[string]bool{}
			}
			active[s.AppID][s.UserID] = true
			if d := depts[s.UserID]; d != "" {
				if usage[s.AppID] == nil {
					usage[s.AppID] = map[string]map[string]bool{}
				}
				if usage[s.AppID][d] == nil {
					usage[s.AppID][d] = map[string]bool{}
				}
				usage[s.AppID][d][s.UserID] = true
			}
		})
		if err != nil {
			slog.Warn("cannot read sign-in logs; usage skipped (grant AuditLog.Read.All; needs Entra ID P1 or P2)", "err", err)
			usage, active = map[string]map[string]map[string]bool{}, map[string]map[string]bool{}
		}
	}

	deptKey := func(d string) string { return "entra:department:" + strings.ToLower(d) }
	seenDept := map[string]string{}
	ids := make([]string, 0, len(sps))
	for id := range sps {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, appID := range ids {
		sp := sps[appID]
		typ := "saas"
		if strings.EqualFold(sp.AppOwnerOrganizationID, opt.TenantID) {
			typ = "application"
		}
		vendor := sp.VerifiedPublisher.DisplayName
		if vendor == "" {
			vendor = sp.PublisherName
		}
		data := map[string]any{"name": sp.DisplayName, "entraAppId": sp.AppID, "ssoIntegrated": "Yes", "url": sp.Homepage, "vendor": vendor}
		if sp.PreferredSingleSignOnMode != "" {
			data["ssoMode"] = sp.PreferredSingleSignOnMode
		}
		if sp.AccountEnabled != nil && !*sp.AccountEnabled {
			data["entraEnabled"] = "No"
		}
		if opt.SignInDays > 0 {
			data["activeUsers"] = float64(len(active[appID]))
			data["activeUsersPeriodDays"] = float64(opt.SignInDays)
			if t := lastUsed[appID]; len(t) >= 10 {
				data["lastUsed"] = t[:10]
			}
		}
		if !strings.HasPrefix(fmt.Sprint(data["url"]), "https://") {
			delete(data, "url")
		}
		it := Item{Type: typ, Key: "entra:app:" + appID, Data: compact(data),
			Match: []Match{{Field: "entraAppId", Value: appID}, {Field: "name", Value: sp.DisplayName}}}
		depts := make([]string, 0, len(usage[appID]))
		for d, users := range usage[appID] {
			if len(users) >= opt.MinDeptUsers {
				depts = append(depts, d)
			}
		}
		sort.Strings(depts)
		if len(depts) > 0 {
			counts := map[string]any{}
			for _, d := range depts {
				counts[d] = float64(len(usage[appID][d]))
			}
			data["departmentUsers"] = counts
			it.Data = data
		}
		for _, d := range depts {
			it.Relations = append(it.Relations, Relation{Type: "used_by", ToType: "organisation", ToKey: deptKey(d)})
			seenDept[deptKey(d)] = d
		}
		b.Items = append(b.Items, it)
	}
	keys := make([]string, 0, len(seenDept))
	for k := range seenDept {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		b.Items = append(b.Items, Item{Type: "organisation", Key: k,
			Data:  map[string]any{"name": seenDept[k], "kind": "Business unit"},
			Match: []Match{{Field: "name", Value: seenDept[k]}}})
	}
	return b, nil
}
