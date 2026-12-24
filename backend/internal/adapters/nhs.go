package adapters

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// NHS Organisation Data Service (ODS), through its public ORD API: an
// organisation and the sites it operates, by ODS code. No sign-in needed.

func init() { adapter.Register(odsAdapter{}) }

type odsAdapter struct{}

var odsCode = regexp.MustCompile(`^[A-Z0-9]{3,10}$`)

func (odsAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "nhs-ods", Title: "NHS Organisation Data Service", Category: "NHS", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Your organisation and the sites it operates, with their ODS codes and addresses, from the NHS's public ODS API.",
		Types:       []string{"organisation"},
		Fields: []adapter.Field{
			{Key: "odsCode", Label: "ODS code", Type: "text", Required: true, Group: "Connection", Placeholder: "RJ1",
				Help: "Your organisation's code, such as a trust's three characters"},
			{Key: "sites", Label: "Sites it operates", Type: "bool", Default: true, Group: "Scope"},
			{Key: "includeInactive", Label: "Include closed sites", Type: "bool", Default: false, Group: "Scope"},
			{Key: "apiUrl", Label: "API URL", Type: "url", Default: "https://directory.spineservices.nhs.uk/ORD/2-0-0", Group: "Advanced",
				Help: "The test service is https://uat.directory.spineservices.nhs.uk/ORD/2-0-0"},
			{Key: "allowHttp", Label: "Allow plain http://", Type: "bool", Default: false, Group: "Advanced", Help: "Only for test systems"},
		},
		Permissions: []adapter.Permission{{Name: "None", Detail: "The ORD API is public and needs no sign-in; the collector needs to reach directory.spineservices.nhs.uk"}},
		DocsURL:     "https://digital.nhs.uk/developer/api-catalogue/organisation-data-service-ord",
	}
}

type odsOrg struct {
	Name   string
	OrgID  struct{ Extension string } `json:"OrgId"`
	Status string
	GeoLoc struct {
		Location struct{ AddrLn1, Town, PostCode string }
	}
	Roles struct {
		Role []struct {
			ID          string `json:"id"`
			PrimaryRole bool   `json:"primaryRole"`
		}
	}
}

func odsBase(cfg adapter.Config) (string, error) {
	return httpsBase(cfg.StringOr("apiUrl", "https://directory.spineservices.nhs.uk/ORD/2-0-0"), "ODS API", cfg.Bool("allowHttp"))
}

func odsGetOrg(ctx context.Context, base, code string) (odsOrg, error) {
	var r struct{ Organisation odsOrg }
	_, err := doJSON(ctx, client(time.Minute), http.MethodGet, base+"/organisations/"+url.PathEscape(code), nil, nil, &r)
	if isStatus(err, http.StatusNotFound) {
		return r.Organisation, fmt.Errorf("ODS has no organisation %s", code)
	}
	return r.Organisation, err
}

func (odsAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	ctx, cancel := withTimeout(ctx, time.Minute)
	defer cancel()
	code := strings.ToUpper(strings.TrimSpace(cfg.String("odsCode")))
	base, err := odsBase(cfg)
	if err == nil && !odsCode.MatchString(code) {
		err = errors.New("an ODS code is letters and digits, such as RJ1")
	}
	if err != nil {
		return []adapter.Check{{Name: "Settings", OK: false, Detail: err.Error()}}
	}
	o, err := odsGetOrg(ctx, base, code)
	return []adapter.Check{check("Organisation "+code, err, titleCase(strings.ToLower(o.Name)))}
}

func (odsAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	code := strings.ToUpper(strings.TrimSpace(cfg.String("odsCode")))
	if !odsCode.MatchString(code) {
		return adapter.Result{}, errors.New("an ODS code is letters and digits, such as RJ1")
	}
	base, err := odsBase(cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	o, err := odsGetOrg(ctx, base, code)
	if err != nil {
		return adapter.Result{}, err
	}
	// ODS names are in capitals: "GUY'S AND ST THOMAS' NHS FOUNDATION TRUST".
	name := odsName(o.Name)
	key := "ods:" + code
	loc := o.GeoLoc.Location
	items := []Item{{Type: "organisation", Key: key, Match: []Match{{Field: "code", Value: code}, {Field: "name", Value: name}},
		Data: compact(map[string]any{"name": name, "kind": "Legal entity", "code": code, "odsStatus": o.Status,
			"location": strings.Trim(strings.Join([]string{odsName(loc.Town), loc.PostCode}, " "), " ")})}}
	sites := true
	if v, set := cfg.Values["sites"]; set {
		sites = v == true
	}
	if sites {
		// RE6 is "is operated by": the sites this organisation runs.
		inactive := cfg.Bool("includeInactive")
		for offset := 0; ; offset += 1000 {
			q := url.Values{"RelTypeId": {"RE6"}, "TargetOrgId": {code}, "Limit": {"1000"}, "Offset": {strconv.Itoa(offset)}}
			if !inactive {
				q.Set("Status", "Active")
			}
			var r struct {
				Organisations []struct {
					Name, OrgID, Status, PostCode, PrimaryRoleDescription string
				}
			}
			if _, err := doJSON(ctx, client(time.Minute), http.MethodGet, base+"/organisations?"+q.Encode(), nil, nil, &r); err != nil {
				return adapter.Result{}, fmt.Errorf("sites: %w", err)
			}
			for _, s := range r.Organisations {
				sn := odsName(s.Name)
				items = append(items, Item{Type: "organisation", Key: "ods:" + s.OrgID, Match: []Match{{Field: "code", Value: s.OrgID}},
					Data: compact(map[string]any{"name": sn, "kind": "Site", "code": s.OrgID, "odsStatus": s.Status, "location": s.PostCode,
						"description": odsName(s.PrimaryRoleDescription)}),
					Relations: []Relation{{Type: "part_of", ToType: "organisation", ToKey: key}}})
			}
			if len(r.Organisations) < 1000 {
				break
			}
		}
	}
	return adapter.Result{Types: []string{"organisation"}}, emitAll(out, items)
}

// odsName turns ODS's capitals into title case, keeping NHS and common
// abbreviations in capitals.
func odsName(s string) string {
	words := strings.Fields(strings.ToLower(s))
	for i, w := range words {
		switch w {
		case "nhs", "gp", "uk", "icb", "pct", "ccg", "a&e", "mri", "ct":
			words[i] = strings.ToUpper(w)
		case "and", "of", "the", "for", "in", "at", "on":
			if i > 0 {
				continue
			}
			fallthrough
		default:
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return strings.Join(words, " ")
}
