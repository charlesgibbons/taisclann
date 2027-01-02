package adapters

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

// Active Directory, over LDAP from a collector inside the network: computer
// accounts (servers by default) with their operating systems, and the DNS
// records kept in Active Directory-integrated zones, each name linked to
// the server it resolves to. Read-only: any domain user can read these.

func init() { adapter.Register(adAdapter{}) }

type adAdapter struct{}

func (adAdapter) Manifest() adapter.Manifest {
	return adapter.Manifest{
		Name: "active-directory", Title: "Active Directory and AD DNS", Category: "Identity", Version: "1.0.0", Status: "core", Runs: "collector",
		Description: "Computer accounts with their operating systems, and the records in Active Directory-integrated DNS zones linked to the servers they name.",
		Types:       []string{"server", "dns_record"},
		Fields: []adapter.Field{
			{Key: "server", Label: "Domain controller", Type: "text", Required: true, Group: "Connection", Placeholder: "ldaps://dc01.trust.local",
				Help: "ldaps:// (port 636), or ldap:// which is upgraded with StartTLS"},
			{Key: "username", Label: "User name", Type: "text", Required: true, Group: "Connection", Placeholder: "svc-taisclann@trust.local",
				Help: "Any domain user can read computers and DNS; use a service account with no other rights"},
			{Key: "password", Label: "Password", Type: "secret", Required: true, Group: "Connection"},
			{Key: "baseDn", Label: "Base DN", Type: "text", Group: "Connection", Placeholder: "DC=trust,DC=local", Help: "Found from the domain controller if empty"},
			{Key: "computers", Label: "Computers", Type: "select", Options: []string{"servers", "all", "none"}, Default: "servers", Group: "Scope",
				Help: "servers: operating systems with Server in their name"},
			{Key: "staleDays", Label: "Leave out computers not signed in for (days)", Type: "number", Default: 90, Group: "Scope"},
			{Key: "dns", Label: "DNS records from AD-integrated zones", Type: "bool", Default: true, Group: "Scope"},
			{Key: "zones", Label: "Only these zones", Type: "list", Group: "Scope", Help: "Leave empty for every zone"},
			caField,
			{Key: "allowPlain", Label: "Allow LDAP without TLS", Type: "bool", Default: false, Group: "Advanced", Help: "Only for test systems: the password would cross the network unencrypted"},
		},
		Permissions: []adapter.Permission{{Name: "Read computers and DNS", Detail: "Domain Users can read both by default; no administrative rights are needed"}},
		Setup: []adapter.Script{{Title: "A service account that can only read", Language: "powershell",
			Body: "New-ADUser -Name svc-taisclann -UserPrincipalName svc-taisclann@$((Get-ADDomain).DNSRoot) -AccountPassword (Read-Host -AsSecureString 'Password') -Enabled $true -PasswordNeverExpires $true -CannotChangePassword $true\n# Domain Users membership is enough to read computers and AD-integrated DNS."}},
		DocsURL: "https://learn.microsoft.com/en-us/windows/win32/adschema/c-computer",
	}
}

// ldapSearcher is the part of an LDAP connection the adapter uses (tests
// give their own).
type ldapSearcher interface {
	Search(*ldap.SearchRequest) (*ldap.SearchResult, error)
	SearchWithPaging(*ldap.SearchRequest, uint32) (*ldap.SearchResult, error)
}

var adDial = func(cfg adapter.Config) (ldapSearcher, func(), error) {
	raw := strings.TrimSpace(cfg.String("server"))
	if !strings.Contains(raw, "://") {
		raw = "ldaps://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return nil, nil, errors.New("give the domain controller, such as ldaps://dc01.trust.local")
	}
	tc := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
	if pem := cfg.String("caCert"); pem != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(pem)) {
			return nil, nil, errors.New("the CA certificate is not PEM")
		}
		tc.RootCAs = pool
	}
	var conn *ldap.Conn
	dialer := &net.Dialer{Timeout: 20 * time.Second}
	switch u.Scheme {
	case "ldaps":
		conn, err = ldap.DialURL(raw, ldap.DialWithTLSConfig(tc), ldap.DialWithDialer(dialer))
	case "ldap":
		conn, err = ldap.DialURL(raw, ldap.DialWithDialer(dialer))
		if err == nil && !cfg.Bool("allowPlain") {
			if err = conn.StartTLS(tc); err != nil {
				conn.Close()
				return nil, nil, fmt.Errorf("StartTLS: %w (use ldaps://, or give the CA certificate)", err)
			}
		}
	default:
		return nil, nil, errors.New("the address starts ldaps:// or ldap://")
	}
	if err != nil {
		return nil, nil, err
	}
	conn.SetTimeout(2 * time.Minute)
	if err := conn.Bind(cfg.String("username"), cfg.Secret("password")); err != nil {
		conn.Close()
		return nil, nil, fmt.Errorf("signing in: %w", err)
	}
	return conn, func() { conn.Close() }, nil
}

func adBase(s ldapSearcher, cfg adapter.Config) (string, error) {
	if b := cfg.String("baseDn"); b != "" {
		return b, nil
	}
	res, err := s.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 30, false, "(objectClass=*)", []string{"defaultNamingContext"}, nil))
	if err != nil || len(res.Entries) == 0 {
		return "", fmt.Errorf("reading the domain's base DN: %v", err)
	}
	return res.Entries[0].GetAttributeValue("defaultNamingContext"), nil
}

func (a adAdapter) Check(ctx context.Context, cfg adapter.Config) []adapter.Check {
	s, done, err := adDial(cfg)
	if err != nil {
		return []adapter.Check{check("Sign in", err, "")}
	}
	defer done()
	base, err := adBase(s, cfg)
	checks := []adapter.Check{check("Sign in", err, base)}
	if err == nil {
		res, err := s.Search(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 5, 30, false, "(objectCategory=computer)", []string{"name"}, nil))
		n := 0
		if res != nil {
			n = len(res.Entries)
		}
		if ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
			err = nil
		}
		checks = append(checks, check("Read computers", err, fmt.Sprintf("%d or more", n)))
	}
	return checks
}

// fileTime turns Active Directory's 100-nanosecond intervals since 1601 into a time.
func fileTime(v string) time.Time {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}
	}
	return time.Unix(n/10_000_000-11644473600, 0).UTC()
}

func (a adAdapter) Collect(ctx context.Context, cfg adapter.Config, out adapter.Emitter) (adapter.Result, error) {
	s, done, err := adDial(cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	defer done()
	return adCollect(s, cfg, out, time.Now())
}

func adCollect(s ldapSearcher, cfg adapter.Config, out adapter.Emitter, now time.Time) (adapter.Result, error) {
	base, err := adBase(s, cfg)
	if err != nil {
		return adapter.Result{}, err
	}
	var items []Item
	var types []string
	hosts := map[string]string{} // dNSHostName -> item key
	if mode := cfg.StringOr("computers", "servers"); mode != "none" {
		filter := "(&(objectCategory=computer)(operatingSystem=*Server*))"
		if mode == "all" {
			filter = "(objectCategory=computer)"
		}
		res, err := s.SearchWithPaging(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false, filter,
			[]string{"name", "dNSHostName", "operatingSystem", "operatingSystemVersion", "lastLogonTimestamp", "userAccountControl", "description"}, nil), 500)
		if err != nil {
			return adapter.Result{}, fmt.Errorf("reading computers: %w", err)
		}
		stale := cfg.Int("staleDays", 90)
		for _, e := range res.Entries {
			uac, _ := strconv.Atoi(e.GetAttributeValue("userAccountControl"))
			if uac&2 != 0 {
				continue // disabled
			}
			last := fileTime(e.GetAttributeValue("lastLogonTimestamp"))
			if stale > 0 && !last.IsZero() && now.Sub(last) > time.Duration(stale)*24*time.Hour {
				continue
			}
			host := strings.ToLower(e.GetAttributeValue("dNSHostName"))
			name := host
			if name == "" {
				name = strings.ToLower(e.GetAttributeValue("name"))
			}
			osName, osVer := e.GetAttributeValue("operatingSystem"), e.GetAttributeValue("operatingSystemVersion")
			key := "ad:" + strings.ToLower(e.GetAttributeValue("name"))
			match := []Match{{Field: "name", Value: name}}
			if short := strings.ToLower(e.GetAttributeValue("name")); short != name {
				match = append(match, Match{Field: "name", Value: short})
			}
			items = append(items, Item{Type: "server", Key: key, Match: match, Data: compact(map[string]any{
				"name": name, "os": osName, "osVersion": osVer, "description": e.GetAttributeValue("description"),
			})})
			if host != "" {
				hosts[host] = key
			}
		}
		types = append(types, "server")
	}
	dns := true
	if v, set := cfg.Values["dns"]; set {
		dns = v == true
	}
	if dns {
		want := map[string]bool{}
		for _, z := range cfg.List("zones") {
			want[strings.ToLower(strings.TrimSuffix(z, "."))] = true
		}
		for _, part := range []string{"DomainDnsZones", "ForestDnsZones"} {
			partBase := "CN=MicrosoftDNS,DC=" + part + "," + base
			zres, err := s.Search(ldap.NewSearchRequest(partBase, ldap.ScopeSingleLevel, ldap.NeverDerefAliases, 0, 0, false, "(objectClass=dnsZone)", []string{"name"}, nil))
			if err != nil {
				if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
					continue
				}
				return adapter.Result{}, fmt.Errorf("reading DNS zones: %w", err)
			}
			for _, z := range zres.Entries {
				zone := strings.ToLower(z.GetAttributeValue("name"))
				if zone == "rootdnsservers" || strings.HasPrefix(zone, "_msdcs") || strings.HasSuffix(zone, ".in-addr.arpa") || strings.HasSuffix(zone, ".ip6.arpa") ||
					strings.HasPrefix(zone, "..") || (len(want) > 0 && !want[zone]) {
					continue
				}
				rres, err := s.SearchWithPaging(ldap.NewSearchRequest(z.DN, ldap.ScopeSingleLevel, ldap.NeverDerefAliases, 0, 0, false,
					"(&(objectClass=dnsNode)(!(dNSTombstoned=TRUE)))", []string{"name", "dnsRecord"}, nil), 500)
				if err != nil {
					return adapter.Result{}, fmt.Errorf("reading zone %s: %w", zone, err)
				}
				for _, n := range rres.Entries {
					rel := n.GetAttributeValue("name")
					if rel == "@" || strings.HasPrefix(rel, "_") || strings.EqualFold(rel, "DomainDnsZones") || strings.EqualFold(rel, "ForestDnsZones") {
						continue
					}
					fqdn := strings.ToLower(rel + "." + zone)
					for _, raw := range n.GetRawAttributeValues("dnsRecord") {
						rtype, value, ttl, ok := parseDNSRecord(raw)
						if !ok {
							continue
						}
						it := Item{Type: "dns_record", Key: "ad-dns:" + fqdn + ":" + rtype + ":" + value, Match: []Match{{Field: "name", Value: fqdn}},
							Data: compact(map[string]any{"name": fqdn, "recordType": rtype, "value": value, "ttl": ttl, "zone": zone, "visibility": "Internal"})}
						if k, ok := hosts[fqdn]; ok && (rtype == "A" || rtype == "AAAA") {
							it.Relations = []Relation{{Type: "resolves_to", ToType: "server", ToKey: k}}
						}
						if rtype == "CNAME" {
							if k, ok := hosts[strings.TrimSuffix(value, ".")]; ok {
								it.Relations = []Relation{{Type: "resolves_to", ToType: "server", ToKey: k}}
							}
						}
						items = append(items, it)
					}
				}
			}
		}
		types = append(types, "dns_record")
	}
	sort.SliceStable(items, func(i, j int) bool { return items[i].Type > items[j].Type }) // servers before the records naming them
	return adapter.Result{Types: types}, emitAll(out, items)
}

// parseDNSRecord reads one dnsRecord value (MS-DNSP DNS_RPC_RECORD): A,
// AAAA and CNAME records; others are passed over.
func parseDNSRecord(b []byte) (typ, value string, ttl int, ok bool) {
	if len(b) < 24 {
		return "", "", 0, false
	}
	dataLen := int(binary.LittleEndian.Uint16(b[0:2]))
	t := binary.LittleEndian.Uint16(b[2:4])
	ttl = int(binary.BigEndian.Uint32(b[12:16]))
	data := b[24:]
	if len(data) < dataLen {
		return "", "", 0, false
	}
	data = data[:dataLen]
	switch t {
	case 1:
		if len(data) != 4 {
			return "", "", 0, false
		}
		return "A", net.IP(data).String(), ttl, true
	case 28:
		if len(data) != 16 {
			return "", "", 0, false
		}
		return "AAAA", net.IP(data).String(), ttl, true
	case 5:
		// DNS_COUNT_NAME: length, label count, then length-prefixed labels.
		if len(data) < 2 {
			return "", "", 0, false
		}
		count := int(data[1])
		p := 2
		var labels []string
		for i := 0; i < count && p < len(data); i++ {
			l := int(data[p])
			p++
			if p+l > len(data) {
				return "", "", 0, false
			}
			labels = append(labels, string(data[p:p+l]))
			p += l
		}
		return "CNAME", strings.ToLower(strings.Join(labels, ".")), ttl, len(labels) > 0
	}
	return "", "", 0, false
}
