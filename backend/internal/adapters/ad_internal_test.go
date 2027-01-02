package adapters

import (
	"encoding/binary"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/charlesgibbons/taisclann/backend/internal/adapter"
)

type fakeLDAP struct{ byBase map[string][]*ldap.Entry }

func (f fakeLDAP) Search(r *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return f.SearchWithPaging(r, 0)
}
func (f fakeLDAP) SearchWithPaging(r *ldap.SearchRequest, _ uint32) (*ldap.SearchResult, error) {
	if r.BaseDN == "" {
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{"defaultNamingContext": {"DC=trust,DC=local"}})}}, nil
	}
	es, ok := f.byBase[r.BaseDN+"|"+r.Filter]
	if !ok {
		return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, nil)
	}
	return &ldap.SearchResult{Entries: es}, nil
}

func dnsRec(typ uint16, ttl uint32, data []byte) []byte {
	b := make([]byte, 24+len(data))
	binary.LittleEndian.PutUint16(b[0:2], uint16(len(data)))
	binary.LittleEndian.PutUint16(b[2:4], typ)
	binary.BigEndian.PutUint32(b[12:16], ttl)
	copy(b[24:], data)
	return b
}

func countName(name string) []byte {
	labels := strings.Split(name, ".")
	out := []byte{byte(len(name) + 2), byte(len(labels))}
	for _, l := range labels {
		out = append(out, byte(len(l)))
		out = append(out, l...)
	}
	return append(out, 0)
}

type collected []Item

func (c *collected) Emit(it Item) error { *c = append(*c, it); return nil }

func TestActiveDirectory(t *testing.T) {
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	ft := func(t time.Time) string { return strconv.FormatInt((t.Unix()+11644473600)*10_000_000, 10) }
	comp := func(name, host, os string, uac string, last time.Time) *ldap.Entry {
		return ldap.NewEntry("CN="+name+",OU=Servers,DC=trust,DC=local", map[string][]string{"name": {name}, "dNSHostName": {host}, "operatingSystem": {os},
			"operatingSystemVersion": {"10.0 (20348)"}, "userAccountControl": {uac}, "lastLogonTimestamp": {ft(last)}})
	}
	zoneDN := "DC=trust.local,CN=MicrosoftDNS,DC=DomainDnsZones,DC=trust,DC=local"
	node := func(name string, recs ...[]byte) *ldap.Entry {
		e := ldap.NewEntry("DC="+name+","+zoneDN, map[string][]string{"name": {name}})
		e.Attributes = append(e.Attributes, &ldap.EntryAttribute{Name: "dnsRecord", ByteValues: recs})
		return e
	}
	f := fakeLDAP{byBase: map[string][]*ldap.Entry{
		"DC=trust,DC=local|(&(objectCategory=computer)(operatingSystem=*Server*))": {
			comp("PACS-DB01", "pacs-db01.trust.local", "Windows Server 2022 Standard", "4096", now.Add(-24*time.Hour)),
			comp("OLD-APP01", "old-app01.trust.local", "Windows Server 2012 R2", "4096", now.Add(-200*24*time.Hour)),
			comp("OFF-APP02", "off-app02.trust.local", "Windows Server 2019", "4098", now),
		},
		"CN=MicrosoftDNS,DC=DomainDnsZones,DC=trust,DC=local|(objectClass=dnsZone)": {
			ldap.NewEntry(zoneDN, map[string][]string{"name": {"trust.local"}}),
			ldap.NewEntry("DC=_msdcs.trust.local,CN=MicrosoftDNS,DC=DomainDnsZones,DC=trust,DC=local", map[string][]string{"name": {"_msdcs.trust.local"}}),
		},
		zoneDN + "|(&(objectClass=dnsNode)(!(dNSTombstoned=TRUE)))": {
			node("pacs-db01", dnsRec(1, 3600, []byte{10, 10, 5, 20})),
			node("pacs", dnsRec(5, 300, countName("pacs-db01.trust.local"))),
			node("@", dnsRec(1, 600, []byte{10, 0, 0, 1})),
			node("_ldap._tcp", dnsRec(33, 600, []byte{0, 0})),
		},
	}}
	var out collected
	res, err := adCollect(f, adapter.Config{Values: map[string]any{}}, &out, now)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Item{}
	for _, it := range out {
		by[it.Key] = it
	}
	if len(res.Types) != 2 || len(out) != 3 {
		t.Fatalf("items: %v", out)
	}
	srv := by["ad:pacs-db01"]
	if srv.Data["name"] != "pacs-db01.trust.local" || srv.Data["os"] != "Windows Server 2022 Standard" || len(srv.Match) != 2 {
		t.Fatalf("server: %v", srv)
	}
	a := by["ad-dns:pacs-db01.trust.local:A:10.10.5.20"]
	if a.Data["ttl"] != 3600 || len(a.Relations) != 1 || a.Relations[0].ToKey != "ad:pacs-db01" {
		t.Fatalf("A record: %v", a)
	}
	c := by["ad-dns:pacs.trust.local:CNAME:pacs-db01.trust.local"]
	if len(c.Relations) != 1 {
		t.Fatalf("CNAME: %v", c)
	}
}
