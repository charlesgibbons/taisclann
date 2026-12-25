package intel

import "testing"

func TestSoftwareMatch(t *testing.T) {
	cases := []struct {
		s    Software
		want string
	}{
		{Software{"Google Chrome", "131.0.6778.86", "windows"}, "cpe:2.3:a:google:chrome:131.0.6778.86:*:*:*:*:*:*:*"},
		{Software{"Mozilla Firefox (x64 en-GB)", "133.0.3", "windows"}, "cpe:2.3:a:mozilla:firefox:133.0.3:*:*:*:*:*:*:*"},
		{Software{"PuTTY release 0.81 (64-bit)", "0.81.0.0", "windows"}, "cpe:2.3:a:simon_tatham:putty:0.81:*:*:*:*:*:*:*"},
		{Software{"Python 3.12.7 (64-bit)", "3.12.7150.0", "windows"}, "cpe:2.3:a:python:python:3.12.7:*:*:*:*:*:*:*"},
		{Software{"openssl@3", "3.4.0", "brew"}, "cpe:2.3:a:openssl:openssl:3.4.0:*:*:*:*:*:*:*"},
		{Software{"postgresql@16", "16.6", "brew"}, "cpe:2.3:a:postgresql:postgresql:16.6:*:*:*:*:*:*:*"},
		{Software{"VMware Tools", "12.4.5.23787635", "windows"}, "cpe:2.3:a:vmware:tools:12.4.5:*:*:*:*:*:*:*"},
		{Software{"openssl", "3.0.2-0ubuntu1.18", "dpkg"}, ""},
		{Software{"Microsoft Visual C++ 2015 Redistributable", "14.0.24215", "windows"}, ""},
	}
	for _, c := range cases {
		got, _ := SoftwareMatch(c.s)
		if got != c.want {
			t.Errorf("%+v: got %q want %q", c.s, got, c.want)
		}
	}
	if p, ok := SoftwareProduct(Software{"Node.js", "18.20.4", "windows"}); !ok || p.Slug != "nodejs" || p.Cycle != "18" {
		t.Fatalf("node %+v", p)
	}
	if _, ok := SoftwareProduct(Software{"python3.8", "3.8.10-0ubuntu1", "dpkg"}); ok {
		t.Fatal("distribution packages are left out")
	}
	if got := ParseSoftware("a | 1 | brew\nbad line\n b |2"); len(got) != 2 || got[1].Name != "b" || got[1].Version != "2" {
		t.Fatalf("parse %+v", got)
	}
}
