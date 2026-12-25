package probe

import (
	"context"
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestGatherOnThisHost runs the real probe on the machine running the tests.
// CI runs it on Linux, Windows and macOS (TAISCLANN_PROBE_SYSTEM_TEST=1).
func TestGatherOnThisHost(t *testing.T) {
	if os.Getenv("TAISCLANN_PROBE_SYSTEM_TEST") != "1" {
		t.Skip("set TAISCLANN_PROBE_SYSTEM_TEST=1 to read this host")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	start := time.Now()
	r := Gather(ctx, All)
	t.Logf("took %s: %s %s (%s, %s), %d CPU, %.1f GB, kind %q, %d services, %d listeners, %d connections, %d programs, patch %+v",
		time.Since(start).Round(time.Second), r.OS, r.OSVersion, r.Kernel, r.Arch, r.CPU, r.MemoryGB, r.Kind,
		len(r.Services), len(r.Listeners), len(r.Connections), len(r.Software), r.Patch)
	for _, w := range r.Warnings {
		t.Logf("warning: %s", w)
	}
	if r.OS == "" || r.OS == "Unknown" || r.Hostname == "" || len(r.IPs) == 0 {
		t.Fatalf("host facts missing: %+v", r)
	}
	for _, w := range r.Warnings {
		if strings.Contains(w, "no machine identifier") || strings.Contains(w, "PowerShell") {
			t.Fatalf("warning: %s", w)
		}
	}
	if len(r.Software) == 0 {
		t.Fatal("no software found")
	}
	if r.Patch.Manager == "" {
		t.Fatal("no update tool found")
	}
	if runtime.GOOS == "windows" {
		if len(r.Services) == 0 || len(r.Listeners) == 0 || r.Patch.LastPatched == "" {
			t.Fatalf("windows: %d services, %d listeners, last patched %q", len(r.Services), len(r.Listeners), r.Patch.LastPatched)
		}
	}
	for _, l := range r.Listeners {
		if l.Port <= 0 || l.Address == "" {
			t.Fatalf("listener %+v", l)
		}
	}
	items := Items(r)
	b, _ := json.Marshal(IngestRequest(r))
	if len(items) == 0 || items[0].Key != HostKey(r.HostID) || len(b) > 250<<10 {
		t.Fatalf("items: %d, request %d bytes", len(items), len(b))
	}
	for i, s := range r.Software {
		if i < 5 {
			t.Logf("software: %s", SoftwareLine(s))
		}
	}
}
