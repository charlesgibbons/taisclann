//go:build windows

package probe

import (
	"context"
	_ "embed"
	"encoding/base64"
	"os"
	"strings"
	"time"
	"unicode/utf16"
)

//go:embed windows.ps1
var windowsScript string

// EncodedScript is windows.ps1 as PowerShell's -EncodedCommand wants it.
func EncodedScript() string {
	u := utf16.Encode([]rune(windowsScript))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func gatherOS(ctx context.Context, r *Report, opts Options) {
	skip := []string{}
	if !opts.Software {
		skip = append(skip, "software")
	}
	if !opts.Patch {
		skip = append(skip, "patch")
	}
	_ = os.Setenv("TAISCLANN_PROBE_SKIP", strings.Join(skip, ","))
	out, err := run(ctx, 15*time.Minute, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", EncodedScript())
	if err != nil && len(out) == 0 {
		r.OS = "Windows"
		r.warn("could not run the PowerShell inventory: %v", err)
		return
	}
	if err := ApplyWindows(out, r); err != nil {
		r.OS = "Windows"
		r.warn("%v", err)
	}
}
