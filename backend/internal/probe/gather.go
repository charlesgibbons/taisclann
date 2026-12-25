package probe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Options say what to read beyond the host itself. Taisclann sets them per
// group of agents; everything is on unless turned off.
type Options struct {
	Services bool `json:"services"`
	Network  bool `json:"network"` // listening ports and outbound connections
	Software bool `json:"software"`
	Patch    bool `json:"patch"`
}

// All reads everything.
var All = Options{Services: true, Network: true, Software: true, Patch: true}

// Gather reads what opts asks for about this host. It never fails as a
// whole: anything it cannot read is left out and named in Warnings.
func Gather(ctx context.Context, opts Options) Report {
	r := Report{
		Arch:         runtime.GOARCH,
		CPU:          runtime.NumCPU(),
		CollectedAt:  time.Now().UTC().Format(time.RFC3339),
		ProbeVersion: Version,
		Services:     []string{},
		Listeners:    []Listener{},
		Connections:  []Connection{},
		Software:     []Software{},
		Patch:        Patch{Pending: -1, PendingSecurity: -1},
	}
	if h, err := os.Hostname(); err == nil {
		r.Hostname = shortName(h)
		if strings.Contains(h, ".") {
			r.FQDN = strings.ToLower(h)
		}
	}
	r.IPs = localIPs()
	gatherOS(ctx, &r, opts)
	if !opts.Services {
		r.Services = []string{}
	}
	if !opts.Network {
		r.Listeners, r.Connections = []Listener{}, []Connection{}
	}
	if !opts.Software {
		r.Software = []Software{}
	}
	if !opts.Patch {
		r.Patch = Patch{Pending: -1, PendingSecurity: -1}
	}
	if r.FQDN == "" {
		r.FQDN = lookupFQDN(ctx, r.Hostname)
	}
	if r.HostID == "" {
		r.HostID = HostIDFrom("hostname:" + r.Hostname)
		r.warn("no machine identifier found, so the host ID comes from the hostname")
	}
	return r
}

func (r *Report) warn(format string, a ...any) {
	if len(r.Warnings) < 50 {
		r.Warnings = append(r.Warnings, fmt.Sprintf(format, a...))
	}
}

func shortName(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if i := strings.IndexByte(h, '.'); i > 0 && net.ParseIP(h) == nil {
		return h[:i]
	}
	return h
}

func lookupFQDN(ctx context.Context, host string) string {
	if host == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cname, err := net.DefaultResolver.LookupCNAME(ctx, host)
	cname = strings.ToLower(strings.TrimSuffix(cname, "."))
	if err != nil || cname == "" || cname == host || !strings.HasPrefix(cname, host+".") {
		return ""
	}
	return cname
}

// localIPs lists the host's addresses: IPv4 first, then IPv6, leaving out
// loopback, link-local and container bridge interfaces.
func localIPs() []string {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var v4, v6 []string
	for _, in := range ifs {
		if in.Flags&net.FlagUp == 0 || in.Flags&net.FlagLoopback != 0 || virtualIface(in.Name) {
			continue
		}
		addrs, _ := in.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok || ipn.IP.IsLoopback() || ipn.IP.IsLinkLocalUnicast() {
				continue
			}
			if ip4 := ipn.IP.To4(); ip4 != nil {
				v4 = append(v4, ip4.String())
			} else {
				v6 = append(v6, ipn.IP.String())
			}
		}
	}
	sort.SliceStable(v4, func(a, b int) bool { return privateFirst(v4[a]) && !privateFirst(v4[b]) })
	return append(v4, v6...)
}

func privateFirst(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.IsPrivate()
}

func virtualIface(name string) bool {
	for _, p := range []string{"docker", "br-", "veth", "virbr", "cni", "flannel", "cali", "vxlan", "tun", "utun", "awdl", "llw", "bridge", "podman", "lxc", "vEthernet"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

var errNotFound = errors.New("not installed")

// run runs a command with a time limit and returns its output. A missing
// program gives errNotFound.
func run(ctx context.Context, timeout time.Duration, name string, args ...string) ([]byte, error) {
	path, err := exec.LookPath(name)
	if err != nil {
		return nil, errNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	var out, stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	err = cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return out.Bytes(), fmt.Errorf("%s took longer than %s", name, timeout)
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return out.Bytes(), &exitError{code: ee.ExitCode(), stderr: strings.TrimSpace(stderr.String())}
		}
		return out.Bytes(), err
	}
	return out.Bytes(), nil
}

type exitError struct {
	code   int
	stderr string
}

func (e *exitError) Error() string {
	if e.stderr != "" {
		s := e.stderr
		if len(s) > 200 {
			s = s[:200]
		}
		return fmt.Sprintf("exit status %d: %s", e.code, s)
	}
	return fmt.Sprintf("exit status %d", e.code)
}

func exitCode(err error) int {
	var e *exitError
	if errors.As(err, &e) {
		return e.code
	}
	return -1
}

var lookPath = exec.LookPath
