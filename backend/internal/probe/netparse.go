package probe

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
)

// Socket is one TCP socket from /proc/net/tcp, lsof or Get-NetTCPConnection.
type Socket struct {
	LocalIP    string
	LocalPort  int
	RemoteIP   string
	RemotePort int
	State      string // LISTEN or ESTABLISHED
	Inode      string // Linux only
	Process    string
}

// ParseProcNetTCP reads /proc/net/tcp or /proc/net/tcp6.
func ParseProcNetTCP(r io.Reader) []Socket {
	var out []Socket
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 10 {
			continue
		}
		lip, lport, ok1 := procAddr(f[1])
		rip, rport, ok2 := procAddr(f[2])
		if !ok1 || !ok2 {
			continue
		}
		var state string
		switch f[3] {
		case "0A":
			state = "LISTEN"
		case "01":
			state = "ESTABLISHED"
		default:
			continue
		}
		out = append(out, Socket{LocalIP: lip, LocalPort: lport, RemoteIP: rip, RemotePort: rport, State: state, Inode: f[9]})
	}
	return out
}

// procAddr decodes "0100007F:1F90" (little-endian words) into an address.
func procAddr(s string) (string, int, bool) {
	i := strings.IndexByte(s, ':')
	if i < 0 {
		return "", 0, false
	}
	raw, err := hex.DecodeString(s[:i])
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return "", 0, false
	}
	port, err := strconv.ParseUint(s[i+1:], 16, 16)
	if err != nil {
		return "", 0, false
	}
	ip := make(net.IP, len(raw))
	for w := 0; w < len(raw); w += 4 {
		binary.BigEndian.PutUint32(ip[w:], binary.LittleEndian.Uint32(raw[w:]))
	}
	if v4 := ip.To4(); v4 != nil && len(raw) == 16 {
		ip = v4 // IPv4-mapped
	}
	return ip.String(), int(port), true
}

// Classify splits sockets into listeners and outbound connections. A
// connection whose local port is one the host listens on is inbound and is
// left out: the host is the server there, and the client's probe reports it.
func Classify(socks []Socket) ([]Listener, []Connection) {
	listening := map[int]bool{}
	var ls []Listener
	for _, s := range socks {
		if s.State != "LISTEN" {
			continue
		}
		listening[s.LocalPort] = true
		addr := s.LocalIP
		if addr == "" || addr == "*" {
			addr = "0.0.0.0"
		}
		ls = append(ls, Listener{Port: s.LocalPort, Address: addr, Process: procBase(s.Process)})
	}
	type ck struct {
		ip   string
		port int
	}
	seen := map[ck]bool{}
	var cs []Connection
	for _, s := range socks {
		if s.State != "ESTABLISHED" || listening[s.LocalPort] {
			continue
		}
		ip := net.ParseIP(s.RemoteIP)
		if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		k := ck{ip.String(), s.RemotePort}
		if seen[k] {
			continue
		}
		seen[k] = true
		cs = append(cs, Connection{RemoteIP: k.ip, RemotePort: k.port, Process: procBase(s.Process)})
	}
	sort.Slice(cs, func(a, b int) bool {
		if cs[a].RemoteIP != cs[b].RemoteIP {
			return cs[a].RemoteIP < cs[b].RemoteIP
		}
		return cs[a].RemotePort < cs[b].RemotePort
	})
	return sortListeners(ls), cs
}

// ParseLsof reads `lsof -nP -iTCP -F pcnT` output (macOS).
func ParseLsof(r io.Reader) []Socket {
	var out []Socket
	var proc string
	var cur *Socket
	flush := func() {
		if cur != nil && cur.State != "" {
			out = append(out, *cur)
		}
		cur = nil
	}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			continue
		}
		switch line[0] {
		case 'p':
			flush()
			proc = ""
		case 'c':
			proc = line[1:]
		case 'f':
			flush()
			cur = &Socket{Process: proc}
		case 'n':
			if cur == nil {
				cur = &Socket{Process: proc}
			}
			name := line[1:]
			local, remote, _ := strings.Cut(name, "->")
			cur.LocalIP, cur.LocalPort = splitHostPort(local)
			if remote != "" {
				cur.RemoteIP, cur.RemotePort = splitHostPort(remote)
			}
		case 'T':
			if cur != nil && strings.HasPrefix(line, "TST=") {
				switch line[4:] {
				case "LISTEN":
					cur.State = "LISTEN"
				case "ESTABLISHED":
					cur.State = "ESTABLISHED"
				}
			}
		}
	}
	flush()
	return out
}

func splitHostPort(s string) (string, int) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return s, 0
	}
	host := strings.Trim(s[:i], "[]")
	p, _ := strconv.Atoi(s[i+1:])
	if host == "*" {
		host = "0.0.0.0"
	}
	return host, p
}
