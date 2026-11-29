// Package listen lists the listening TCP and UDP sockets of the host from
// /proc/net/{tcp,tcp6,udp,udp6} and names the process that owns each one
// (comm only, never arguments).
package listen

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"vulnpocalypse-collector/internal/hostfs"
	"vulnpocalypse-collector/internal/report"
)

// Socket is one listening socket.
type Socket struct {
	Proto   string // tcp, tcp6, udp, udp6
	Addr    netip.Addr
	Port    int
	Inode   uint64
	Process string
	PIDs    []int // processes that hold the socket (NameFromProc, NameFromSS)
}

// Read returns the listening sockets of the host network namespace. It reads
// /proc/1/net (the namespace of PID 1 of the host, also from inside a
// container that mounts the host /proc) and falls back to /proc/net.
func Read(f hostfs.FS) ([]Socket, error) {
	base := "/proc/1/net"
	if !f.Exists(base + "/tcp") {
		base = "/proc/net"
	}
	var out []Socket
	var firstErr error
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		b, err := f.ReadFile(base + "/" + proto)
		if err != nil {
			if firstErr == nil && proto == "tcp" {
				firstErr = err
			}
			continue
		}
		s, err := Parse(proto, string(b))
		if err != nil && firstErr == nil {
			firstErr = err
		}
		out = append(out, s...)
	}
	return out, firstErr
}

// Parse reads one /proc/net table and keeps the listening sockets: TCP in
// state LISTEN, UDP unconnected (state CLOSE with remote port 0).
func Parse(proto, table string) ([]Socket, error) {
	var out []Socket
	sc := bufio.NewScanner(strings.NewReader(table))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fs := strings.Fields(sc.Text())
		if len(fs) < 10 {
			continue
		}
		state := fs[3]
		tcp := strings.HasPrefix(proto, "tcp")
		if tcp && state != "0A" {
			continue
		}
		if !tcp && (state != "07" || !strings.HasSuffix(fs[2], ":0000")) {
			continue
		}
		addr, port, err := hexAddr(fs[1])
		if err != nil {
			return out, fmt.Errorf("%s: %w", proto, err)
		}
		inode, _ := strconv.ParseUint(fs[9], 10, 64)
		out = append(out, Socket{Proto: proto, Addr: addr, Port: port, Inode: inode})
	}
	return out, sc.Err()
}

// hexAddr decodes "0100007F:0035" and the 32 digit IPv6 form; the kernel
// prints each 32-bit word in host byte order (little endian here).
func hexAddr(s string) (netip.Addr, int, error) {
	a, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.Addr{}, 0, fmt.Errorf("bad address %q", s)
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, fmt.Errorf("bad port %q", s)
	}
	raw, err := hex.DecodeString(a)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return netip.Addr{}, 0, fmt.Errorf("bad address %q", s)
	}
	for i := 0; i < len(raw); i += 4 {
		raw[i], raw[i+1], raw[i+2], raw[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	addr, _ := netip.AddrFromSlice(raw)
	return addr, int(port), nil
}

var socketLink = regexp.MustCompile(`^socket:\[(\d+)\]$`)

// NameFromProc fills Process and PIDs from /proc/<pid>/fd links. Inside a
// container the kernel refuses these links for host processes; NameFromSS
// covers that.
func NameFromProc(f hostfs.FS, socks []Socket) {
	want := map[uint64]bool{}
	for _, s := range socks {
		if s.Inode != 0 {
			want[s.Inode] = true
		}
	}
	if len(want) == 0 {
		return
	}
	names := map[uint64]string{}
	pids := map[uint64][]int{}
	procs, err := f.ReadDir("/proc")
	if err != nil {
		return
	}
	hostfs.Say("look up the processes of %d listening sockets in /proc/*/fd (links only, not the files)", len(want))
	for _, p := range procs {
		pid, err := strconv.Atoi(p.Name())
		if err != nil {
			continue
		}
		fds, err := f.ReadDir("/proc/" + p.Name() + "/fd")
		if err != nil {
			continue
		}
		var comm string
		for _, fd := range fds {
			l, err := f.Readlink("/proc/" + p.Name() + "/fd/" + fd.Name())
			if err != nil {
				break // not allowed for this process
			}
			m := socketLink.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			ino, _ := strconv.ParseUint(m[1], 10, 64)
			if !want[ino] {
				continue
			}
			if l := pids[ino]; len(l) == 0 || l[len(l)-1] != pid {
				pids[ino] = append(l, pid)
			}
			if names[ino] != "" {
				continue
			}
			if comm == "" {
				comm = readComm(f, p.Name())
			}
			names[ino] = comm
		}
	}
	for i := range socks {
		if n := names[socks[i].Inode]; n != "" && socks[i].Process == "" {
			socks[i].Process = n
		}
		socks[i].PIDs = addPIDs(socks[i].PIDs, pids[socks[i].Inode])
	}
}

// addPIDs adds the pids that are not in list yet.
func addPIDs(list, more []int) []int {
	for _, p := range more {
		if !slices.Contains(list, p) {
			list = append(list, p)
		}
	}
	return list
}

func readComm(f hostfs.FS, pid string) string {
	real, err := f.Host("/proc/" + pid + "/comm")
	if err != nil {
		return ""
	}
	b, err := os.ReadFile(real)
	if err != nil {
		return ""
	}
	return report.Printable(strings.TrimSpace(string(b)))
}

var (
	ssIno  = regexp.MustCompile(`\bino:(\d+)`)
	ssUser = regexp.MustCompile(`users:\(\("((?:[^"\\]|\\.)*)"`)
	ssPID  = regexp.MustCompile(`\bpid=(\d+)`)
)

// NameFromSS fills Process and PIDs from the output of `ss -Hltunpe` that
// the wrapper saved on the host.
func NameFromSS(out string, socks []Socket) {
	names := map[uint64]string{}
	pids := map[uint64][]int{}
	for _, line := range strings.Split(out, "\n") {
		mi := ssIno.FindStringSubmatch(line)
		mu := ssUser.FindStringSubmatch(line)
		if mi == nil || mu == nil {
			continue
		}
		ino, _ := strconv.ParseUint(mi[1], 10, 64)
		if ino == 0 {
			continue
		}
		names[ino] = report.Printable(mu[1])
		users := line[strings.Index(line, "users:("):]
		for _, m := range ssPID.FindAllStringSubmatch(users, -1) {
			if pid, err := strconv.Atoi(m[1]); err == nil {
				pids[ino] = addPIDs(pids[ino], []int{pid})
			}
		}
	}
	for i := range socks {
		if n := names[socks[i].Inode]; n != "" && socks[i].Process == "" {
			socks[i].Process = n
		}
		socks[i].PIDs = addPIDs(socks[i].PIDs, pids[socks[i].Inode])
	}
}

// Class is the address as the report shows it. Wildcard addresses stay as
// they are; a specific address is replaced by its kind, so the report does
// not carry the IP addresses of the server.
func Class(a netip.Addr) string {
	a = a.Unmap()
	v := "ipv4"
	if a.Is6() {
		v = "ipv6"
	}
	switch {
	case a.IsUnspecified():
		return a.String()
	case a.IsLoopback():
		return v + "-loopback"
	case a.IsLinkLocalUnicast():
		return v + "-link-local"
	case a.IsPrivate() || cgnat.Contains(a):
		return v + "-private"
	case a.IsMulticast():
		return v + "-multicast"
	}
	return v + "-public"
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Public tells whether a socket can be reached from the internet: bound to
// the wildcard address or to a public one.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsUnspecified() || Class(a) == "ipv4-public" || Class(a) == "ipv6-public"
}

// Report turns the sockets into report rows: loopback sockets are left out,
// duplicates (one row per address, port and process) merged, sorted.
func Report(socks []Socket) []report.Listener {
	seen := map[string]bool{}
	var out []report.Listener
	for _, s := range socks {
		if s.Addr.Unmap().IsLoopback() {
			continue
		}
		l := report.Listener{Proto: s.Proto, Address: Class(s.Addr), Port: s.Port, Process: report.Clip(s.Process, 100)}
		k := fmt.Sprintf("%s|%s|%d|%s", l.Proto, l.Address, l.Port, l.Process)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].Address < out[j].Address
	})
	return out
}
