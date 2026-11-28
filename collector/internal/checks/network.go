package checks

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"vulnpocalypse-collector/internal/listen"
	"vulnpocalypse-collector/internal/report"
)

func init() {
	register("net.public_listeners", func(e *Env) []report.Check {
		if e.Sockets == nil {
			return unknown("the listening sockets could not be read from /proc/net")
		}
		byProc := map[string][]string{}
		seen := map[string]bool{}
		n := 0
		for _, s := range e.Sockets {
			if !listen.Public(s.Addr) {
				continue
			}
			proto := strings.TrimSuffix(s.Proto, "6")
			p := s.Process
			if p == "" {
				p = "unknown process"
			}
			k := fmt.Sprintf("%d/%s", s.Port, proto)
			if seen[p+k] {
				continue
			}
			seen[p+k] = true
			byProc[p] = append(byProc[p], k)
			n++
		}
		if n == 0 {
			return pass("no TCP or UDP socket listens on a public address")
		}
		var parts []string
		for p, ports := range byProc {
			sort.Strings(ports)
			parts = append(parts, p+" "+strings.Join(ports, " "))
		}
		sort.Strings(parts)
		return warn(fmt.Sprintf("%d ports on public addresses: %s", n, joinMax(parts, 440)))
	})

	register("net.firewall", func(e *Env) []report.Check {
		var found []string
		nft, hasNft := e.Input("nft.txt")
		ipt, hasIpt := e.Input("iptables.txt")
		if hasNft {
			if ev := nftInputFilter(nft); ev != "" {
				found = append(found, ev)
			}
		}
		if hasIpt && len(found) == 0 {
			if ev := iptInputFilter(ipt); ev != "" {
				found = append(found, ev)
			}
		}
		if len(found) > 0 {
			return pass(found[0])
		}
		if v, _ := e.FS.ReadString("/etc/ufw/ufw.conf"); strings.Contains(v, "\nENABLED=yes") || strings.HasPrefix(v, "ENABLED=yes") {
			if !hasNft && !hasIpt {
				return pass("ufw is enabled (/etc/ufw/ufw.conf); the loaded rules were not available")
			}
			return fail("ufw is enabled in /etc/ufw/ufw.conf but its rules are not loaded")
		}
		if p := e.Running("firewalld"); p != "" && !hasNft && !hasIpt {
			return pass("firewalld runs; the loaded rules were not available")
		}
		if !hasNft && !hasIpt {
			return unknown("the firewall rules were not available (the wrapper run.sh reads them with nft or iptables-save)")
		}
		return fail("no rule filters incoming traffic: there is no input chain with policy drop or with drop or reject rules")
	})

	register("net.docker_api_tcp", func(e *Env) []report.Check {
		dockerd := e.FS.Exists("/usr/bin/dockerd") || e.FS.Exists("/usr/local/bin/dockerd") || e.FS.Exists("/usr/sbin/dockerd")
		if !dockerd && !e.Docker {
			return skip("Docker is not installed")
		}
		// a TCP socket of dockerd
		for _, s := range e.Sockets {
			if s.Process == "dockerd" && strings.HasPrefix(s.Proto, "tcp") {
				ev := fmt.Sprintf("dockerd listens on %s port %d", listen.Class(s.Addr), s.Port)
				if s.Addr.Unmap().IsLoopback() {
					return warn(ev + " (loopback: every local user and process can control Docker)")
				}
				return fail(ev)
			}
		}
		// the settings, also when the socket list does not name processes
		if b, err := e.FS.ReadFile("/etc/docker/daemon.json"); err == nil {
			var d struct {
				Hosts []string `json:"hosts"`
			}
			if json.Unmarshal(b, &d) == nil {
				for _, h := range d.Hosts {
					if strings.HasPrefix(h, "tcp://") {
						return tcpHostResult(h, "/etc/docker/daemon.json")
					}
				}
			}
		}
		// /etc/conf.d/docker: DOCKER_OPTS of the OpenRC service (Alpine)
		files := []string{"/etc/default/docker", "/etc/sysconfig/docker", "/etc/conf.d/docker", "/etc/systemd/system/docker.service", "/usr/lib/systemd/system/docker.service", "/lib/systemd/system/docker.service"}
		dropins, _ := e.FS.Glob("/etc/systemd/system/docker.service.d/*.conf")
		files = append(files, dropins...)
		for _, f := range files {
			b, err := e.FS.ReadFile(f)
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(b), "\n") {
				t := strings.TrimSpace(line)
				if strings.HasPrefix(t, "#") {
					continue
				}
				if m := dockerTCP.FindStringSubmatch(t); m != nil {
					return tcpHostResult(m[1], f)
				}
			}
		}
		// a TCP port in the socket unit: systemd listens and hands the socket
		// to dockerd (-H fd://), so ss names systemd as the process
		sockets := []string{"/etc/systemd/system/docker.socket", "/etc/systemd/system/docker-tcp.socket"}
		more, _ := e.FS.Glob("/etc/systemd/system/docker.socket.d/*.conf")
		sockets = append(sockets, more...)
		for _, f := range sockets {
			b, err := e.FS.ReadFile(f)
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(b), "\n") {
				k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
				v = strings.TrimSpace(v)
				if !ok || strings.TrimSpace(k) != "ListenStream" || v == "" || strings.HasPrefix(v, "/") || strings.HasPrefix(v, "@") {
					continue
				}
				if !strings.Contains(v, ":") {
					v = ":" + v // a port alone: every address
				}
				return tcpHostResult("tcp://"+v, f)
			}
		}
		return pass("dockerd does not listen on TCP (sockets, daemon.json, service files)")
	})
}

var dockerTCP = regexp.MustCompile(`(?:-H|--host)[= ]+(tcp://[^\s"']*)`)

// tcpHostResult judges a tcp:// address of dockerd. The evidence names the
// kind of address (as for listening sockets) and the port, not the address.
func tcpHostResult(h, where string) []report.Check {
	hostPort := strings.TrimPrefix(h, "tcp://")
	hostPort, _, _ = strings.Cut(hostPort, "/")
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		host, port = hostPort, "2375"
	}
	kind := "a host name"
	switch a, err := netip.ParseAddr(host); {
	case host == "":
		kind = "0.0.0.0"
	case err == nil:
		kind = listen.Class(a)
	case strings.EqualFold(host, "localhost"):
		kind = "ipv4-loopback"
	}
	ev := fmt.Sprintf("dockerd is set to listen on tcp %s port %s (%s)", kind, report.Clip(port, 10), where)
	if strings.HasSuffix(kind, "-loopback") {
		return warn(ev + " (loopback: every local user and process can control Docker)")
	}
	return fail(ev)
}

// invalidOnly tells whether a rule drops packets of the conntrack state
// INVALID only. Such a rule is part of most rulesets (ufw with "default allow
// incoming" too) and does not filter incoming connections.
func invalidOnly(rule string) bool {
	return strings.Contains(rule, "ct state invalid") || strings.Contains(rule, "--ctstate INVALID") || strings.Contains(rule, "--state INVALID")
}

// skipChains are chains of ban tools: they block single addresses and do not
// make a firewall.
func skipChain(name string) bool {
	n := strings.ToLower(name)
	return strings.HasPrefix(n, "f2b-") || strings.Contains(n, "fail2ban") || strings.Contains(n, "crowdsec")
}

// nftInputFilter reads `nft list ruleset` and returns a line describing the
// input filter, or "" when no chain filters incoming traffic.
func nftInputFilter(out string) string {
	type chain struct {
		input, policyDrop, drop bool
		rules                   int
		jumps                   []string
	}
	chains := map[string]*chain{}
	var cur *chain
	var table string
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "table "):
			// firewalld: "table inet firewalld { # progname firewalld"
			name, _, _ := strings.Cut(strings.TrimPrefix(line, "table "), "{")
			table = strings.TrimSpace(name)
			cur = nil
		case strings.HasPrefix(line, "chain "):
			name, _, _ := strings.Cut(strings.TrimPrefix(line, "chain "), "{")
			name = strings.TrimSpace(name)
			cur = &chain{}
			chains[table+"/"+name] = cur
		case cur == nil || line == "" || line == "}" || strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "type filter hook input"):
			cur.input = true
			if strings.Contains(line, "policy drop") {
				cur.policyDrop, cur.drop = true, true
			}
		case strings.HasPrefix(line, "type "):
		default:
			cur.rules++
			f := strings.Fields(line)
			for i, w := range f {
				if (w == "jump" || w == "goto") && i+1 < len(f) {
					cur.jumps = append(cur.jumps, table+"/"+strings.TrimSuffix(f[i+1], ";"))
				}
				if (w == "drop" || w == "reject") && !invalidOnly(line) {
					cur.drop = true
				}
			}
		}
	}
	var desc []string
	for name, c := range chains {
		if !c.input {
			continue
		}
		// follow jumps from the input chain
		seen := map[string]bool{name: true}
		queue := []string{name}
		rules, drop := 0, false
		for len(queue) > 0 {
			n := queue[0]
			queue = queue[1:]
			ch := chains[n]
			if ch == nil {
				continue
			}
			rules += ch.rules
			drop = drop || ch.drop
			for _, j := range ch.jumps {
				if !seen[j] && !skipChain(j[strings.Index(j, "/")+1:]) {
					seen[j] = true
					queue = append(queue, j)
				}
			}
		}
		if drop {
			policy := "accept"
			if c.policyDrop {
				policy = "drop"
			}
			desc = append(desc, fmt.Sprintf("nftables input chain %s: policy %s, %d rules", name, policy, rules))
		}
	}
	sort.Strings(desc)
	if len(desc) == 0 {
		return ""
	}
	return desc[0]
}

// iptInputFilter reads `iptables-save` and returns a line describing the
// INPUT filter, or "".
func iptInputFilter(out string) string {
	policy := map[string]string{}
	rules := map[string][]string{}
	inFilter := false
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "*"):
			inFilter = line == "*filter"
		case !inFilter:
		case strings.HasPrefix(line, ":"):
			f := strings.Fields(line[1:])
			if len(f) >= 2 {
				policy[f[0]] = f[1]
			}
		case strings.HasPrefix(line, "-A "):
			f := strings.Fields(line)
			if len(f) >= 2 {
				rules[f[1]] = append(rules[f[1]], line)
			}
		}
	}
	if _, ok := policy["INPUT"]; !ok {
		return ""
	}
	seen := map[string]bool{"INPUT": true}
	queue := []string{"INPUT"}
	n, drop := 0, policy["INPUT"] == "DROP"
	for len(queue) > 0 {
		c := queue[0]
		queue = queue[1:]
		for _, r := range rules[c] {
			n++
			f := strings.Fields(r)
			for i, w := range f {
				if (w == "-j" || w == "-g") && i+1 < len(f) {
					t := f[i+1]
					if (t == "DROP" || t == "REJECT") && !invalidOnly(r) {
						drop = true
					} else if _, isChain := policy[t]; isChain && !seen[t] && !skipChain(t) {
						seen[t] = true
						queue = append(queue, t)
					}
				}
			}
		}
	}
	if !drop {
		return ""
	}
	return fmt.Sprintf("iptables INPUT: policy %s, %d rules", strings.ToLower(policy["INPUT"]), n)
}
