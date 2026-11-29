package listen

import (
	"net/netip"
	"strconv"
	"testing"

	"vulnpocalypse-collector/internal/hostfs"
	"vulnpocalypse-collector/internal/testroot"
)

const tcp4 = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0000000000000000 100 0 0 10 0
   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1002 1 0000000000000000 100 0 0 10 0
   2: 357100CB:0035 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1003 1 0000000000000000 100 0 0 10 0
   3: 0100A8C0:0016 0200A8C0:D431 01 00000000:00000000 02:000A7B1B 00000000     0        0 1004 2 0000000000000000 20 4 30 10 -1
`

const tcp6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2001 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000001000000:0277 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2002 1 0000000000000000 100 0 0 10 0
`

const udp4 = `   sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
  100: 00000000:0044 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 3001 2 0000000000000000 0
  101: 0A00000A:A1B2 08080808:0035 01 00000000:00000000 00:00000000 00000000     0        0 3002 2 0000000000000000 0
`

func TestParse(t *testing.T) {
	s, err := Parse("tcp", tcp4)
	if err != nil {
		t.Fatal(err)
	}
	if len(s) != 3 {
		t.Fatalf("want 3 listening sockets, got %d: %+v", len(s), s)
	}
	if s[0].Addr.String() != "0.0.0.0" || s[0].Port != 22 || s[0].Inode != 1001 {
		t.Errorf("first %+v", s[0])
	}
	if s[1].Addr.String() != "127.0.0.1" || s[1].Port != 8080 {
		t.Errorf("second %+v", s[1])
	}
	if s[2].Addr.String() != "203.0.113.53" || s[2].Port != 53 {
		t.Errorf("third %+v", s[2])
	}
	s6, _ := Parse("tcp6", tcp6)
	if len(s6) != 2 || s6[0].Addr.String() != "::" || s6[0].Port != 443 || s6[1].Addr.String() != "::1" {
		t.Errorf("tcp6 %+v", s6)
	}
	u, _ := Parse("udp", udp4)
	if len(u) != 1 || u[0].Port != 68 {
		t.Errorf("udp: only the unconnected socket listens: %+v", u)
	}
}

func TestReportHidesAddresses(t *testing.T) {
	r := testroot.New(t).File("proc/1/net/tcp", tcp4).File("proc/1/net/tcp6", tcp6).File("proc/1/net/udp", udp4)
	socks, err := Read(hostfs.New(r.Dir))
	if err != nil {
		t.Fatal(err)
	}
	NameFromSS(`tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*    users:(("sshd",pid=812,fd=3)) ino:1001 sk:1 <->
tcp   LISTEN 0      4096         203.0.113.53:53 0.0.0.0:*    users:(("named",pid=99,fd=20),("named",pid=99,fd=21)) ino:1003 sk:2 <->`, socks)
	if len(socks[0].PIDs) != 1 || socks[0].PIDs[0] != 812 {
		t.Errorf("pids of sshd %v", socks[0].PIDs)
	}
	for _, s := range socks {
		if s.Port == 53 && (len(s.PIDs) != 1 || s.PIDs[0] != 99) {
			t.Errorf("pids of named %v (one pid with two fds)", s.PIDs)
		}
	}
	rows := Report(socks)
	want := map[string]bool{"tcp|0.0.0.0|22|sshd": true, "tcp|ipv4-public|53|named": true, "tcp6|::|443|": true, "udp|0.0.0.0|68|": true}
	if len(rows) != len(want) {
		t.Fatalf("rows %+v", rows)
	}
	for _, l := range rows {
		k := l.Proto + "|" + l.Address + "|" + strconv.Itoa(l.Port) + "|" + l.Process
		if !want[k] {
			t.Errorf("unexpected row %s", k)
		}
	}
}


func TestClass(t *testing.T) {
	for in, want := range map[string]string{
		"0.0.0.0": "0.0.0.0", "::": "::", "10.1.2.3": "ipv4-private", "172.17.0.1": "ipv4-private",
		"100.64.1.1": "ipv4-private", "192.0.2.10": "ipv4-public", "fe80::1": "ipv6-link-local",
		"fd00::1": "ipv6-private", "2a01:4f9::2": "ipv6-public", "::ffff:192.168.1.1": "ipv4-private",
	} {
		if got := Class(netip.MustParseAddr(in)); got != want {
			t.Errorf("Class(%s) = %s, want %s", in, got, want)
		}
	}
	if Public(netip.MustParseAddr("10.0.0.1")) || !Public(netip.MustParseAddr("::")) {
		t.Error("Public")
	}
}

func TestNameFromProc(t *testing.T) {
	r := testroot.New(t).File("proc/812/comm", "sshd\n").Link("proc/812/fd/3", "socket:[1001]").Link("proc/812/fd/4", "/dev/null")
	socks := []Socket{{Proto: "tcp", Addr: netip.IPv4Unspecified(), Port: 22, Inode: 1001}}
	r.File("proc/813/comm", "sshd\n").Link("proc/813/fd/3", "socket:[1001]")
	NameFromProc(hostfs.New(r.Dir), socks)
	if socks[0].Process != "sshd" {
		t.Errorf("got %q", socks[0].Process)
	}
	if len(socks[0].PIDs) != 2 || socks[0].PIDs[0] != 812 || socks[0].PIDs[1] != 813 {
		t.Errorf("pids %v", socks[0].PIDs)
	}
}
