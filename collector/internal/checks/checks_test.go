package checks

import (
	"bytes"
	"encoding/json"
	"net/netip"
	"os"
	"sort"
	"strings"
	"testing"

	"vulnpocalypse-collector/internal/dockerinfo"
	"vulnpocalypse-collector/internal/hostfs"
	"vulnpocalypse-collector/internal/listen"
	"vulnpocalypse-collector/internal/report"
	"vulnpocalypse-collector/internal/testroot"
)

// env builds an Env on a host root and an input directory.
func env(t *testing.T, host, in *testroot.Root, pm string) *Env {
	e := &Env{FS: hostfs.New(host.Dir), Host: report.Host{PackageManager: pm}}
	if in != nil {
		e.In = hostfs.New(in.Dir)
	}
	return e
}

func runOne(t *testing.T, e *Env, id string) []report.Check {
	t.Helper()
	f := registry[id]
	if f == nil {
		t.Fatalf("check %s is not registered", id)
	}
	return f(e)
}

// expect runs a check and compares the status and a part of the evidence.
func expect(t *testing.T, e *Env, id, status, evidence string) {
	t.Helper()
	res := runOne(t, e, id)
	if len(res) != 1 {
		t.Fatalf("%s: want one result, got %+v", id, res)
	}
	if res[0].Status != status || !strings.Contains(res[0].Evidence, evidence) {
		t.Errorf("%s: got %s %q, want %s with %q", id, res[0].Status, res[0].Evidence, status, evidence)
	}
}

func TestCatalogInSync(t *testing.T) {
	a, err := os.ReadFile("../../../schema/checks.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, catalogJSON) {
		t.Fatal("collector/internal/checks/checks.json differs from schema/checks.json: copy it")
	}
	var agentIDs []string
	for _, c := range Catalog() {
		if c.Source == "collector" {
			agentIDs = append(agentIDs, c.ID)
		}
	}
	sort.Strings(agentIDs)
	if got := IDs(); strings.Join(got, " ") != strings.Join(agentIDs, " ") {
		t.Errorf("registered checks differ from the collector checks of the catalog:\n got %v\nwant %v", got, agentIDs)
	}
}

// --- ssh

const debianSSHD = `Include /etc/ssh/sshd_config.d/*.conf
#PermitRootLogin prohibit-password
KbdInteractiveAuthentication no
UsePAM yes
X11Forwarding yes
PrintMotd no
Subsystem sftp /usr/lib/openssh/sftp-server
Match User backup
	PasswordAuthentication yes
Match all
MaxAuthTries 3
`

func TestSSHFromFiles(t *testing.T) {
	r := testroot.New(t).File("etc/ssh/sshd_config", debianSSHD).
		File("etc/ssh/sshd_config.d/50-cloud-init.conf", "PasswordAuthentication yes\n").
		File("etc/ssh/sshd_config.d/60-local.conf", "PasswordAuthentication no\nPermitRootLogin yes\n")
	e := env(t, r, nil, "apt")
	// the first value wins: 50-cloud-init.conf comes before 60-local.conf
	expect(t, e, "ssh.password_auth", "fail", "PasswordAuthentication yes (/etc/ssh/sshd_config.d/50-cloud-init.conf:1)")
	expect(t, e, "ssh.root_login", "fail", "PermitRootLogin yes (/etc/ssh/sshd_config.d/60-local.conf:2), and passwords are accepted")
	expect(t, e, "ssh.x11_forwarding", "warn", "X11Forwarding yes (/etc/ssh/sshd_config:5)")
	expect(t, e, "ssh.max_auth_tries", "pass", "MaxAuthTries 3 (/etc/ssh/sshd_config:11)")
	expect(t, e, "ssh.empty_passwords", "pass", "PermitEmptyPasswords no (OpenSSH default)")
	expect(t, e, "ssh.weak_algorithms", "pass", "not set")
}

func TestSSHMatchBlock(t *testing.T) {
	r := testroot.New(t).File("etc/ssh/sshd_config", "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"+
		"Match Address 10.0.0.0/8\n  PasswordAuthentication yes\n  PermitRootLogin yes\n")
	e := env(t, r, nil, "apt")
	expect(t, e, "ssh.password_auth", "warn", `passwordauthentication yes in the block "Match Address …" (/etc/ssh/sshd_config:4)`)
	expect(t, e, "ssh.root_login", "warn", "Match Address")
	expect(t, e, "auth.bruteforce_protection", "skip", "SSH does not accept passwords")
}

func TestSSHFromSSHDT(t *testing.T) {
	r := testroot.New(t).File("etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n").
		File("etc/ssh/sshd_config.d/hardening.conf", "PasswordAuthentication no\nCiphers aes256-cbc,aes128-gcm@openssh.com\n")
	in := testroot.New(t).File("sshd-t.txt", `port 22
permitrootlogin without-password
passwordauthentication no
kbdinteractiveauthentication no
usepam yes
permitemptypasswords no
x11forwarding no
maxauthtries 10
authenticationmethods any
ciphers aes256-cbc,aes128-gcm@openssh.com
macs hmac-sha2-256-etm@openssh.com,hmac-md5
kexalgorithms curve25519-sha256,diffie-hellman-group1-sha1
`)
	e := env(t, r, in, "apt")
	expect(t, e, "ssh.password_auth", "pass", "PasswordAuthentication no (sshd -T; set in /etc/ssh/sshd_config.d/hardening.conf:1)")
	expect(t, e, "ssh.root_login", "pass", "PermitRootLogin without-password (sshd -T)")
	expect(t, e, "ssh.max_auth_tries", "warn", "MaxAuthTries 10 (sshd -T)")
	expect(t, e, "ssh.weak_algorithms", "fail", "aes256-cbc, hmac-md5, diffie-hellman-group1-sha1 (sshd -T)")
	expect(t, e, "ssh.x11_forwarding", "pass", "X11Forwarding no")
}

func TestSSHDefaults(t *testing.T) {
	// a default OpenSSH 9/10 list must not be flagged as weak
	in := testroot.New(t).File("sshd-t.txt", "ciphers chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com\n"+
		"macs umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1\n"+
		"kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group14-sha256\n"+
		"passwordauthentication yes\nkbdinteractiveauthentication no\npermitrootlogin yes\n")
	r := testroot.New(t).File("usr/sbin/sshd", "")
	e := env(t, r, in, "apt")
	expect(t, e, "ssh.weak_algorithms", "pass", "do not include weak")
	expect(t, e, "ssh.root_login", "fail", "PermitRootLogin yes (sshd -T), and passwords are accepted")
}

func TestSSHNotInstalled(t *testing.T) {
	e := env(t, testroot.New(t), nil, "apt")
	for _, id := range []string{"ssh.root_login", "ssh.password_auth", "ssh.empty_passwords", "ssh.weak_algorithms", "ssh.x11_forwarding", "ssh.max_auth_tries"} {
		expect(t, e, id, "skip", "not installed")
	}
}

func TestSSHKbdInteractiveWithPAM(t *testing.T) {
	r := testroot.New(t).File("etc/ssh/sshd_config", "PasswordAuthentication no\nChallengeResponseAuthentication yes\nUsePAM yes\n")
	expect(t, env(t, r, nil, "apt"), "ssh.password_auth", "fail", "KbdInteractiveAuthentication yes (/etc/ssh/sshd_config:2) with UsePAM yes")
	r2 := testroot.New(t).File("etc/ssh/sshd_config", "PasswordAuthentication yes\nAuthenticationMethods publickey\n")
	expect(t, env(t, r2, nil, "apt"), "ssh.password_auth", "pass", "AuthenticationMethods publickey")
}

// --- updates

const dpkgStatus = `Package: openssh-server
Status: install ok installed
Version: 1:9.2p1-2+deb12u3

Package: unattended-upgrades
Status: install ok installed
Version: 2.9.1+nmu3

`

func TestAutoSecurityApt(t *testing.T) {
	r := testroot.New(t).File("var/lib/dpkg/status", dpkgStatus).
		File("etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n")
	expect(t, env(t, r, nil, "apt"), "updates.auto_security", "pass", `"1" (/etc/apt/apt.conf.d/20auto-upgrades:2)`)
	r.File("etc/apt/apt.conf.d/99local", "// later files win\nAPT::Periodic::Unattended-Upgrade \"0\";\n")
	expect(t, env(t, r, nil, "apt"), "updates.auto_security", "fail", `"0" (/etc/apt/apt.conf.d/99local:2)`)
	r2 := testroot.New(t).File("var/lib/dpkg/status", "Package: unattended-upgrades\nStatus: deinstall ok config-files\n\n")
	expect(t, env(t, r2, nil, "apt"), "updates.auto_security", "fail", "not installed")
	r3 := testroot.New(t).File("var/lib/dpkg/status", dpkgStatus).
		File("etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Unattended-Upgrade \"1\";\n").
		Link("etc/systemd/system/apt-daily-upgrade.timer", "/dev/null")
	expect(t, env(t, r3, nil, "apt"), "updates.auto_security", "fail", "masked")
	// unattended-upgrades does not run apt update: without fresh lists it
	// installs nothing new
	r4 := testroot.New(t).File("var/lib/dpkg/status", dpkgStatus).
		File("etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Unattended-Upgrade \"1\";\n")
	expect(t, env(t, r4, nil, "apt"), "updates.auto_security", "fail", "Update-Package-Lists is not set")
	r4.File("etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Update-Package-Lists \"0\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n")
	expect(t, env(t, r4, nil, "apt"), "updates.auto_security", "fail", `Update-Package-Lists "0" (/etc/apt/apt.conf.d/20auto-upgrades:1)`)
	r5 := testroot.New(t).File("var/lib/dpkg/status", dpkgStatus).
		File("etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n").
		File("proc/1/comm", "systemd\n").
		Link("etc/systemd/system/timers.target.wants/apt-daily-upgrade.timer", "/usr/lib/systemd/system/apt-daily-upgrade.timer")
	expect(t, env(t, r5, nil, "apt"), "updates.auto_security", "fail", "apt-daily.timer is not enabled")
	r5.Link("etc/systemd/system/timers.target.wants/apt-daily.timer", "/usr/lib/systemd/system/apt-daily.timer")
	expect(t, env(t, r5, nil, "apt"), "updates.auto_security", "pass", `"1" (/etc/apt/apt.conf.d/20auto-upgrades:2)`)
	r5.Link("etc/systemd/system/apt-daily.timer", "/dev/null")
	expect(t, env(t, r5, nil, "apt"), "updates.auto_security", "fail", "apt-daily.timer is masked")
}

func TestAutoSecurityDnf(t *testing.T) {
	r := testroot.New(t).Link("etc/systemd/system/timers.target.wants/dnf-automatic.timer", "/usr/lib/systemd/system/dnf-automatic.timer").
		File("etc/dnf/automatic.conf", "[commands]\nupgrade_type = default\napply_updates = no\n")
	expect(t, env(t, r, nil, "dnf"), "updates.auto_security", "fail", "apply_updates = no")
	r.File("etc/dnf/automatic.conf", "[commands]\napply_updates = yes\n")
	expect(t, env(t, r, nil, "dnf"), "updates.auto_security", "pass", "apply_updates = yes")
	r2 := testroot.New(t).Link("etc/systemd/system/timers.target.wants/dnf-automatic-install.timer", "/usr/lib/systemd/system/dnf-automatic-install.timer")
	expect(t, env(t, r2, nil, "dnf"), "updates.auto_security", "pass", "dnf-automatic-install.timer is enabled")
	expect(t, env(t, testroot.New(t), nil, "dnf"), "updates.auto_security", "fail", "not enabled")
}

func TestAutoSecurityApk(t *testing.T) {
	r := testroot.New(t).Mode("etc/periodic/daily/apk-upgrade", "#!/bin/sh\napk upgrade --no-cache -q\n", 0o755).File("proc/1/comm", "crond\n")
	expect(t, env(t, r, nil, "apk"), "updates.auto_security", "pass", "/etc/periodic/daily/apk-upgrade")
	expect(t, env(t, testroot.New(t).File("etc/crontabs/root", "# min hour\n0 2 * * * run-parts /etc/periodic/daily\n"), nil, "apk"),
		"updates.auto_security", "fail", "no cron job runs apk upgrade")
}

func TestPendingApt(t *testing.T) {
	in := testroot.New(t).File("apt-upgrade.txt", `NOTE: This is only a simulation!
Reading package lists...
Inst libssl3t64 [3.5.1-1] (3.5.4-1~deb13u1 Debian-Security:13/stable-security [amd64])
Inst openssl [3.5.1-1] (3.5.4-1~deb13u1 Debian-Security:13/stable-security [amd64])
Inst tzdata [2025b-4] (2025b-4+deb13u1 Debian:13.2/stable [all])
Conf libssl3t64 (3.5.4-1~deb13u1 Debian-Security:13/stable-security [amd64])
`)
	res := runOne(t, env(t, testroot.New(t), in, "apt"), "updates.pending")
	if res[0].Status != "fail" || res[0].Evidence != "3 updates waiting, 2 of them security updates: libssl3t64, openssl" {
		t.Errorf("got %+v", res[0])
	}
	if res[0].Details["pending"] != 3 || res[0].Details["security"] != 2 {
		t.Errorf("details %v", res[0].Details)
	}
	in2 := testroot.New(t).File("apt-upgrade.txt", "Reading package lists...\nInst tzdata [2025b-4] (2025b-4+deb13u1 Debian:13.2/stable [all])\n")
	expect(t, env(t, testroot.New(t), in2, "apt"), "updates.pending", "warn", "1 updates waiting: tzdata")
	in3 := testroot.New(t).File("apt-upgrade.txt", "Reading package lists...\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
	expect(t, env(t, testroot.New(t), in3, "apt"), "updates.pending", "pass", "no updates waiting (apt-get -s dist-upgrade)")
	expect(t, env(t, testroot.New(t), testroot.New(t), "apt"), "updates.pending", "unknown", "missing")
}

func TestPendingDnfApk(t *testing.T) {
	in := testroot.New(t).File("dnf-check-update.txt", `
openssl.x86_64                1:3.2.2-6.el9_5.1          baseos
openssl-libs.x86_64           1:3.2.2-6.el9_5.1          baseos
tzdata.noarch                 2025b-1.el9                appstream
Obsoleting Packages
grub2-tools.x86_64            1:2.06-92.el9              baseos
    grub2-tools.x86_64        1:2.06-80.el9              @baseos
`).File("dnf-security.txt", `RLSA-2025:1234 Important/Sec.  openssl-1:3.2.2-6.el9_5.1.x86_64
RLSA-2025:1234 Important/Sec.  openssl-libs-1:3.2.2-6.el9_5.1.x86_64
`)
	expect(t, env(t, testroot.New(t), in, "dnf"), "updates.pending", "fail", "3 updates waiting, 2 of them security updates: openssl, openssl-libs")
	in2 := testroot.New(t).File("apk-version.txt", "Installed:                                Available:\nbusybox-1.37.0-r29                      < 1.37.0-r30\nlibcrypto3-3.5.1-r0                     < 3.5.4-r0\n")
	expect(t, env(t, testroot.New(t), in2, "apk"), "updates.pending", "warn", "2 updates waiting: busybox, libcrypto3")
}

func TestRebootRequired(t *testing.T) {
	e := env(t, testroot.New(t), nil, "apt")
	e.Host.Kernel = report.Kernel{Running: "6.1.0-25-amd64", InstalledLatest: "6.1.0-28-amd64", RebootRequired: true, RebootReason: "kernel 6.1.0-28-amd64 is installed, 6.1.0-25-amd64 is running"}
	expect(t, e, "host.reboot_required", "fail", "6.1.0-28-amd64 is installed")
	e.Host.Kernel = report.Kernel{Running: "6.1.0-28-amd64", InstalledLatest: "6.1.0-28-amd64"}
	expect(t, e, "host.reboot_required", "pass", "newest installed")
}

// --- network

func sock(proto, addr string, port int, proc string) listen.Socket {
	return listen.Socket{Proto: proto, Addr: netip.MustParseAddr(addr), Port: port, Process: proc}
}

func TestPublicListeners(t *testing.T) {
	e := env(t, testroot.New(t), nil, "apt")
	e.Sockets = []listen.Socket{sock("tcp", "0.0.0.0", 22, "sshd"), sock("tcp6", "::", 22, "sshd"), sock("tcp", "127.0.0.1", 5432, "postgres"),
		sock("tcp", "10.0.0.5", 9100, "node_exporter"), sock("udp", "0.0.0.0", 443, "caddy"), sock("tcp", "0.0.0.0", 443, "caddy")}
	expect(t, e, "net.public_listeners", "warn", "3 ports on public addresses: caddy 443/tcp 443/udp, sshd 22/tcp")
	e.Sockets = []listen.Socket{sock("tcp", "127.0.0.1", 5432, "postgres")}
	expect(t, e, "net.public_listeners", "pass", "no TCP or UDP socket")
}

const nftUfw = `table ip filter {
	chain ufw-user-input {
		tcp dport 22 counter packets 1 bytes 60 accept
	}
	chain ufw-skip-to-policy-input {
		counter packets 0 bytes 0 drop
	}
	chain INPUT {
		type filter hook input priority filter; policy drop;
		counter packets 9 bytes 99 jump ufw-before-logging-input
		counter packets 9 bytes 99 jump ufw-user-input
	}
	chain FORWARD {
		type filter hook forward priority filter; policy drop;
	}
	chain DOCKER-USER {
		counter return
	}
}
`

const nftOpen = `table ip filter {
	chain INPUT {
		type filter hook input priority filter; policy accept;
		counter jump f2b-sshd
	}
	chain f2b-sshd {
		ip saddr 192.0.2.4 reject
	}
	chain DOCKER {
		ip daddr 172.17.0.2 tcp dport 80 accept
		drop
	}
	chain FORWARD {
		type filter hook forward priority filter; policy drop;
		jump DOCKER
	}
}
`

func TestFirewall(t *testing.T) {
	in := testroot.New(t).File("nft.txt", nftUfw)
	expect(t, env(t, testroot.New(t), in, "apt"), "net.firewall", "pass", "nftables input chain ip filter/INPUT: policy drop, 3 rules")
	in2 := testroot.New(t).File("nft.txt", nftOpen).File("iptables.txt", "*filter\n:INPUT ACCEPT [0:0]\n:FORWARD DROP [0:0]\n-A FORWARD -j DOCKER\nCOMMIT\n")
	expect(t, env(t, testroot.New(t), in2, "apt"), "net.firewall", "fail", "no rule filters incoming traffic")
	in3 := testroot.New(t).File("iptables.txt", "*filter\n:INPUT ACCEPT [0:0]\n:my-in - [0:0]\n-A INPUT -j my-in\n-A my-in -p tcp --dport 22 -j ACCEPT\n-A my-in -j REJECT\nCOMMIT\n")
	expect(t, env(t, testroot.New(t), in3, "apt"), "net.firewall", "pass", "iptables INPUT: policy accept, 3 rules")
	// firewalld 1.3 (Rocky Linux 9.9) writes a comment after the table name
	fwd := "table inet firewalld { # progname firewalld\n\tflags owner,persist\n\n\tchain filter_INPUT {\n" +
		"\t\ttype filter hook input priority filter + 10; policy accept;\n\t\tct state { established, related } accept\n" +
		"\t\tjump filter_INPUT_ZONES\n\t\treject with icmpx admin-prohibited\n\t}\n\n\tchain filter_INPUT_ZONES {\n\t\tgoto filter_IN_public\n\t}\n" +
		"\n\tchain filter_IN_public {\n\t\ttcp dport 22 accept\n\t}\n}\n"
	expect(t, env(t, testroot.New(t), testroot.New(t).File("nft.txt", fwd), "dnf"), "net.firewall", "pass",
		"nftables input chain inet firewalld/filter_INPUT: policy accept, 5 rules")
	host := testroot.New(t).File("etc/ufw/ufw.conf", "# comment\nENABLED=yes\nLOGLEVEL=low\n")
	expect(t, env(t, host, testroot.New(t), "apt"), "net.firewall", "pass", "ufw is enabled")
	expect(t, env(t, testroot.New(t), testroot.New(t), "apt"), "net.firewall", "unknown", "not available")
}

func TestDockerAPITCP(t *testing.T) {
	e := env(t, testroot.New(t), nil, "apt")
	expect(t, e, "net.docker_api_tcp", "skip", "not installed")
	r := testroot.New(t).File("usr/bin/dockerd", "").File("etc/docker/daemon.json", `{"hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2375"]}`)
	expect(t, env(t, r, nil, "apt"), "net.docker_api_tcp", "fail", "dockerd is set to listen on tcp 0.0.0.0 port 2375 (/etc/docker/daemon.json)")
	r2 := testroot.New(t).File("usr/bin/dockerd", "").
		File("etc/systemd/system/docker.service.d/override.conf", "[Service]\nExecStart=\nExecStart=/usr/bin/dockerd -H fd:// -H tcp://127.0.0.1:2375\n")
	expect(t, env(t, r2, nil, "apt"), "net.docker_api_tcp", "warn", "loopback")
	e3 := env(t, testroot.New(t).File("usr/bin/dockerd", "").File("usr/lib/systemd/system/docker.service", "ExecStart=/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock\n"), nil, "apt")
	e3.Sockets = []listen.Socket{sock("tcp6", "::", 2376, "dockerd")}
	expect(t, e3, "net.docker_api_tcp", "fail", "dockerd listens on :: port 2376")
	e3.Sockets = nil
	expect(t, e3, "net.docker_api_tcp", "pass", "does not listen on TCP")
	// Alpine: DOCKER_OPTS of the OpenRC service
	r4 := testroot.New(t).File("usr/bin/dockerd", "").File("etc/conf.d/docker", "# options\nDOCKER_OPTS=\"-H unix:///var/run/docker.sock -H tcp://0.0.0.0:2375\"\n")
	expect(t, env(t, r4, nil, "apk"), "net.docker_api_tcp", "fail", "tcp 0.0.0.0 port 2375 (/etc/conf.d/docker)")
	// a TCP port in the socket unit (systemd holds the socket); paths are the Unix socket
	r5 := testroot.New(t).File("usr/bin/dockerd", "").
		File("etc/systemd/system/docker.socket.d/tcp.conf", "[Socket]\nListenStream=/run/docker.sock\nListenStream=2375\n")
	expect(t, env(t, r5, nil, "apt"), "net.docker_api_tcp", "fail", "tcp 0.0.0.0 port 2375 (/etc/systemd/system/docker.socket.d/tcp.conf)")
	r6 := testroot.New(t).File("usr/bin/dockerd", "").
		File("etc/systemd/system/docker-tcp.socket", "[Socket]\nListenStream=127.0.0.1:2375\nService=docker.service\n")
	expect(t, env(t, r6, nil, "apt"), "net.docker_api_tcp", "warn", "ipv4-loopback port 2375")
	r7 := testroot.New(t).File("usr/bin/dockerd", "").File("etc/systemd/system/docker.socket", "[Socket]\nListenStream=/run/docker.sock\nSocketMode=0660\n")
	expect(t, env(t, r7, nil, "apt"), "net.docker_api_tcp", "pass", "does not listen on TCP")
}

// --- docker

func dockerEnv(t *testing.T) *Env {
	b, err := os.ReadFile("../../testdata/containers.json")
	if err != nil {
		t.Fatal(err)
	}
	cs, err := dockerinfo.ParseContainers(b)
	if err != nil {
		t.Fatal(err)
	}
	e := env(t, testroot.New(t), nil, "apt")
	e.Docker, e.Containers = true, cs
	return e
}

func results(res []report.Check) string {
	var s []string
	for _, r := range res {
		s = append(s, r.Status+" "+r.Subject+": "+r.Evidence)
	}
	return strings.Join(s, "\n")
}

func TestDockerChecks(t *testing.T) {
	e := dockerEnv(t)
	for id, want := range map[string]string{
		"docker.public_ports":    "warn web: 0.0.0.0:80->80/tcp, [::]:80->80/tcp",
		"docker.privileged":      "fail tool: HostConfig.Privileged is true",
		"docker.socket_mount":    "warn exporter: / of the host is mounted, and the Docker socket is inside it (a read-only mount does not stop a connection); the container runs as nobody\nfail portainer: /var/run/docker.sock is mounted",
		"docker.host_network":    "warn exporter: NetworkMode is host",
		"docker.host_pid":        "fail exporter: PidMode is host\nfail tool: PidMode is host",
		"docker.dangerous_caps":  "fail tool: CapAdd: SYS_ADMIN",
		"docker.root_user":       "warn portainer: Config.User is empty and the main process runs as root\nwarn tool: Config.User is 0:0 and the main process runs as root\nwarn web: Config.User is empty and the main process runs as root",
	} {
		if got := results(runOne(t, e, id)); got != want {
			t.Errorf("%s:\n got %s\nwant %s", id, got, want)
		}
	}
	// the main process of web switched to uid 101 (as the postgres and redis images do)
	r := testroot.New(t).File("proc/4242/status", "Name:\tnginx\nUid:\t101\t101\t101\t101\nGid:\t101\t101\t101\t101\n")
	e.FS = hostfs.New(r.Dir)
	for i := range e.Containers {
		if e.Containers[i].Name == "web" {
			e.Containers[i].State.Pid = 4242
		}
	}
	if got := results(runOne(t, e, "docker.root_user")); strings.Contains(got, "web") {
		t.Errorf("web runs as uid 101: %s", got)
	}
	e.DockerSecurity = []string{"name=userns"}
	expect(t, e, "docker.root_user", "pass", "user namespace remapping")
	// --userns=host leaves a container out of the remapping
	for i := range e.Containers {
		if e.Containers[i].Name == "tool" {
			e.Containers[i].HostConfig.UsernsMode = "host"
		}
	}
	if got := results(runOne(t, e, "docker.root_user")); got != "warn tool: Config.User is 0:0 and the main process runs as root (UsernsMode is host, so the daemon does not remap it)" {
		t.Errorf("userns-remap with --userns=host: %s", got)
	}
	// rootless: --userns=host is still an unprivileged user of the host
	e.DockerSecurity = []string{"name=seccomp,profile=builtin", "name=rootless"}
	expect(t, e, "docker.root_user", "pass", "rootless")
	e.Containers = nil
	expect(t, e, "docker.privileged", "pass", "no container runs")
	e.Docker = false
	expect(t, e, "docker.privileged", "skip", "Docker is not installed")
}

// --- users and files

func TestUsers(t *testing.T) {
	r := testroot.New(t).File("etc/passwd", "root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\nbob:x:1000:1000::/home/bob:/bin/bash\n").
		Mode("etc/shadow", "root:$y$j9T$abc$def:19000:0:99999:7:::\nbob::19000:0:99999:7:::\ndaemon:*:19000:0:99999:7:::\nlocked:!:19000::::::\n", 0o640)
	e := env(t, r, nil, "apt")
	expect(t, e, "users.uid0", "fail", "UID 0 in /etc/passwd: toor")
	res := runOne(t, e, "users.empty_password")
	if res[0].Status != "fail" || res[0].Evidence != "empty password in /etc/shadow: bob" {
		t.Errorf("got %+v", res[0])
	}
	if b, _ := json.Marshal(res); strings.Contains(string(b), "$y$") {
		t.Error("a password hash leaked into the result")
	}
	r2 := testroot.New(t).File("etc/passwd", "root:x:0:0:root:/root:/bin/bash\n").File("etc/shadow", "root:*:19000:0:99999:7:::\n")
	expect(t, env(t, r2, nil, "apt"), "users.uid0", "pass", "only root")
	expect(t, env(t, r2, nil, "apt"), "users.empty_password", "pass", "has a password or is locked")
	expect(t, env(t, testroot.New(t), nil, "apt"), "users.empty_password", "unknown", "does not exist")
}

func TestSudoNopasswd(t *testing.T) {
	r := testroot.New(t).Mode("etc/sudoers", "Defaults env_reset\n# %wheel ALL=(ALL) NOPASSWD: ALL\nroot ALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n", 0o440).
		Mode("etc/sudoers.d/90-cloud-init-users", "# Created by cloud-init\ndebian ALL=(ALL) NOPASSWD:ALL\n", 0o440).
		Mode("etc/sudoers.d/README", "", 0o440).
		Mode("etc/sudoers.d/old.bak", "x ALL=(ALL) NOPASSWD:ALL\n", 0o440)
	expect(t, env(t, r, nil, "apt"), "users.sudo_nopasswd", "warn", "debian: NOPASSWD for all commands (/etc/sudoers.d/90-cloud-init-users:2)")
	r.Mode("etc/sudoers.d/90-cloud-init-users", "debian ALL=(ALL) ALL\n", 0o440)
	expect(t, env(t, r, nil, "apt"), "users.sudo_nopasswd", "pass", "no NOPASSWD")
	expect(t, env(t, testroot.New(t), nil, "apt"), "users.sudo_nopasswd", "skip", "not installed")
}

func TestSensitivePerms(t *testing.T) {
	r := testroot.New(t).File("etc/group", "root:x:0:\nshadow:x:42:\nssh_keys:x:997:\nusers:x:100:\n").
		Mode("etc/shadow", "", 0o640).Chown("etc/shadow", 0, 42).
		Mode("etc/passwd", "", 0o644).
		Mode("etc/sudoers", "", 0o440).
		Mode("etc/ssh/sshd_config", "", 0o644).
		Mode("etc/ssh/ssh_host_ed25519_key", "", 0o640).Chown("etc/ssh/ssh_host_ed25519_key", 0, 997).
		Mode("etc/ssh/ssh_host_ed25519_key.pub", "", 0o644)
	expect(t, env(t, r, nil, "apt"), "fs.sensitive_perms", "pass", "6 files have safe owners and modes")
	r.Mode("etc/shadow", "", 0o644).Mode("etc/ssh/ssh_host_ed25519_key", "", 0o640).Chown("etc/ssh/ssh_host_ed25519_key", 0, 100).
		Mode("etc/passwd", "", 0o666).Chown("etc/sudoers", 1000, 0)
	res := runOne(t, env(t, r, nil, "apt"), "fs.sensitive_perms")
	want := "/etc/shadow 0644 (others can read), /etc/passwd 0666 (others can write, group root can write), /etc/sudoers 0440 (owner uid 1000), /etc/ssh/ssh_host_ed25519_key 0640 (group users can read)"
	if res[0].Status != "fail" || res[0].Evidence != want {
		t.Errorf("got %s %q\nwant %q", res[0].Status, res[0].Evidence, want)
	}

	// the groups shadow and ssh_keys may read, never write
	r2 := testroot.New(t).File("etc/group", "root:x:0:\nshadow:x:42:\nssh_keys:x:997:\n").
		Mode("etc/shadow", "", 0o660).Chown("etc/shadow", 0, 42).
		Mode("etc/gshadow", "", 0o660).
		Mode("etc/ssh/ssh_host_ed25519_key", "", 0o660).Chown("etc/ssh/ssh_host_ed25519_key", 0, 997)
	res = runOne(t, env(t, r2, nil, "apt"), "fs.sensitive_perms")
	want = "/etc/shadow 0660 (group shadow can write), /etc/gshadow 0660 (group root can write), /etc/ssh/ssh_host_ed25519_key 0660 (group ssh_keys can write)"
	if res[0].Status != "fail" || res[0].Evidence != want {
		t.Errorf("got %s %q\nwant %q", res[0].Status, res[0].Evidence, want)
	}
	r2.Mode("etc/shadow", "", 0o640).Mode("etc/gshadow", "", 0o000).Mode("etc/ssh/ssh_host_ed25519_key", "", 0o640)
	expect(t, env(t, r2, nil, "apt"), "fs.sensitive_perms", "pass", "files have safe owners and modes")
}

// --- system

func TestTimeSync(t *testing.T) {
	old := clockSynced
	defer func() { clockSynced = old }()
	r := testroot.New(t).File("proc/700/comm", "chronyd\n")
	clockSynced = func() (bool, error) { return true, nil }
	expect(t, env(t, r, nil, "apt"), "time.sync", "pass", "chronyd runs and the kernel reports the clock as synchronised")
	clockSynced = func() (bool, error) { return false, nil }
	expect(t, env(t, r, nil, "apt"), "time.sync", "fail", "chronyd runs but")
	expect(t, env(t, testroot.New(t), nil, "apt"), "time.sync", "fail", "no time daemon runs")
	r2 := testroot.New(t).File("proc/12/comm", "systemd-timesyn\n")
	clockSynced = func() (bool, error) { return true, nil }
	expect(t, env(t, r2, nil, "apt"), "time.sync", "pass", "systemd-timesyncd runs")
}

func TestMAC(t *testing.T) {
	expect(t, env(t, testroot.New(t).File("sys/fs/selinux/enforce", "1"), nil, "dnf"), "mac.enabled", "pass", "SELinux is enforcing")
	expect(t, env(t, testroot.New(t).File("sys/fs/selinux/enforce", "0"), nil, "dnf"), "mac.enabled", "warn", "permissive")
	aa := testroot.New(t).File("sys/module/apparmor/parameters/enabled", "Y\n").
		File("sys/kernel/security/apparmor/profiles", "docker-default (enforce)\n/usr/sbin/chronyd (enforce)\nx (complain)\n")
	expect(t, env(t, aa, nil, "apt"), "mac.enabled", "pass", "AppArmor is enabled, 2 profiles in enforce mode")
	expect(t, env(t, testroot.New(t), nil, "apk"), "mac.enabled", "fail", "neither")
}

func TestSysctl(t *testing.T) {
	r := testroot.New(t).File("proc/sys/kernel/kptr_restrict", "0\n").File("proc/sys/kernel/dmesg_restrict", "1\n").
		File("proc/sys/kernel/unprivileged_bpf_disabled", "2\n").File("proc/sys/fs/protected_symlinks", "1\n").File("proc/sys/fs/protected_hardlinks", "1\n")
	expect(t, env(t, r, nil, "apt"), "sysctl.hardening", "warn", "off: kernel.kptr_restrict = 0")
	r.File("proc/sys/kernel/kptr_restrict", "1\n")
	expect(t, env(t, r, nil, "apt"), "sysctl.hardening", "pass", "kernel.kptr_restrict = 1, kernel.dmesg_restrict = 1")
}

func TestBruteforce(t *testing.T) {
	r := testroot.New(t).File("etc/ssh/sshd_config", "PasswordAuthentication yes\n")
	expect(t, env(t, r, nil, "apt"), "auth.bruteforce_protection", "warn", "SSH accepts passwords")
	r.File("proc/55/comm", "fail2ban-server\n")
	expect(t, env(t, r, nil, "apt"), "auth.bruteforce_protection", "pass", "fail2ban runs")
}

func TestRunAllInCatalogOrder(t *testing.T) {
	e := env(t, testroot.New(t), nil, "other")
	res := Run(e)
	order := map[string]int{}
	for i, c := range Catalog() {
		order[c.ID] = i
	}
	seen := map[string]bool{}
	last := -1
	for _, r := range res {
		if order[r.ID] < last {
			t.Errorf("%s out of order", r.ID)
		}
		last = order[r.ID]
		seen[r.ID] = true
		if len(r.Evidence) > 500 || r.Status == "" {
			t.Errorf("bad result %+v", r)
		}
	}
	for _, id := range IDs() {
		if !seen[id] {
			t.Errorf("%s gave no result", id)
		}
	}
}
