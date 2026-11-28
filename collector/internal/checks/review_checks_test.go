package checks

// Phase 3 code review (log/review-code.md, A3 to A6): regression tests for
// the collector checks.

import (
	"testing"

	"vulnpocalypse-collector/internal/testroot"
)

// APT reads /etc/apt/apt.conf.d/* first and /etc/apt/apt.conf last, so the
// main file wins; the collector reads apt.conf first and lets apt.conf.d win.
func TestReviewAptMainConfWins(t *testing.T) {
	r := testroot.New(t).File("var/lib/dpkg/status", dpkgStatus).
		File("etc/apt/apt.conf", "APT::Periodic::Unattended-Upgrade \"0\";\n").
		File("etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n")
	expect(t, env(t, r, nil, "apt"), "updates.auto_security", "fail", `"0" (/etc/apt/apt.conf:1)`)
}

// APT skips files such as *.ucf-old, *.dpkg-old, *.bak and *~ in apt.conf.d
// (Dir::Ignore-Files-Silently); the collector reads them and a leftover copy
// decides the result.
func TestReviewAptIgnoredFiles(t *testing.T) {
	r := testroot.New(t).File("var/lib/dpkg/status", dpkgStatus).
		File("etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Unattended-Upgrade \"0\";\n").
		File("etc/apt/apt.conf.d/20auto-upgrades.ucf-old", "APT::Periodic::Unattended-Upgrade \"1\";\n")
	expect(t, env(t, r, nil, "apt"), "updates.auto_security", "fail", `"0" (/etc/apt/apt.conf.d/20auto-upgrades:1)`)
}

// On a systemd host, unattended-upgrades runs only from apt-daily-upgrade.timer
// (/etc/cron.daily/apt-compat exits when systemd runs). A disabled (not
// masked) timer means no automatic updates, but the check passes.
func TestReviewAptTimerDisabled(t *testing.T) {
	r := testroot.New(t).File("var/lib/dpkg/status", dpkgStatus).
		File("etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n").
		File("proc/1/comm", "systemd\n").
		Link("etc/systemd/system/timers.target.wants/apt-daily.timer", "/usr/lib/systemd/system/apt-daily.timer").
		Link("etc/systemd/system/timers.target.wants/fstrim.timer", "/usr/lib/systemd/system/fstrim.timer")
	expect(t, env(t, r, nil, "apt"), "updates.auto_security", "fail", "apt-daily-upgrade.timer")
}

// sshd (OpenSSH 8.7 and later: argv_split with terminate_on_comment) ignores a
// comment at the end of a line. Without sshd -T output the collector keeps
// "yes # ..." as the value and misses that passwords are on.
func TestReviewSSHTrailingComment(t *testing.T) {
	r := testroot.New(t).File("etc/ssh/sshd_config", "PasswordAuthentication yes # until the keys are in place\nPermitRootLogin yes # same\n")
	e := env(t, r, nil, "apt")
	expect(t, e, "ssh.password_auth", "fail", "PasswordAuthentication yes")
	expect(t, e, "ssh.root_login", "fail", "PermitRootLogin yes")
}

// An input chain that accepts everything and drops only invalid packets does
// not filter incoming traffic, but any "drop" makes the check pass. ufw with
// "default allow incoming" has the same shape in iptables (INVALID -j DROP).
func TestReviewFirewallInvalidOnly(t *testing.T) {
	nft := `table inet filter {
	chain input {
		type filter hook input priority filter; policy accept;
		ct state invalid drop
		ct state established,related accept
	}
}
`
	in := testroot.New(t).File("nft.txt", nft)
	expect(t, env(t, testroot.New(t), in, "apt"), "net.firewall", "fail", "no rule filters incoming traffic")

	ipt := "*filter\n:INPUT ACCEPT [0:0]\n:ufw-before-input - [0:0]\n-A INPUT -j ufw-before-input\n" +
		"-A ufw-before-input -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT\n" +
		"-A ufw-before-input -m conntrack --ctstate INVALID -j DROP\nCOMMIT\n"
	in2 := testroot.New(t).File("iptables.txt", ipt)
	expect(t, env(t, testroot.New(t), in2, "apt"), "net.firewall", "fail", "no rule filters incoming traffic")
}

func TestAptReadsPart(t *testing.T) {
	for name, want := range map[string]bool{"20auto-upgrades": true, "50unattended-upgrades.conf": true, "a.b.conf": true,
		"20auto-upgrades.ucf-old": false, "x.dpkg-old": false, "x.dpkg-dist": false, "x.save": false, "x.bak": false,
		"x~": false, "x.": false, "x y": false} {
		if got := aptReadsPart(name); got != want {
			t.Errorf("%s: got %v, want %v", name, got, want)
		}
	}
}
