package checks

// M13 of log/review-product.md: on RHEL 8 the sshd_config does not include
// /etc/ssh/sshd_config.d, so a drop-in file there does not change anything. The checks
// follow sshd -T and say which file is not read.

import (
	"testing"

	"vulnpocalypse-collector/internal/testroot"
)

func TestSSHDropInNotIncluded(t *testing.T) {
	r := testroot.New(t).
		File("etc/ssh/sshd_config", "PermitRootLogin no\nPasswordAuthentication yes\nUsePAM yes\n").
		File("etc/ssh/sshd_config.d/10-no-passwords.conf", "PasswordAuthentication no\n")
	// sshd -T on RHEL 8 shows the value of sshd_config; the drop-in is ignored
	in := testroot.New(t).File("sshd-t.txt", "permitrootlogin no\npasswordauthentication yes\nusepam yes\n")
	expect(t, env(t, r, in, "dnf"), "ssh.password_auth", "fail",
		"PasswordAuthentication yes (sshd -T; set in /etc/ssh/sshd_config:2); /etc/ssh/sshd_config.d/10-no-passwords.conf:1 sets PasswordAuthentication no, but sshd does not read it")

	// with the Include line (RHEL 9, Debian), the drop-in counts and no note is added
	r2 := testroot.New(t).
		File("etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n").
		File("etc/ssh/sshd_config.d/10-no-passwords.conf", "PasswordAuthentication no\n")
	in2 := testroot.New(t).File("sshd-t.txt", "permitrootlogin no\npasswordauthentication no\n")
	expect(t, env(t, r2, in2, "dnf"), "ssh.password_auth", "pass",
		"PasswordAuthentication no (sshd -T; set in /etc/ssh/sshd_config.d/10-no-passwords.conf:1)")

	// sshd -T differs from the file (a value from the command line, such as the
	// crypto policy of RHEL 8): no file and line is named
	in3 := testroot.New(t).File("sshd-t.txt", "permitrootlogin no\npasswordauthentication no\n")
	expect(t, env(t, r, in3, "dnf"), "ssh.password_auth", "pass", "PasswordAuthentication no (sshd -T)")

	// sshd -T writes prohibit-password as without-password: the same value
	r4 := testroot.New(t).File("etc/ssh/sshd_config", "PermitRootLogin prohibit-password\n")
	in4 := testroot.New(t).File("sshd-t.txt", "permitrootlogin without-password\n")
	expect(t, env(t, r4, in4, "dnf"), "ssh.root_login", "pass", "PermitRootLogin without-password (sshd -T; set in /etc/ssh/sshd_config:1)")
}
