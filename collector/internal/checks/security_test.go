package checks

// Regression test for finding A-8 of the security review (phase 3,
// log/review-security.md): evidence strings do not carry addresses, user or
// host names of Match patterns, sudoers host lists and command arguments, or
// host directories.

import (
	"strings"
	"testing"

	"vulnpocalypse-collector/internal/dockerinfo"
	"vulnpocalypse-collector/internal/testroot"
)

func TestEvidenceWithoutHostDetails(t *testing.T) {
	r := testroot.New(t).
		File("etc/ssh/sshd_config", "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"+
			"Match User backup Address 198.51.100.23\n  PasswordAuthentication yes\n"+
			"Match Group=admins,ops LocalPort 2222\n  PermitRootLogin yes\n").
		File("etc/sudoers", "root ALL=(ALL) ALL\n").
		File("etc/sudoers.d/backup", "backup db1.corp.example=(root) NOPASSWD: SETENV: /usr/local/bin/dump --password=hunter2, /usr/bin/ls /home/alice\n").
		File("etc/docker/daemon.json", `{"hosts": ["tcp://198.51.100.23:2375"]}`).
		File("usr/bin/dockerd", "")
	e := env(t, r, nil, "apt")
	expect(t, e, "ssh.password_auth", "warn", `passwordauthentication yes in the block "Match User … Address …" (/etc/ssh/sshd_config:4)`)
	expect(t, e, "ssh.root_login", "warn", `"Match Group … LocalPort …"`)
	expect(t, e, "users.sudo_nopasswd", "warn", "backup: NOPASSWD for 2 commands (/etc/sudoers.d/backup:1)")
	expect(t, e, "net.docker_api_tcp", "fail", "dockerd is set to listen on tcp ipv4-public port 2375 (/etc/docker/daemon.json)")
	var all []string
	for _, id := range []string{"ssh.password_auth", "ssh.root_login", "users.sudo_nopasswd", "net.docker_api_tcp"} {
		for _, c := range runOne(t, e, id) {
			all = append(all, c.Evidence)
		}
	}
	for _, secret := range []string{"198.51.100.23", "db1.corp.example", "hunter2", "/home/alice", "admins", "2222", "root)"} {
		if s := strings.Join(all, "\n"); strings.Contains(s, secret) {
			t.Errorf("evidence carries %q:\n%s", secret, s)
		}
	}

	// a socket mounted from a home directory: the directory is not sent
	cs, err := dockerinfo.ParseContainers([]byte(`[{"Name":"/ci","Config":{"Image":"x"},
		"Mounts":[{"Type":"bind","Source":"/home/alice/.docker/run/docker.sock","Destination":"/var/run/docker.sock"}]}]`))
	if err != nil {
		t.Fatal(err)
	}
	e2 := env(t, testroot.New(t), nil, "apt")
	e2.Docker, e2.Containers = true, cs
	res := runOne(t, e2, "docker.socket_mount")
	if len(res) != 1 || res[0].Status != "fail" || strings.Contains(res[0].Evidence, "alice") {
		t.Errorf("docker.socket_mount: %+v", res)
	}
}
