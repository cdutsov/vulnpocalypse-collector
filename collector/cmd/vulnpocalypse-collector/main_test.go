package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vulnpocalypse-collector/internal/report"
	"vulnpocalypse-collector/internal/testroot"
)

const tcp = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0000000000000000 100 0 0 10 0
`

// fixture is a small Debian host with the files the wrapper would make.
func fixture(t *testing.T) (root, in *testroot.Root) {
	root = testroot.New(t).
		File("etc/os-release", "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n").
		File("etc/hostname", "web-1\n").
		File("etc/passwd", "root:x:0:0:root:/root:/bin/bash\n").
		Mode("etc/shadow", "root:$y$secret$hash:19000:0:99999:7:::\n", 0o640).
		File("etc/ssh/sshd_config", "PasswordAuthentication yes\n").
		File("proc/1/net/tcp", tcp).
		File("proc/sys/kernel/osrelease", "6.1.0-25-amd64\n").
		File("usr/lib/modules/6.1.0-25-amd64/modules.dep", "").
		File("var/lib/dpkg/status", "")
	in = testroot.New(t).
		File("sshd-t.txt", "passwordauthentication yes\nkbdinteractiveauthentication no\npermitrootlogin no\n").
		File("ss.txt", `tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=7,fd=3)) ino:1001 sk:1 <->`).
		File("containers.json", `[{"Name":"/web","Image":"sha256:1","Config":{"Image":"nginx:1.27.2","User":""},"HostConfig":{"NetworkMode":"bridge"},
			"NetworkSettings":{"Ports":{"80/tcp":[{"HostIp":"0.0.0.0","HostPort":"8080"}]}}}]`)
	return root, in
}

func TestScanDryRunIsValid(t *testing.T) {
	root, in := fixture(t)
	out := filepath.Join(t.TempDir(), "payload.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", "--dry-run", "--no-sbom", "--root", root.Dir, "--input", in.Dir, "--output", out}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	payload, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	schema, err := os.ReadFile("../../../schema/report-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	errs, err := report.Validate(schema, payload)
	if err != nil || len(errs) > 0 {
		t.Fatalf("payload not valid: %v %v\n%s", err, errs, payload)
	}
	var r report.Report
	json.Unmarshal(payload, &r)
	if !strings.HasPrefix(r.Server.Name, "server-") || len(r.Server.Name) != 13 || strings.Contains(string(payload), "web-1") || r.Host.OS.ID != "debian" || len(r.Listening) != 1 || r.Listening[0].Process != "sshd" || len(r.Containers) != 1 {
		t.Errorf("payload %s", payload)
	}
	if strings.Contains(string(payload), "$y$") || strings.Contains(stdout.String(), "$y$") {
		t.Error("the password hash leaked")
	}
	s := stdout.String()
	for _, want := range []string{`"schema": "vulnpocalypse.report/v1"`, "Server      server-", "FAIL    ssh.password_auth: PasswordAuthentication yes (sshd -T; set in /etc/ssh/sshd_config:1)",
		"Dry run: nothing was sent", "/etc/vulnpocalypse/server-id not found"} {
		if !strings.Contains(s, want) {
			t.Errorf("output lacks %q:\n%s", want, s)
		}
	}
}

// an empty host (no sockets, no Docker, no files) still gives a valid payload
func TestEmptyHostIsValid(t *testing.T) {
	root := testroot.New(t).File("etc/os-release", "ID=alpine\nVERSION_ID=3.24.3\n").File("proc/1/net/tcp", "  sl  local_address\n")
	out := filepath.Join(t.TempDir(), "payload.json")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"scan", "--no-sbom", "--root", root.Dir, "--output", out}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	payload, _ := os.ReadFile(out)
	schema, _ := os.ReadFile("../../../schema/report-v1.schema.json")
	if errs, err := report.Validate(schema, payload); err != nil || len(errs) > 0 {
		t.Fatalf("payload not valid: %v %v\n%s", err, errs, payload)
	}
}

func TestChecksCommand(t *testing.T) {
	root, in := fixture(t)
	var stdout, stderr bytes.Buffer
	if code := run([]string{"checks", "--root", root.Dir, "--input", in.Dir}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "FAIL    ssh.password_auth: SSH accepts passwords\n        PasswordAuthentication yes") {
		t.Errorf("checks output:\n%s", stdout.String())
	}
}

func TestSendRequiresPolicyBeforeNetwork(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	requests := make(chan struct{}, 1)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests <- struct{}{}
		w.WriteHeader(http.StatusBadRequest)
	})}
	go srv.Serve(ln)
	defer srv.Close()

	root, in := fixture(t)
	root.Mode("etc/vulnpocalypse/collector.conf", "KEY=vp_agent_test\nURL=http://"+ln.Addr().String()+"\nNAME=web one\nMODE=binary\n", 0o600).
		File("etc/vulnpocalypse/server-id", "6f1d2c3a-8b7e-4f50-9a21-0c4d5e6f7a8b\n")
	state := filepath.Join(t.TempDir(), "state")
	var stdout, stderr bytes.Buffer
	code := run([]string{"send", "--no-sbom", "--root", root.Dir, "--input", in.Dir, "--state", state}, &stdout, &stderr)
	if code != 1 || !strings.Contains(stderr.String(), "set RECIPIENT in collector.conf") {
		t.Fatalf("exit %d: %s %s", code, stdout.String(), stderr.String())
	}
	if len(requests) != 0 {
		t.Fatal("collector sent a request without a policy or findings key")
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Fatalf("collector kept local state after refusing the report: %v", err)
	}
}

func TestSendWithoutInstallFails(t *testing.T) {
	root, in := fixture(t)
	var stdout, stderr bytes.Buffer
	if code := run([]string{"send", "--no-sbom", "--root", root.Dir, "--input", in.Dir}, &stdout, &stderr); code != 1 ||
		!strings.Contains(stderr.String(), "install the collector with install.sh first") {
		t.Errorf("exit %d: %s", code, stderr.String())
	}
}

// install.sh carries run.sh verbatim (embed.sh copies it); the two must not drift.
func TestInstallEmbedsRunSh(t *testing.T) {
	inst, err := os.ReadFile("../../install.sh")
	if err != nil {
		t.Fatal(err)
	}
	runSh, err := os.ReadFile("../../run.sh")
	if err != nil {
		t.Fatal(err)
	}
	start := []byte("write \"$LIB/run.sh\" 755 <<'RUN_SH'\n")
	i := bytes.Index(inst, start)
	j := bytes.Index(inst, []byte("\nRUN_SH\n"))
	if i < 0 || j < i {
		t.Fatal("install.sh does not have the RUN_SH block")
	}
	if embedded := inst[i+len(start) : j+1]; !bytes.Equal(embedded, runSh) {
		t.Error("the run.sh in install.sh differs from run.sh: run collector/embed.sh")
	}
}

func TestLimit(t *testing.T) {
	res := &result{}
	for i := 0; i < 2100; i++ {
		res.rep.Checks = append(res.rep.Checks, report.Check{ID: "docker.root_user", Status: "warn"})
	}
	for i := 0; i < 120; i++ {
		res.rep.SBOMs = append(res.rep.SBOMs, report.SBOM{Kind: "image"})
	}
	res.limit()
	if len(res.rep.Checks) != 2000 || len(res.rep.SBOMs) != 100 || len(res.rep.Errors) != 2 ||
		res.rep.Errors[0] != "package lists: 120, only the first 100 are sent" {
		t.Errorf("checks %d sboms %d errors %v", len(res.rep.Checks), len(res.rep.SBOMs), res.rep.Errors)
	}
}

func TestSendPolicyFromRecipient(t *testing.T) {
	root := t.TempDir()
	recipient := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	p, err := sendPolicy(options{root: root}, recipient)
	if err != nil || p.Endpoint != "http://68.164.5.122:18429" || !bytes.Equal(p.Recipient, bytes.Repeat([]byte{9}, 32)) {
		t.Fatalf("built-in policy: %v %+v", err, p)
	}
	for _, bad := range []string{"", "not base64!", base64.StdEncoding.EncodeToString([]byte("short"))} {
		if _, err := sendPolicy(options{root: root}, bad); err == nil {
			t.Errorf("accepted RECIPIENT %q", bad)
		}
	}
}
