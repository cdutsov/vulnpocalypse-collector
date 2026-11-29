package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"vulnpocalypse-collector/internal/report"
)

// TestScanDryRunRuntime: with maps.txt of the wrapper, the payload has the
// runtime part (sshd from ss.txt on the public port 22, its packages from
// the dpkg file lists, the old libc6 it still runs), it passes the schema,
// and host.restart_needed fails with the unit.
func TestScanDryRunRuntime(t *testing.T) {
	root, in := fixture(t)
	root.File("var/lib/dpkg/info/openssh-server.list", "/usr/sbin/sshd\n").
		File("var/lib/dpkg/info/libc6:amd64.list", "/lib/x86_64-linux-gnu/libc.so.6\n").
		File("proc/7/comm", "sshd\n").File("proc/7/cgroup", "0::/system.slice/ssh.service\n").
		Mode("usr/bin/sudo", "", os.ModeSetuid|0o755).File("var/lib/dpkg/info/sudo.list", "/usr/bin/sudo\n")
	in.File("maps.txt", "7\t/usr/sbin/sshd\n7\t/usr/lib/x86_64-linux-gnu/libc.so.6 (deleted)\n7\t/usr/lib/locale/locale-archive\n")
	out := filepath.Join(t.TempDir(), "payload.json")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"scan", "--dry-run", "--no-sbom", "--root", root.Dir, "--input", in.Dir, "--output", out}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	payload, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	schema, _ := os.ReadFile("../../../schema/report-v1.schema.json")
	if errs, err := report.Validate(schema, payload); err != nil || len(errs) > 0 {
		t.Fatalf("payload not valid: %v %v\n%s", err, errs, payload)
	}
	var r report.Report
	json.Unmarshal(payload, &r)
	if r.Runtime == nil || r.Runtime.Source != "wrapper" || len(r.Runtime.Processes) != 1 {
		t.Fatalf("runtime %+v", r.Runtime)
	}
	p := r.Runtime.Processes[0]
	want := report.Process{Name: "sshd", Unit: "ssh.service", Exe: "/usr/sbin/sshd", Count: 1, Listen: "public", Ports: []int{22},
		Packages: []string{"libc6", "openssh-server"}, Files: []string{"/usr/sbin/sshd"},
		Stale: []report.Stale{{Path: "/usr/lib/x86_64-linux-gnu/libc.so.6", Package: "libc6"}}}
	if !reflect.DeepEqual(p, want) {
		t.Errorf("sshd\n got %+v\nwant %+v", p, want)
	}
	if os.Getuid() == 0 && (len(r.Runtime.Setuid) != 1 || r.Runtime.Setuid[0].Package != "sudo") {
		t.Errorf("setuid %+v", r.Runtime.Setuid)
	}
	var restart *report.Check
	for i, c := range r.Checks {
		if c.ID == "host.restart_needed" {
			restart = &r.Checks[i]
		}
	}
	if restart == nil || restart.Status != report.Fail || !strings.Contains(restart.Evidence, "sshd (ssh.service)") || !strings.Contains(restart.Evidence, "libc6") {
		t.Errorf("host.restart_needed %+v", restart)
	}
	for _, e := range r.Errors {
		if strings.Contains(e, "running programs") {
			t.Errorf("error %q with maps.txt", e)
		}
	}

	// without maps.txt and without root on /proc: no runtime part, the
	// reason in the errors, the check unknown
	in.Remove("maps.txt")
	if code := run([]string{"scan", "--dry-run", "--no-sbom", "--root", root.Dir, "--input", in.Dir, "--output", out}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	payload, _ = os.ReadFile(out)
	r = report.Report{}
	json.Unmarshal(payload, &r)
	if r.Runtime != nil || strings.Contains(string(payload), `"runtime"`) {
		t.Errorf("runtime without maps.txt: %+v", r.Runtime)
	}
	found := false
	for _, e := range r.Errors {
		found = found || strings.HasPrefix(e, "running programs: ")
	}
	for _, c := range r.Checks {
		if c.ID == "host.restart_needed" && c.Status != report.Unknown {
			t.Errorf("host.restart_needed without runtime: %+v", c)
		}
	}
	if !found {
		t.Errorf("errors %v", r.Errors)
	}
}
