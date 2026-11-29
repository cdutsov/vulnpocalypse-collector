package checks

import (
	"strings"
	"testing"

	"vulnpocalypse-collector/internal/report"
	"vulnpocalypse-collector/internal/testroot"
)

func TestRestartNeeded(t *testing.T) {
	e := env(t, testroot.New(t), nil, "apt")
	expect(t, e, "host.restart_needed", report.Skip, "not read")
	e.RuntimeErr = "the loaded files of running programs could not be read"
	expect(t, e, "host.restart_needed", report.Unknown, "could not be read")

	e.RuntimeErr = ""
	e.Runtime = &report.Runtime{Processes: []report.Process{{Name: "nginx", Unit: "nginx.service"}, {Name: "sshd", Unit: "ssh.service"}}}
	expect(t, e, "host.restart_needed", report.Pass, "none of the 2 running programs")

	// a login shell alone, and a deployed app binary: a warning
	e.Runtime.Processes = []report.Process{
		{Name: "bash", Unit: "session-3.scope", Stale: []report.Stale{{Path: "/usr/lib/x86_64-linux-gnu/libc.so.6", Package: "libc6"}}},
		{Name: "server", Unit: "app.service", Stale: []report.Stale{{Path: "/srv/app/server"}}},
	}
	res := runOne(t, e, "host.restart_needed")
	if res[0].Status != report.Warn {
		t.Errorf("want warn, got %+v", res[0])
	}

	// a service on an old library of a package: fail, services first
	e.Runtime.Processes = append(e.Runtime.Processes, report.Process{Name: "nginx", Unit: "nginx.service",
		Stale: []report.Stale{{Path: "/usr/lib/x86_64-linux-gnu/libssl.so.3", Package: "libssl3"}, {Path: "/usr/lib/x86_64-linux-gnu/libcrypto.so.3", Package: "libssl3"}}})
	res = runOne(t, e, "host.restart_needed")
	r := res[0]
	if r.Status != report.Fail {
		t.Fatalf("want fail, got %+v", r)
	}
	if !strings.HasPrefix(r.Evidence, "3 programs run old files of libc6, libssl3 that an update replaced: server (app.service), nginx (nginx.service), bash (session-3.scope)") {
		t.Errorf("evidence %q", r.Evidence)
	}
	progs := r.Details["programs"].([]map[string]any)
	if len(progs) != 3 || progs[1]["unit"] != "nginx.service" || len(progs[1]["replaced"].([]string)) != 1 {
		t.Errorf("details %+v", r.Details)
	}
}
