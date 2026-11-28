package dockerinfo

import (
	"os"
	"testing"
)

func TestParseContainers(t *testing.T) {
	b, err := os.ReadFile("../../testdata/containers.json")
	if err != nil {
		t.Fatal(err)
	}
	cs, err := ParseContainers(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 4 || cs[0].Name != "exporter" || cs[1].Name != "portainer" || cs[3].Name != "web" {
		t.Fatalf("names %v", cs)
	}
	exp, port, tool, web := cs[0], cs[1], cs[2], cs[3]
	if d, p := exp.SocketMount(); d != "" || p != "/" {
		t.Errorf("exporter mounts /: %q %q", d, p)
	}
	if d, _ := port.SocketMount(); d != "/var/run/docker.sock" {
		t.Errorf("portainer socket %q", d)
	}
	if exp.RootUser() || !web.RootUser() || !tool.RootUser() {
		t.Error("RootUser")
	}
	pub := web.Published()
	if len(pub) != 3 || pub[0].HostIP != "0.0.0.0" || pub[0].HostPort != 80 || pub[1].HostIP != "::" || pub[2].HostIP != "127.0.0.1" || pub[2].ContainerPort != 9000 {
		t.Errorf("published %+v", pub)
	}
	r := tool.Report()
	if !r.Privileged || !r.HostPID || r.HostNetwork || len(r.CapAdd) != 2 || r.Image != "example/tool:1.2" {
		t.Errorf("tool %+v", r)
	}
	if p := port.Published(); len(p) != 1 || p[0].HostIP != "ipv4-public" {
		t.Errorf("a specific address is replaced by its kind: %+v", p)
	}
}

func TestSecurityOptions(t *testing.T) {
	opts := SecurityOptions([]byte(`["name=apparmor","name=seccomp,profile=builtin","name=userns"]`))
	if !UsernsRemap(opts) {
		t.Error("userns not seen")
	}
	if UsernsRemap(SecurityOptions([]byte(`["name=apparmor"]`))) {
		t.Error("userns seen without it")
	}
}
