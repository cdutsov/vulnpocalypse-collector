package hostfs_test

import (
	"testing"

	"vulnpocalypse-collector/internal/hostfs"
	"vulnpocalypse-collector/internal/testroot"
)

func TestAbsoluteLinkStaysInRoot(t *testing.T) {
	r := testroot.New(t).
		File("usr/lib/os-release", "ID=debian\n").
		Link("etc/os-release", "/usr/lib/os-release").
		Link("lib", "usr/lib").
		Link("etc/loop", "/etc/loop")
	f := hostfs.New(r.Dir)
	b, err := f.ReadFile("/etc/os-release")
	if err != nil || string(b) != "ID=debian\n" {
		t.Fatalf("os-release through an absolute link: %q, %v", b, err)
	}
	if !f.Exists("/lib/os-release") {
		t.Error("relative link of a directory not followed")
	}
	if _, err := f.ReadFile("/etc/loop"); err == nil {
		t.Error("a link loop should fail")
	}
	if f.Exists("/etc/../../../etc/passwd") {
		t.Error("a path above the root should stay in the root")
	}
	if got, _ := f.Glob("/etc/os-*"); len(got) != 1 || got[0] != "/etc/os-release" {
		t.Errorf("glob: %v", got)
	}
	if l, err := f.Readlink("/etc/os-release"); err != nil || l != "/usr/lib/os-release" {
		t.Errorf("readlink: %q %v", l, err)
	}
}
