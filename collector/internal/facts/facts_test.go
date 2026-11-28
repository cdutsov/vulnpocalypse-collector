package facts

import (
	"strings"
	"testing"

	"vulnpocalypse-collector/internal/hostfs"
	"vulnpocalypse-collector/internal/testroot"
)

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"6.1.0-28-amd64", "6.1.0-25-amd64", 1},
		{"6.1.0-9-amd64", "6.1.0-10-amd64", -1},
		{"5.14.0-503.11.1.el9_5.x86_64", "5.14.0-427.13.1.el9_4.x86_64", 1},
		{"6.12.48+deb13-amd64", "6.12.48+deb13-amd64", 0},
		{"6.6.58-0-lts", "6.6.7-0-lts", 1},
	} {
		if got := CompareVersions(c.a, c.b); got != c.want {
			t.Errorf("CompareVersions(%s, %s) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestFlavor(t *testing.T) {
	for in, want := range map[string]string{
		"6.1.0-25-cloud-amd64":         "cloud-amd64",
		"6.8.0-45-generic":             "generic",
		"6.6.58-0-lts":                 "lts",
		"6.12.48+deb13-amd64":          "amd64",
		"5.14.0-427.13.1.el9_4.x86_64": "",
	} {
		if got := Flavor(in); got != want {
			t.Errorf("Flavor(%s) = %q, want %q", in, got, want)
		}
	}
}

func kernelRoot(t *testing.T, running string, installed ...string) *testroot.Root {
	r := testroot.New(t).File("proc/sys/kernel/osrelease", running+"\n")
	for _, k := range installed {
		r.File("usr/lib/modules/"+k+"/modules.dep", "")
	}
	return r
}

func TestKernelRebootNeeded(t *testing.T) {
	r := kernelRoot(t, "6.1.0-25-amd64", "6.1.0-25-amd64", "6.1.0-28-amd64", "6.1.0-30-cloud-amd64")
	r.Mkdir("usr/lib/modules/6.1.0-31-amd64/extra") // leftover of a removed kernel
	k := Kernel(hostfs.New(r.Dir), hostfs.FS{})
	if !k.RebootRequired || k.InstalledLatest != "6.1.0-28-amd64" {
		t.Fatalf("got %+v", k)
	}
	if k.RebootReason != "kernel 6.1.0-28-amd64 is installed, 6.1.0-25-amd64 is running" {
		t.Errorf("reason %q", k.RebootReason)
	}
}

func TestKernelCurrent(t *testing.T) {
	r := kernelRoot(t, "6.12.48+deb13-amd64", "6.12.41+deb13-amd64", "6.12.48+deb13-amd64")
	k := Kernel(hostfs.New(r.Dir), hostfs.FS{})
	if k.RebootRequired || k.InstalledLatest != "6.12.48+deb13-amd64" {
		t.Fatalf("got %+v", k)
	}
}

func TestRebootRequiredFlag(t *testing.T) {
	r := kernelRoot(t, "6.8.0-45-generic", "6.8.0-45-generic")
	in := testroot.New(t).File("reboot-required", "*** System restart required ***\n").
		File("reboot-required.pkgs", "libc6\nlinux-base\nlibc6\n")
	k := Kernel(hostfs.New(r.Dir), hostfs.New(in.Dir))
	if !k.RebootRequired || k.RebootReason != "/run/reboot-required exists (libc6, linux-base)" {
		t.Fatalf("got %+v", k)
	}
	// the binary reads /run itself
	r.File("run/reboot-required", "")
	if k := Kernel(hostfs.New(r.Dir), hostfs.FS{}); !k.RebootRequired {
		t.Error("binary mode: /run/reboot-required not seen")
	}
}

func TestCollect(t *testing.T) {
	r := kernelRoot(t, "6.1.0-25-amd64", "6.1.0-25-amd64").
		File("usr/lib/os-release", `PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
ID=debian
`).Link("etc/os-release", "../usr/lib/os-release").
		File("var/lib/dpkg/status", "").
		File("proc/uptime", "1209600.52 2400000.00\n").
		File("proc/cpuinfo", "processor\t: 0\nflags\t\t: fpu vme hypervisor lahf_lm\n").
		File("sys/class/dmi/id/sys_vendor", "QEMU\n").
		File("sys/class/dmi/id/product_name", "Standard PC (Q35 + ICH9, 2009)\n")
	h, errs := Collect(hostfs.New(r.Dir), hostfs.FS{})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	if h.OS.ID != "debian" || h.OS.VersionID != "12" || !strings.Contains(h.OS.PrettyName, "bookworm") {
		t.Errorf("os %+v", h.OS)
	}
	if h.PackageManager != "apt" || h.UptimeSeconds != 1209600 || h.Virtualization != "qemu" || h.Arch == "" {
		t.Errorf("host %+v", h)
	}
}

func TestVirtualizationBareMetal(t *testing.T) {
	r := testroot.New(t).File("proc/cpuinfo", "flags\t\t: fpu vme sse\n").File("sys/class/dmi/id/sys_vendor", "Hetzner\n")
	if v := Virtualization(hostfs.New(r.Dir)); v != "none" {
		t.Errorf("got %q", v)
	}
}
