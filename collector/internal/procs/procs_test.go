package procs

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"vulnpocalypse-collector/internal/hostfs"
	"vulnpocalypse-collector/internal/listen"
	"vulnpocalypse-collector/internal/report"
	"vulnpocalypse-collector/internal/testroot"
)

func noInput(string) (string, bool) { return "", false }

func inputOf(files map[string]string) Input {
	return func(name string) (string, bool) {
		s, ok := files[name]
		return s, ok
	}
}

const nginxMaps = `55d0a0e00000-55d0a0e2f000 r--p 00000000 fd:01 1310      /usr/sbin/nginx
55d0a0e2f000-55d0a0f2a000 r-xp 0002f000 fd:01 1310      /usr/sbin/nginx
55d0a1a00000-55d0a1b00000 rw-p 00000000 00:00 0         [heap]
7f1c2a000000-7f1c2a200000 r--p 00000000 fd:01 2001      /usr/lib/locale/locale-archive
7f1c2a400000-7f1c2a428000 r--p 00000000 fd:01 2002      /usr/lib/x86_64-linux-gnu/libc.so.6
7f1c2a428000-7f1c2a5bd000 r-xp 00028000 fd:01 2002      /usr/lib/x86_64-linux-gnu/libc.so.6
7f1c2a600000-7f1c2a700000 r-xp 00000000 fd:01 2003      /usr/lib/x86_64-linux-gnu/libssl.so.3 (deleted)
7f1c2a800000-7f1c2a900000 r-xp 00000000 fd:01 2004      /usr/lib/x86_64-linux-gnu/libcrypto.so.3
7f1c2aa00000-7f1c2aa01000 rw-s 00000000 00:05 9         /dev/zero (deleted)
7f1c2ab00000-7f1c2ab01000 r--p 00000000 fd:01 2005      /opt/my app/libextra.so
7ffd6d1e0000-7ffd6d201000 rw-p 00000000 00:00 0         [stack]
`

func TestMapsPath(t *testing.T) {
	for line, want := range map[string]string{
		"7f1c2a400000-7f1c2a428000 r--p 00000000 fd:01 2002      /usr/lib/x86_64-linux-gnu/libc.so.6": "/usr/lib/x86_64-linux-gnu/libc.so.6",
		"7f1c2a600000-7f1c2a700000 r-xp 00000000 fd:01 2003 /usr/lib/libssl.so.3 (deleted)":          "/usr/lib/libssl.so.3 (deleted)",
		"7f1c2ab00000-7f1c2ab01000 r--p 00000000 fd:01 2005      /opt/my app/libextra.so":             "/opt/my app/libextra.so",
		"55d0a1a00000-55d0a1b00000 rw-p 00000000 00:00 0         [heap]":                               "",
		"7ffd6d1e0000-7ffd6d201000 rw-p 00000000 00:00 0 ":                                             "",
	} {
		if got := mapsPath(line); got != want {
			t.Errorf("mapsPath(%q) = %q, want %q", line, got, want)
		}
	}
}

func TestUnitOf(t *testing.T) {
	for in, want := range map[string]string{
		"0::/system.slice/nginx.service\n":                                     "nginx.service",
		"0::/system.slice/postgresql@15-main.service\n":                        "postgresql@15-main.service",
		"0::/user.slice/user-1000.slice/session-3.scope\n":                     "session-3.scope",
		"0::/user.slice/user-1000.slice/user@1000.service/app.slice/x.service": "user@1000.service",
		"0::/init.scope\n":                                                     "init.scope",
		"0::/system.slice/foo.service/payload\n":                               "foo.service",
		"12:pids:/system.slice/cron.service\n1:name=systemd:/system.slice/cron.service\n0::/\n": "cron.service",
		"0::/\n": "",
		"":       "",
	} {
		if got := unitOf(in); got != want {
			t.Errorf("unitOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCode(t *testing.T) {
	for p, want := range map[string]bool{
		"/usr/lib/x86_64-linux-gnu/libssl.so.3":                    true,
		"/usr/lib/python3/dist-packages/_cffi_backend.cpython.so":  true,
		"/opt/app/lib/app.jar":                                     true,
		"/usr/lib/locale/locale-archive":                           false,
		"/usr/share/fonts/x.ttf":                                   false,
		"/usr/lib/x86_64-linux-gnu/gconv/gconv-modules.cache":      false,
		"/var/log/journal/abc/system.journal":                      false,
		"/dev/zero":                                                false,
		"/memfd:pulseaudio":                                        false,
		"/tmp/x.so":                                                false,
	} {
		if got := Code(p, false); got != want {
			t.Errorf("Code(%q) = %v, want %v", p, got, want)
		}
	}
	if !Code("/usr/sbin/nginx", true) || !Code("/srv/app/server", true) || Code("/tmp/x", true) {
		t.Error("Code for programs")
	}
}

func TestUsrAlias(t *testing.T) {
	for in, want := range map[string]string{
		"/usr/lib/x86_64-linux-gnu/libc.so.6": "/lib/x86_64-linux-gnu/libc.so.6",
		"/lib/x86_64-linux-gnu/libc.so.6":     "/usr/lib/x86_64-linux-gnu/libc.so.6",
		"/usr/sbin/nginx":                     "/sbin/nginx",
		"/usr/local/bin/x":                    "",
		"/opt/x":                              "",
	} {
		if got := usrAlias(in); got != want {
			t.Errorf("usrAlias(%q) = %q, want %q", in, got, want)
		}
	}
}

// debianRoot is a Debian host (dpkg lists the /lib form of libc, as Debian
// 12 does) with nginx in nginx.service, a login shell and a process of a
// container, read from /proc directly.
func debianRoot(t *testing.T) *testroot.Root {
	r := testroot.New(t).
		File("var/lib/dpkg/info/nginx-core.list", "/.\n/usr\n/usr/sbin\n/usr/sbin/nginx\n").
		File("var/lib/dpkg/info/libc6:amd64.list", "/lib/x86_64-linux-gnu/libc.so.6\n/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2\n").
		File("var/lib/dpkg/info/libssl3:amd64.list", "/usr/lib/x86_64-linux-gnu/libssl.so.3\n/usr/lib/x86_64-linux-gnu/libcrypto.so.3\n").
		File("var/lib/dpkg/info/bash.list", "/bin/bash\n").
		File("var/lib/dpkg/info/libc6:amd64.md5sums", "x  /lib/x86_64-linux-gnu/libc.so.6\n").
		File("var/lib/dpkg/info/sudo.list", "/usr/bin/sudo\n").
		File("proc/812/maps", nginxMaps).File("proc/812/comm", "nginx\n").File("proc/812/cgroup", "0::/system.slice/nginx.service\n").
		File("proc/813/maps", nginxMaps).File("proc/813/comm", "nginx\n").File("proc/813/cgroup", "0::/system.slice/nginx.service\n").
		File("proc/900/maps", "5600-5700 r-xp 0 fd:01 1 /usr/bin/bash\n7f00-7f01 r-xp 0 fd:01 2 /usr/lib/x86_64-linux-gnu/libc.so.6 (deleted)\n").
		File("proc/900/comm", "bash\n").File("proc/900/cgroup", "0::/user.slice/user-1000.slice/session-3.scope\n").
		File("proc/950/maps", "5600-5700 r-xp 0 fd:01 1 /usr/sbin/nginx\n").File("proc/950/comm", "nginx\n").
		File("proc/950/cgroup", "0::/system.slice/docker-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.scope\n").
		Mkdir("container-root").Link("bin", "usr/bin").
		Mode("usr/bin/sudo", "", os.ModeSetuid|0o755).Mode("usr/bin/passwd", "", os.ModeSetuid|0o755).File("usr/bin/ls", "").
		Mode("usr/lib/openssh/ssh-keysign", "", os.ModeSetuid|0o755).Mode("usr/lib/a/b/c/deep", "", os.ModeSetuid|0o755)
	r.Link("proc/1/root", "/").Link("proc/812/root", "/").Link("proc/813/root", "/").Link("proc/900/root", "/").
		Link("proc/950/root", filepath.Join(r.Dir, "container-root"))
	return r
}

func TestReadDebianFromProc(t *testing.T) {
	r := debianRoot(t)
	socks := []listen.Socket{
		{Proto: "tcp", Addr: netip.IPv4Unspecified(), Port: 443, PIDs: []int{812, 813}},
		{Proto: "tcp", Addr: netip.MustParseAddr("127.0.0.1"), Port: 8080, PIDs: []int{812}},
		{Proto: "tcp", Addr: netip.MustParseAddr("127.0.0.1"), Port: 9000, PIDs: []int{950}},
	}
	rt, err := Read(hostfs.New(r.Dir), noInput, "apt", socks)
	if err != nil {
		t.Fatal(err)
	}
	if rt.Source != "proc" {
		t.Errorf("source %q", rt.Source)
	}
	if len(rt.Processes) != 2 {
		t.Fatalf("want nginx and bash (the container process is left out), got %+v", rt.Processes)
	}
	ng := rt.Processes[0]
	want := report.Process{Name: "nginx", Unit: "nginx.service", Exe: "/usr/sbin/nginx", Count: 2, Listen: "public", Ports: []int{443, 8080},
		Packages: []string{"libc6", "libssl3", "nginx-core"},
		Files:    []string{"/opt/my app/libextra.so", "/usr/sbin/nginx"},
		Stale:    []report.Stale{{Path: "/usr/lib/x86_64-linux-gnu/libssl.so.3", Package: "libssl3"}}}
	if !reflect.DeepEqual(ng, want) {
		t.Errorf("nginx\n got %+v\nwant %+v", ng, want)
	}
	sh := rt.Processes[1]
	if sh.Name != "bash" || sh.Unit != "session-3.scope" || sh.Listen != "" ||
		!reflect.DeepEqual(sh.Packages, []string{"bash", "libc6"}) || len(sh.Stale) != 1 || sh.Stale[0].Package != "libc6" {
		t.Errorf("bash %+v", sh)
	}
	wantSetuid := []report.Setuid{{Path: "/usr/bin/passwd"}, {Path: "/usr/bin/sudo", Package: "sudo"}, {Path: "/usr/lib/openssh/ssh-keysign"}}
	if os.Getuid() == 0 && !reflect.DeepEqual(rt.Setuid, wantSetuid) {
		t.Errorf("setuid %+v, want %+v (the one three levels down in /usr/lib is not looked at)", rt.Setuid, wantSetuid)
	}
}

func TestReadFromWrapper(t *testing.T) {
	r := testroot.New(t).
		File("lib/apk/db/installed", "C:Q1abc\nP:musl\nV:1.2.5-r9\nF:lib\nR:ld-musl-x86_64.so.1\nR:libc.musl-x86_64.so.1\n\nP:nginx\nV:1.26.2-r0\nF:usr/sbin\nR:nginx\n").
		File("proc/10/comm", "nginx\n").File("proc/10/cgroup", "0::/\n")
	maps := "10\t/usr/sbin/nginx\n10\t/lib/ld-musl-x86_64.so.1 (deleted)\n10\t/usr/sbin/nginx\nbad line\n0\t/x\n11\trelative\n"
	rt, err := Read(hostfs.New(r.Dir), inputOf(map[string]string{"maps.txt": maps}), "apk", nil)
	if err != nil {
		t.Fatal(err)
	}
	if rt.Source != "wrapper" || len(rt.Processes) != 1 {
		t.Fatalf("%+v", rt)
	}
	p := rt.Processes[0]
	if p.Name != "nginx" || p.Unit != "" || p.Count != 1 || !reflect.DeepEqual(p.Packages, []string{"musl", "nginx"}) ||
		!reflect.DeepEqual(p.Stale, []report.Stale{{Path: "/lib/ld-musl-x86_64.so.1", Package: "musl"}}) {
		t.Errorf("%+v", p)
	}
}

func TestRPMOwners(t *testing.T) {
	r := testroot.New(t).File("proc/20/comm", "sshd\n").File("proc/20/cgroup", "0::/system.slice/sshd.service\n")
	in := inputOf(map[string]string{
		"maps.txt":       "20\t/usr/sbin/sshd\n20\t/usr/lib64/libcrypto.so.3.2.2 (deleted)\n",
		"rpm-owners.txt": "/usr/sbin/sshd\topenssh-server\n/usr/lib64/libcrypto.so.3.2.2\topenssl-libs\n/usr/lib64/libcrypto.so.3.2.2\tbad name\n",
	})
	rt, err := Read(hostfs.New(r.Dir), in, "dnf", nil)
	if err != nil {
		t.Fatal(err)
	}
	p := rt.Processes[0]
	if !reflect.DeepEqual(p.Packages, []string{"openssh-server", "openssl-libs"}) || p.Stale[0].Package != "openssl-libs" {
		t.Errorf("%+v", p)
	}
}

func TestReadDeniedWithoutWrapper(t *testing.T) {
	r := testroot.New(t).File("proc/20/comm", "sshd\n")
	_, err := Read(hostfs.New(r.Dir), noInput, "apt", nil)
	if err == nil || !strings.Contains(err.Error(), "root") {
		t.Errorf("want an error that names root, got %v", err)
	}
}

func TestLimits(t *testing.T) {
	var b strings.Builder
	for pid := 1; pid <= 700; pid++ {
		b.WriteString(strconv.Itoa(pid) + "\t/usr/bin/prog" + strconv.Itoa(pid) + "\n")
	}
	r := testroot.New(t)
	rt, err := Read(hostfs.New(r.Dir), inputOf(map[string]string{"maps.txt": b.String()}), "apt", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rt.Processes) != maxGroups {
		t.Errorf("want %d programs, got %d", maxGroups, len(rt.Processes))
	}
}
