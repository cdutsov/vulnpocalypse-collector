// Package facts collects the host facts of the report: os-release, kernel
// running and installed, reboot needed, architecture, virtualization, uptime
// and package manager.
package facts

import (
	"bufio"
	"fmt"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"vulnpocalypse-collector/internal/hostfs"
	"vulnpocalypse-collector/internal/report"
)

// OSRelease parses /etc/os-release (or /usr/lib/os-release).
func OSRelease(f hostfs.FS) (map[string]string, error) {
	b, err := f.ReadFile("/etc/os-release")
	if err != nil {
		b, err = f.ReadFile("/usr/lib/os-release")
		if err != nil {
			return nil, fmt.Errorf("os-release: %w", err)
		}
	}
	m := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		v = strings.Trim(v, `"'`)
		m[k] = v
	}
	return m, nil
}

// Collect returns the host facts. inputDir holds the files the wrapper made
// (reboot-required); it may be empty.
func Collect(f hostfs.FS, input hostfs.FS) (report.Host, []string) {
	var h report.Host
	var errs []string
	osr, err := OSRelease(f)
	if err != nil {
		errs = append(errs, err.Error())
	}
	h.OS = report.OS{
		ID:         report.Clip(osr["ID"], 40),
		VersionID:  report.Clip(osr["VERSION_ID"], 40),
		PrettyName: report.Clip(osr["PRETTY_NAME"], 200),
		IDLike:     report.Clip(osr["ID_LIKE"], 100),
	}
	if h.OS.ID == "" {
		h.OS.ID = "unknown"
	}
	// Debian testing and some images leave VERSION_ID out; /etc/debian_version tells more
	if h.OS.VersionID == "" && h.OS.ID == "debian" {
		if v, err := f.ReadString("/etc/debian_version"); err == nil {
			h.OS.VersionID = report.Clip(v, 40)
		}
	}
	if h.OS.VersionID == "" {
		h.OS.VersionID = "unknown"
	}
	h.Kernel = Kernel(f, input)
	h.Arch = Arch()
	h.Virtualization = Virtualization(f)
	h.UptimeSeconds = Uptime(f)
	h.PackageManager = PackageManager(f)
	return h, errs
}

// Arch is the CPU architecture in Go and Docker terms (amd64, arm64).
func Arch() string { return runtime.GOARCH }

// RunningKernel is the release of the running kernel (uname -r).
func RunningKernel(f hostfs.FS) string {
	if s, err := f.ReadString("/proc/sys/kernel/osrelease"); err == nil && s != "" {
		return s
	}
	var u syscall.Utsname
	if syscall.Uname(&u) != nil {
		return ""
	}
	var b strings.Builder
	for _, c := range u.Release {
		if c == 0 {
			break
		}
		b.WriteByte(byte(c))
	}
	return b.String()
}

// Kernel compares the running kernel with the kernels installed in
// /lib/modules and reads the reboot-required flag of Debian and Ubuntu.
func Kernel(f hostfs.FS, input hostfs.FS) report.Kernel {
	k := report.Kernel{Running: RunningKernel(f)}
	installed := InstalledKernels(f)
	latest := LatestKernel(k.Running, installed)
	k.InstalledLatest = latest
	var reasons []string
	if latest != "" && k.Running != "" && latest != k.Running && CompareVersions(latest, k.Running) > 0 {
		reasons = append(reasons, fmt.Sprintf("kernel %s is installed, %s is running", latest, k.Running))
	}
	// Debian and Ubuntu flag a needed reboot in /run/reboot-required. The
	// wrapper copies it into the input directory, because the container does
	// not mount /run (it holds the Docker socket). The binary reads /run.
	flag, list := "/run/reboot-required", "/run/reboot-required.pkgs"
	src := f
	if input.Root != "" {
		flag, list, src = "/reboot-required", "/reboot-required.pkgs", input
	}
	if src.Exists(flag) {
		r := "/run/reboot-required exists"
		if pk, err := src.ReadString(list); err == nil && pk != "" {
			pkgs := strings.Fields(pk)
			sort.Strings(pkgs)
			r += " (" + strings.Join(uniq(pkgs), ", ") + ")"
		}
		reasons = append(reasons, r)
	}
	if len(reasons) > 0 {
		k.RebootRequired = true
		k.RebootReason = report.Clip(strings.Join(reasons, "; "), 300)
	}
	return k
}

func uniq(s []string) []string {
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}

// InstalledKernels lists the kernel releases with a modules directory.
func InstalledKernels(f hostfs.FS) []string {
	seen := map[string]bool{}
	var out []string
	for _, dir := range []string{"/usr/lib/modules", "/lib/modules"} {
		ents, err := f.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range ents {
			if !e.IsDir() || seen[e.Name()] {
				continue
			}
			// a kernel has its modules.dep or at least a kernel/ directory; leftovers of
			// removed kernels often keep only extra/ or updates/
			if !f.Exists(dir+"/"+e.Name()+"/modules.dep") && !f.Exists(dir+"/"+e.Name()+"/kernel") {
				continue
			}
			seen[e.Name()] = true
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

// Flavor is the part after the version that names the kernel build:
// "6.1.0-25-cloud-amd64" -> "cloud-amd64", "6.8.0-45-generic" -> "generic",
// "6.6.58-0-lts" -> "lts". RHEL-like releases have none.
func Flavor(rel string) string {
	parts := strings.Split(rel, "-")
	i := len(parts)
	for i > 1 {
		p := parts[i-1]
		if p == "" || p[0] < 'a' || p[0] > 'z' {
			break
		}
		i--
	}
	return strings.Join(parts[i:], "-")
}

// LatestKernel picks the newest installed kernel of the flavor of the running one.
func LatestKernel(running string, installed []string) string {
	fl := Flavor(running)
	best := ""
	for _, k := range installed {
		if running != "" && Flavor(k) != fl {
			continue
		}
		if best == "" || CompareVersions(k, best) > 0 {
			best = k
		}
	}
	return best
}

// CompareVersions compares two version strings by their runs of digits and
// letters (6.1.0-28 > 6.1.0-25, 5.14.0-503.11.1 > 5.14.0-427.13.1).
func CompareVersions(a, b string) int {
	ta, tb := tokens(a), tokens(b)
	for i := 0; i < len(ta) && i < len(tb); i++ {
		x, y := ta[i], tb[i]
		nx, ex := strconv.ParseUint(x, 10, 64)
		ny, ey := strconv.ParseUint(y, 10, 64)
		switch {
		case ex == nil && ey == nil:
			if nx != ny {
				if nx < ny {
					return -1
				}
				return 1
			}
		case ex == nil:
			return 1 // a number sorts after letters (1.0 > 1.0rc)
		case ey == nil:
			return -1
		default:
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		}
	}
	switch {
	case len(ta) < len(tb):
		return -1
	case len(ta) > len(tb):
		return 1
	}
	return 0
}

func tokens(s string) []string {
	var out []string
	cur := []byte{}
	digit := false
	flush := func() {
		if len(cur) > 0 {
			out = append(out, string(cur))
			cur = cur[:0]
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isD := c >= '0' && c <= '9'
		isA := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if !isD && !isA {
			flush()
			continue
		}
		if len(cur) > 0 && isD != digit {
			flush()
		}
		digit = isD
		cur = append(cur, c)
	}
	flush()
	return out
}

// Virtualization names the hypervisor from the DMI vendor and product
// (world-readable files; the serial numbers are never read).
func Virtualization(f hostfs.FS) string {
	vm := false
	if cpu, err := f.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(cpu), "\n") {
			if strings.HasPrefix(line, "flags") {
				vm = strings.Contains(line+" ", " hypervisor ")
				break
			}
		}
	}
	vendor, _ := f.ReadString("/sys/class/dmi/id/sys_vendor")
	product, _ := f.ReadString("/sys/class/dmi/id/product_name")
	s := strings.ToLower(vendor + " " + product)
	for _, v := range []struct{ match, name string }{
		{"amazon ec2", "amazon"}, {"google", "google"}, {"microsoft corporation", "microsoft"},
		{"vmware", "vmware"}, {"virtualbox", "oracle"}, {"xen", "xen"}, {"kvm", "kvm"},
		{"qemu", "qemu"}, {"bochs", "bochs"}, {"parallels", "parallels"}, {"openstack", "kvm"},
		{"digitalocean", "kvm"}, {"hetzner", "kvm"},
	} {
		if vm && strings.Contains(s, v.match) {
			return v.name
		}
	}
	if vm {
		return "vm"
	}
	return "none"
}

// Uptime reads /proc/uptime in whole seconds.
func Uptime(f hostfs.FS) int64 {
	s, err := f.ReadString("/proc/uptime")
	if err != nil {
		return 0
	}
	first, _, _ := strings.Cut(s, " ")
	v, err := strconv.ParseFloat(first, 64)
	if err != nil || v < 0 {
		return 0
	}
	return int64(v)
}

// PackageManager tells the system package manager from its database and binary.
func PackageManager(f hostfs.FS) string {
	switch {
	case f.Exists("/var/lib/dpkg/status"):
		return "apt"
	case f.Exists("/lib/apk/db/installed"):
		return "apk"
	case f.Exists("/usr/bin/dnf") || f.Exists("/usr/bin/dnf5"):
		return "dnf"
	case f.Exists("/usr/bin/yum"):
		return "yum"
	case f.Exists("/usr/bin/zypper"):
		return "zypper"
	}
	return "other"
}
