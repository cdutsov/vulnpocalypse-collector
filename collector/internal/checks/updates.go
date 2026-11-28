package checks

import (
	"bufio"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"vulnpocalypse-collector/internal/report"
)

// dpkgInstalled tells whether a Debian package is installed (from /var/lib/dpkg/status).
func dpkgInstalled(e *Env, pkg string) bool {
	b, err := e.FS.ReadFile("/var/lib/dpkg/status")
	if err != nil {
		return false
	}
	for _, stanza := range strings.Split(string(b), "\n\n") {
		if !strings.HasPrefix(stanza, "Package: "+pkg+"\n") {
			continue
		}
		return strings.Contains(stanza, "\nStatus: install ok installed")
	}
	return false
}

// unitEnabled tells whether a systemd unit is enabled (a link in a .wants
// directory of /etc/systemd/system, or of the vendor directories) and not
// masked.
func unitEnabled(e *Env, unit string) (enabled bool, masked bool) {
	if t, err := e.FS.Readlink("/etc/systemd/system/" + unit); err == nil && t == "/dev/null" {
		return false, true
	}
	for _, base := range []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"} {
		dirs, _ := e.FS.Glob(base + "/*.wants")
		for _, d := range dirs {
			if _, err := e.FS.Lstat(d + "/" + unit); err == nil {
				return true, false
			}
		}
	}
	return false, false
}

// systemd tells whether systemd runs the host (PID 1).
func (e *Env) systemd() bool {
	comm, _ := e.FS.ReadString("/proc/1/comm")
	return strings.TrimSpace(comm) == "systemd"
}

// aptReadsPart tells whether APT reads a file of apt.conf.d: names of
// letters, digits, _, -, : and ., without an extension or with .conf. APT
// skips the rest (20auto-upgrades.ucf-old, *.dpkg-old, *.save, *.bak, *~).
func aptReadsPart(name string) bool {
	if name == "" || strings.HasSuffix(name, ".") {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("_-:.", r)) {
			return false
		}
	}
	i := strings.LastIndex(name, ".")
	return i < 0 || name[i+1:] == "conf"
}

var rpmArch = regexp.MustCompile(`\.(x86_64|aarch64|noarch|i686|ppc64le|s390x)$`)

var (
	aptPeriodic = regexp.MustCompile(`APT::Periodic::Unattended-Upgrade\s+"([^"]*)"`)
	aptLists    = regexp.MustCompile(`APT::Periodic::Update-Package-Lists\s+"([^"]*)"`)
)

// iniValue reads key = value from an INI file (dnf-automatic, yum-cron).
func iniValue(e *Env, file, key string) (string, bool) {
	b, err := e.FS.ReadFile(file)
	if err != nil {
		return "", false
	}
	val, found := "", false
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok && strings.TrimSpace(k) == key {
			val, found = strings.ToLower(strings.TrimSpace(v)), true
		}
	}
	return val, found
}

func isYes(v string) bool { return v == "yes" || v == "true" || v == "1" || v == "on" }

func init() {
	register("updates.auto_security", func(e *Env) []report.Check {
		switch e.Host.PackageManager {
		case "apt":
			if !dpkgInstalled(e, "unattended-upgrades") {
				return fail("the package unattended-upgrades is not installed")
			}
			// as APT reads them: apt.conf.d in name order, then apt.conf; the last value wins
			files, _ := e.FS.Glob("/etc/apt/apt.conf.d/*")
			files = slices.DeleteFunc(files, func(f string) bool { return !aptReadsPart(path.Base(f)) })
			sort.Strings(files)
			files = append(files, "/etc/apt/apt.conf")
			val, where := "", ""
			lists, listsWhere := "", ""
			for _, f := range files {
				b, err := e.FS.ReadFile(f)
				if err != nil {
					continue
				}
				for i, line := range strings.Split(string(b), "\n") {
					t := strings.TrimSpace(line)
					if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") {
						continue
					}
					if m := aptPeriodic.FindStringSubmatch(t); m != nil {
						val, where = m[1], fmt.Sprintf("%s:%d", f, i+1)
					}
					if m := aptLists.FindStringSubmatch(t); m != nil {
						lists, listsWhere = m[1], fmt.Sprintf("%s:%d", f, i+1)
					}
				}
			}
			enabled, masked := unitEnabled(e, "apt-daily-upgrade.timer")
			if masked {
				return fail("apt-daily-upgrade.timer is masked, so unattended-upgrades does not run")
			}
			// with systemd, unattended-upgrades runs only from this timer
			// (/etc/cron.daily/apt-compat exits when systemd runs)
			if !enabled && e.systemd() {
				return fail("apt-daily-upgrade.timer is not enabled, so unattended-upgrades does not run")
			}
			if val == "" || val == "0" {
				if where == "" {
					return fail("unattended-upgrades is installed, but APT::Periodic::Unattended-Upgrade is not set")
				}
				return fail(fmt.Sprintf("APT::Periodic::Unattended-Upgrade \"%s\" (%s)", val, where))
			}
			// unattended-upgrades does not refresh the package lists: apt-daily.service
			// does (apt.systemd.daily update), when Update-Package-Lists is set.
			// Without it, it installs only what an apt update by hand has found.
			if _, masked := unitEnabled(e, "apt-daily.timer"); masked {
				return fail("apt-daily.timer is masked, so the package lists are not refreshed and unattended-upgrades does not see new updates")
			}
			if on, _ := unitEnabled(e, "apt-daily.timer"); !on && e.systemd() {
				return fail("apt-daily.timer is not enabled, so the package lists are not refreshed and unattended-upgrades does not see new updates")
			}
			if lists == "" || lists == "0" {
				if listsWhere == "" {
					return fail("APT::Periodic::Update-Package-Lists is not set, so the package lists are not refreshed and unattended-upgrades does not see new updates")
				}
				return fail(fmt.Sprintf("APT::Periodic::Update-Package-Lists \"%s\" (%s): the package lists are not refreshed", lists, listsWhere))
			}
			return pass(fmt.Sprintf("unattended-upgrades is installed, APT::Periodic::Unattended-Upgrade \"%s\" (%s)", val, where))
		case "dnf", "yum":
			for _, t := range []string{"dnf-automatic-install.timer", "dnf5-automatic.timer", "dnf-automatic.timer"} {
				on, _ := unitEnabled(e, t)
				if !on {
					continue
				}
				if t == "dnf-automatic-install.timer" {
					return pass(t + " is enabled")
				}
				for _, conf := range []string{"/etc/dnf/dnf5-plugins/automatic.conf", "/etc/dnf/automatic.conf"} {
					if v, ok := iniValue(e, conf, "apply_updates"); ok {
						if isYes(v) {
							return pass(fmt.Sprintf("%s is enabled, apply_updates = %s (%s)", t, v, conf))
						}
						return fail(fmt.Sprintf("%s is enabled but apply_updates = %s (%s): updates are not installed", t, v, conf))
					}
				}
				return fail(t + " is enabled but apply_updates is not set: updates are downloaded, not installed")
			}
			if on, _ := unitEnabled(e, "yum-cron.service"); on {
				if v, _ := iniValue(e, "/etc/yum/yum-cron.conf", "apply_updates"); isYes(v) {
					return pass("yum-cron is enabled, apply_updates = " + v)
				}
				return fail("yum-cron is enabled but apply_updates is not yes")
			}
			return fail("dnf-automatic is not enabled (dnf-automatic-install.timer, or dnf-automatic.timer with apply_updates = yes)")
		case "apk":
			var files []string
			dirs, _ := e.FS.Glob("/etc/periodic/*")
			for _, d := range dirs {
				more, _ := e.FS.Glob(d + "/*")
				files = append(files, more...)
			}
			files = append(files, "/etc/crontabs/root")
			for _, f := range files {
				b, err := e.FS.ReadFile(f)
				if err != nil {
					continue
				}
				for _, line := range strings.Split(string(b), "\n") {
					t := strings.TrimSpace(line)
					if strings.HasPrefix(t, "#") {
						continue
					}
					if strings.Contains(t, "apk ") && strings.Contains(t, "upgrade") {
						if e.Running("crond") == "" && e.Running("cron") == "" {
							return fail("an apk upgrade job is in " + f + " but crond does not run")
						}
						return pass("apk upgrade runs from " + f)
					}
				}
			}
			return fail("no cron job runs apk upgrade (/etc/periodic, /etc/crontabs/root)")
		}
		return unknown("automatic updates are checked for apt, dnf, yum and apk; this server uses " + e.Host.PackageManager)
	})

	register("updates.pending", func(e *Env) []report.Check {
		var all, sec []string
		var src string
		if out, ok := e.Input("apt-upgrade.txt"); ok {
			src = "apt-get -s dist-upgrade"
			for _, line := range strings.Split(out, "\n") {
				f := strings.Fields(line)
				if len(f) < 2 || f[0] != "Inst" {
					continue
				}
				all = append(all, f[1])
				if strings.Contains(line, "-security") || strings.Contains(line, "Debian-Security") {
					sec = append(sec, f[1])
				}
			}
		} else if out, ok := e.Input("dnf-check-update.txt"); ok {
			src = "dnf check-update"
			for _, line := range strings.Split(out, "\n") {
				if strings.HasPrefix(line, "Obsoleting") {
					break // the rest repeats packages listed above
				}
				f := strings.Fields(line)
				if len(f) != 3 || !strings.Contains(f[0], ".") || strings.HasPrefix(line, " ") {
					continue
				}
				name := f[0][:strings.LastIndex(f[0], ".")]
				all = append(all, name)
			}
			if sout, ok := e.Input("dnf-security.txt"); ok {
				seen := map[string]bool{}
				for _, line := range strings.Split(sout, "\n") {
					// dnf 4: "RLSA-2024:2345 Important/Sec. openssl-1:3.0.7-27.el9.x86_64"
					// dnf 5: "RLSA-2024:2345 security Important openssl-1:3.0.7-27.el9.x86_64 2024-05-01 ..."
					f := strings.Fields(line)
					if len(f) < 3 || !(strings.Contains(line, "/Sec.") || slices.Contains(f, "security")) {
						continue
					}
					for _, x := range f[2:] {
						if rpmArch.MatchString(x) {
							if n := rpmName(x); !seen[n] {
								seen[n] = true
								sec = append(sec, n)
							}
							break
						}
					}
				}
			}
		} else if out, ok := e.Input("apk-version.txt"); ok {
			src = "apk version -l '<'"
			for _, line := range strings.Split(out, "\n") {
				f := strings.Fields(line)
				if len(f) >= 2 && f[1] == "<" {
					all = append(all, apkName(f[0]))
				}
			}
		} else {
			return unknown("the list of upgradable packages is missing (the wrapper run.sh makes it with the package manager)")
		}
		sort.Strings(all)
		sort.Strings(sec)
		switch {
		case len(sec) > 0:
			return []report.Check{{Status: report.Fail,
				Evidence: fmt.Sprintf("%d updates waiting, %d of them security updates: %s", len(all), len(sec), joinMax(sec, 400)),
				Details:  map[string]any{"pending": len(all), "security": len(sec), "source": src}}}
		case len(all) > 0:
			return []report.Check{{Status: report.Warn,
				Evidence: fmt.Sprintf("%d updates waiting: %s", len(all), joinMax(all, 420)),
				Details:  map[string]any{"pending": len(all), "security": 0, "source": src}}}
		}
		return []report.Check{{Status: report.Pass, Evidence: "no updates waiting (" + src + ")",
			Details: map[string]any{"pending": 0, "security": 0, "source": src}}}
	})

	register("host.reboot_required", func(e *Env) []report.Check {
		k := e.Host.Kernel
		if k.RebootRequired {
			return fail(k.RebootReason)
		}
		if k.InstalledLatest == "" {
			return pass("kernel " + k.Running + " is running; the installed kernels could not be listed")
		}
		return pass("kernel " + k.Running + " is running and is the newest installed")
	})
}

// rpmName turns "openssl-1:3.0.7-27.el9.x86_64" into "openssl".
func rpmName(nevra string) string {
	parts := strings.Split(nevra, "-")
	if len(parts) < 3 {
		return nevra
	}
	return strings.Join(parts[:len(parts)-2], "-")
}

// apkName turns "busybox-1.36.1-r29" into "busybox".
func apkName(s string) string {
	parts := strings.Split(s, "-")
	if len(parts) < 3 {
		return s
	}
	return strings.Join(parts[:len(parts)-2], "-")
}
