package checks

import (
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"syscall"

	"vulnpocalypse-collector/internal/report"
)

// ownerMode returns owner, group and permission bits of a host file.
func ownerMode(e *Env, file string) (uid, gid uint32, mode fs.FileMode, err error) {
	fi, err := e.FS.Stat(file)
	if err != nil {
		return 0, 0, 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, 0, fmt.Errorf("no owner information")
	}
	return st.Uid, st.Gid, fi.Mode().Perm(), nil
}

// clockSynced asks the kernel whether the clock is synchronised (adjtimex
// with modes 0 only reads). Clocks are not namespaced, so this works in a
// container too.
var clockSynced = func() (bool, error) {
	var t syscall.Timex
	state, err := syscall.Adjtimex(&t)
	if err != nil {
		return false, err
	}
	const staUnsync = 0x0040
	return state != 5 && t.Status&staUnsync == 0, nil // 5 = TIME_ERROR
}

func init() {
	register("time.sync", func(e *Env) []report.Check {
		daemon := e.Running("chronyd", "systemd-timesyn", "ntpd", "openntpd", "ntpsec")
		synced, err := clockSynced()
		switch {
		case err != nil && daemon == "":
			return unknown("no time daemon runs (chronyd, systemd-timesyncd, ntpd) and the kernel clock state could not be read: " + err.Error())
		case err != nil:
			return pass(daemonName(daemon) + " runs; the kernel clock state could not be read")
		case synced && daemon != "":
			return pass(daemonName(daemon) + " runs and the kernel reports the clock as synchronised")
		case synced:
			return pass("the kernel reports the clock as synchronised")
		case daemon != "":
			return fail(daemonName(daemon) + " runs but the kernel reports the clock as not synchronised")
		}
		return fail("no time daemon runs (chronyd, systemd-timesyncd, ntpd) and the clock is not synchronised")
	})

	register("mac.enabled", func(e *Env) []report.Check {
		if v, err := e.FS.ReadString("/sys/fs/selinux/enforce"); err == nil {
			if v == "1" {
				return pass("SELinux is enforcing")
			}
			return warn("SELinux is in permissive mode (/sys/fs/selinux/enforce is " + v + ")")
		}
		if v, err := e.FS.ReadString("/sys/module/apparmor/parameters/enabled"); err == nil && v == "Y" {
			// a confined reader (the collector container) may see only part of the profiles
			if p, err := e.FS.ReadFile("/sys/kernel/security/apparmor/profiles"); err == nil {
				if n := strings.Count(string(p), "(enforce)"); n > 0 {
					return pass(fmt.Sprintf("AppArmor is enabled, %d profiles in enforce mode", n))
				}
			}
			return pass("AppArmor is enabled")
		}
		return fail("neither AppArmor nor SELinux is enabled in the kernel")
	})

	register("sysctl.hardening", func(e *Env) []report.Check {
		want := []struct {
			name string
			min  int
		}{
			{"kernel.kptr_restrict", 1},
			{"kernel.dmesg_restrict", 1},
			{"kernel.unprivileged_bpf_disabled", 1},
			{"fs.protected_symlinks", 1},
			{"fs.protected_hardlinks", 1},
		}
		var off, ok, missing []string
		for _, w := range want {
			v, err := e.FS.ReadString("/proc/sys/" + strings.ReplaceAll(w.name, ".", "/"))
			if err != nil {
				missing = append(missing, w.name)
				continue
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < w.min {
				off = append(off, w.name+" = "+v)
				continue
			}
			ok = append(ok, w.name+" = "+v)
		}
		if len(off) > 0 {
			return warn("off: " + strings.Join(off, ", "))
		}
		if len(ok) == 0 {
			return unknown("could not read " + strings.Join(missing, ", "))
		}
		return pass(strings.Join(ok, ", "))
	})

	register("auth.bruteforce_protection", func(e *Env) []report.Check {
		if p := e.Running("fail2ban-server", "crowdsec"); p != "" {
			if p == "fail2ban-server" {
				return pass("fail2ban runs")
			}
			return pass("CrowdSec runs")
		}
		c := e.sshd()
		if !c.Present {
			return skip("OpenSSH server is not installed")
		}
		if on, ev := c.passwordsOn(); on {
			return warn("fail2ban and CrowdSec do not run, and SSH accepts passwords: " + ev)
		}
		return skip("fail2ban and CrowdSec do not run; SSH does not accept passwords")
	})
}

func daemonName(comm string) string {
	if comm == "systemd-timesyn" {
		return "systemd-timesyncd"
	}
	return comm
}
