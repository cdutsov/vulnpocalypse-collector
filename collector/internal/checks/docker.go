package checks

import (
	"fmt"
	"strings"

	"vulnpocalypse-collector/internal/dockerinfo"
	"vulnpocalypse-collector/internal/report"
)

// perContainer runs test on every container: one result per container that
// fails or warns (subject = container name), one pass when none does.
func perContainer(passEv string, test func(c dockerinfo.Container) (status, evidence string)) checkFunc {
	return func(e *Env) []report.Check {
		if e.DockerError != "" {
			return unknown("Docker is installed, but docker info failed: " + report.Clip(e.DockerError, 300))
		}
		if !e.Docker {
			return skip("Docker is not installed or does not run")
		}
		if len(e.Containers) == 0 {
			return pass("no container runs")
		}
		var out []report.Check
		for _, c := range e.Containers {
			st, ev := test(c)
			if st != "" {
				out = append(out, report.Check{Status: st, Subject: c.Name, Evidence: ev})
			}
		}
		if len(out) == 0 {
			return pass(fmt.Sprintf("%s (%d containers)", passEv, len(e.Containers)))
		}
		return out
	}
}

// processUID reads the effective user id of a host process from
// /proc/<pid>/status (readable without extra rights).
func processUID(e *Env, pid int) (string, bool) {
	if pid <= 0 {
		return "", false
	}
	b, err := e.FS.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			f := strings.Fields(rest)
			if len(f) >= 2 {
				return f[1], true
			}
		}
	}
	return "", false
}

var dangerousCaps = map[string]bool{"SYS_ADMIN": true, "NET_ADMIN": true, "SYS_PTRACE": true, "SYS_MODULE": true, "ALL": true}

func init() {
	register("docker.public_ports", perContainer("no port is published on all addresses", func(c dockerinfo.Container) (string, string) {
		var ports []string
		for _, p := range c.Published() {
			if dockerinfo.AllAddresses(p.HostIP) {
				ip := p.HostIP
				if ip == "::" {
					ip = "[::]"
				}
				ports = append(ports, fmt.Sprintf("%s:%d->%d/%s", ip, p.HostPort, p.ContainerPort, p.Proto))
			}
		}
		if len(ports) == 0 {
			return "", ""
		}
		return report.Warn, joinMax(ports, 480)
	}))
	register("docker.privileged", perContainer("no container runs privileged", func(c dockerinfo.Container) (string, string) {
		if c.HostConfig.Privileged {
			return report.Fail, "HostConfig.Privileged is true"
		}
		return "", ""
	}))
	register("docker.socket_mount", perContainer("no container has the Docker socket", func(c dockerinfo.Container) (string, string) {
		direct, parent := c.SocketMount()
		switch {
		case direct == "/var/run/docker.sock" || direct == "/run/docker.sock":
			return report.Fail, direct + " is mounted"
		case direct != "":
			// another place, such as a home directory (rootless Docker): the
			// directory stays on the server
			return report.Fail, "a docker.sock outside /run is mounted"
		case parent != "":
			ev := parent + " of the host is mounted, and the Docker socket is inside it (a read-only mount does not stop a connection)"
			if !c.RootUser() {
				ev += "; the container runs as " + c.Config.User
			}
			return report.Warn, ev
		}
		return "", ""
	}))
	register("docker.host_network", perContainer("no container uses the host network", func(c dockerinfo.Container) (string, string) {
		if c.HostConfig.NetworkMode == "host" {
			return report.Warn, "NetworkMode is host"
		}
		return "", ""
	}))
	register("docker.host_pid", perContainer("no container shares the host PID namespace", func(c dockerinfo.Container) (string, string) {
		if c.HostConfig.PidMode == "host" {
			return report.Fail, "PidMode is host"
		}
		return "", ""
	}))
	register("docker.dangerous_caps", perContainer("no container has SYS_ADMIN, NET_ADMIN, SYS_PTRACE, SYS_MODULE or ALL", func(c dockerinfo.Container) (string, string) {
		var bad []string
		for _, cp := range c.HostConfig.CapAdd {
			n := strings.TrimPrefix(strings.ToUpper(cp), "CAP_")
			if dangerousCaps[n] {
				bad = append(bad, n)
			}
		}
		if len(bad) == 0 {
			return "", ""
		}
		return report.Fail, "CapAdd: " + strings.Join(bad, ", ")
	}))
	register("docker.root_user", func(e *Env) []report.Check {
		if e.Docker && dockerinfo.Rootless(e.DockerSecurity) {
			return pass("the Docker daemon runs rootless")
		}
		// with userns-remap, a container started with --userns=host is not
		// remapped: root in it is root on the host
		remap := e.Docker && dockerinfo.UsernsRemap(e.DockerSecurity)
		passEv := "no container runs as root"
		if remap {
			passEv = "the Docker daemon uses user namespace remapping and no container runs as root with --userns=host"
		}
		return perContainer(passEv, func(c dockerinfo.Container) (string, string) {
			if remap && c.HostConfig.UsernsMode != "host" {
				return "", ""
			}
			if c.HostConfig.UsernsMode != "" && c.HostConfig.UsernsMode != "host" {
				return "", ""
			}
			if !c.RootUser() {
				return "", ""
			}
			// Images such as postgres and redis start as root and switch to their
			// own user; the main process then shows the user that runs.
			if uid, ok := processUID(e, c.State.Pid); ok && uid != "0" {
				return "", ""
			}
			ev := "Config.User is " + c.Config.User + " and the main process runs as root"
			if c.Config.User == "" {
				ev = "Config.User is empty and the main process runs as root"
			}
			if remap {
				ev += " (UsernsMode is host, so the daemon does not remap it)"
			}
			return report.Warn, ev
		})(e)
	})
}
