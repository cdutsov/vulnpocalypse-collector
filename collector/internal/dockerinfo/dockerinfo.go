// Package dockerinfo reads the `docker inspect` output of the running
// containers and the `docker image inspect` output of the scanned images,
// both made by the wrapper on the host. The collector never talks to Docker.
package dockerinfo

import (
	"encoding/json"
	"net/netip"
	"path"
	"sort"
	"strconv"
	"strings"

	"vulnpocalypse-collector/internal/listen"
	"vulnpocalypse-collector/internal/report"
)

// Container is the part of `docker inspect` the checks use.
type Container struct {
	Name   string `json:"Name"`
	Image  string `json:"Image"` // image id
	Config struct {
		Image string `json:"Image"`
		User  string `json:"User"`
	} `json:"Config"`
	HostConfig struct {
		Privileged  bool     `json:"Privileged"`
		NetworkMode string   `json:"NetworkMode"`
		PidMode     string   `json:"PidMode"`
		CapAdd      []string `json:"CapAdd"`
		UsernsMode  string   `json:"UsernsMode"`
	} `json:"HostConfig"`
	State struct {
		Pid int `json:"Pid"`
	} `json:"State"`
	Mounts []struct {
		Type        string `json:"Type"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
	} `json:"Mounts"`
	NetworkSettings struct {
		Ports map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"Ports"`
	} `json:"NetworkSettings"`
}

// ParseContainers reads the JSON array of `docker inspect <ids>`.
func ParseContainers(b []byte) ([]Container, error) {
	var cs []Container
	if err := json.Unmarshal(b, &cs); err != nil {
		return nil, err
	}
	for i := range cs {
		cs[i].Name = strings.TrimPrefix(cs[i].Name, "/")
	}
	sort.Slice(cs, func(i, j int) bool { return cs[i].Name < cs[j].Name })
	return cs, nil
}

// SocketMount tells whether the Docker socket is reachable in the container:
// direct is a mount of the socket itself, parent a mount of /, /run or
// /var/run, which hold it. A read-only mount does not stop a client from
// connecting to a socket.
func (c Container) SocketMount() (direct, parent string) {
	for _, m := range c.Mounts {
		if m.Type != "" && m.Type != "bind" {
			continue
		}
		src := path.Clean(m.Source)
		switch {
		case strings.HasSuffix(src, "/docker.sock"):
			if direct == "" {
				direct = src
			}
		case src == "/" || src == "/run" || src == "/var/run":
			if parent == "" {
				parent = src
			}
		}
	}
	return direct, parent
}

// Published lists the ports published on the host.
func (c Container) Published() []report.Publish {
	var out []report.Publish
	for port, binds := range c.NetworkSettings.Ports {
		num, proto, _ := strings.Cut(port, "/")
		cp, _ := strconv.Atoi(num)
		for _, b := range binds {
			hp, _ := strconv.Atoi(b.HostPort)
			out = append(out, report.Publish{HostIP: HostIP(b.HostIP), HostPort: hp, ContainerPort: cp, Proto: proto})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].HostPort != out[j].HostPort {
			return out[i].HostPort < out[j].HostPort
		}
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].HostIP < out[j].HostIP
	})
	return out
}

// HostIP keeps wildcard and loopback addresses and replaces a specific
// address by its kind (see listen.Class).
func HostIP(s string) string {
	if s == "" {
		return "0.0.0.0"
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "unknown"
	}
	if a.IsUnspecified() || a.Unmap().IsLoopback() {
		return a.String()
	}
	return listen.Class(a)
}

// AllAddresses tells whether a published port listens on every address.
func AllAddresses(hostIP string) bool { return hostIP == "0.0.0.0" || hostIP == "::" }

// RootUser tells whether the container process runs as root (user empty, 0 or root).
func (c Container) RootUser() bool {
	u, _, _ := strings.Cut(c.Config.User, ":")
	return u == "" || u == "0" || u == "root"
}

// Report is the container row of the report.
func (c Container) Report() report.Container {
	direct, parent := c.SocketMount()
	caps := c.HostConfig.CapAdd
	if len(caps) > 50 {
		caps = caps[:50]
	}
	return report.Container{
		Name:         report.Clip(c.Name, 200),
		Image:        report.Clip(c.Config.Image, 500),
		ImageID:      report.Clip(c.Image, 100),
		Privileged:   c.HostConfig.Privileged,
		DockerSocket: direct != "" || parent != "",
		HostNetwork:  c.HostConfig.NetworkMode == "host",
		HostPID:      c.HostConfig.PidMode == "host",
		User:         report.Clip(c.Config.User, 100),
		CapAdd:       caps,
		Published:    c.Published(),
	}
}

// ImageMeta is the part of `docker image inspect` the report keeps.
type ImageMeta struct {
	ID          string   `json:"Id"`
	RepoTags    []string `json:"RepoTags"`
	RepoDigests []string `json:"RepoDigests"`
	Created     string   `json:"Created"`
}

// ParseImages reads the JSON array of `docker image inspect`.
func ParseImages(b []byte) ([]ImageMeta, error) {
	var ims []ImageMeta
	err := json.Unmarshal(b, &ims)
	return ims, err
}

// SecurityOptions reads `docker info --format '{{json .SecurityOptions}}'`.
func SecurityOptions(b []byte) []string {
	var opts []string
	_ = json.Unmarshal(b, &opts)
	return opts
}

// UsernsRemap tells whether the daemon runs with user namespace remapping (or rootless).
func UsernsRemap(opts []string) bool {
	for _, o := range opts {
		if strings.HasPrefix(o, "name=userns") || strings.HasPrefix(o, "name=rootless") {
			return true
		}
	}
	return false
}

// Rootless tells whether the daemon runs rootless. All its containers then
// run as an unprivileged user of the host, also those with --userns=host.
func Rootless(opts []string) bool {
	for _, o := range opts {
		if strings.HasPrefix(o, "name=rootless") {
			return true
		}
	}
	return false
}
