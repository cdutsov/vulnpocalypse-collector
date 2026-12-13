// Package report holds the payload the collector sends: schema/report-v1.schema.json.
package report

import "encoding/json"

const Schema = "vulnpocalypse.report/v1"

type Report struct {
	Schema      string      `json:"schema"`
	Collector       Collector       `json:"collector"`
	Server      Server      `json:"server"`
	CollectedAt string      `json:"collected_at"`
	Host        Host        `json:"host"`
	SBOMs       []SBOM      `json:"sboms"`
	Checks      []Check     `json:"checks"`
	Listening   []Listener  `json:"listening"`
	Containers  []Container `json:"containers"`
	Runtime     *Runtime    `json:"runtime,omitempty"` // nil when the running programs could not be read
	Errors      []string    `json:"errors"`
}

// Runtime is what runs on the host outside containers (package procs): the
// service ranks the findings of code that runs, and of code that answers on
// the network, first.
type Runtime struct {
	Source    string    `json:"source"` // proc (read by the collector) or wrapper (maps.txt of run.sh)
	Processes []Process `json:"processes"`
	Setuid    []Setuid  `json:"setuid"`
}

// Process is one program that runs: the processes of one executable in one
// systemd unit.
type Process struct {
	Name     string   `json:"name"`           // comm of the first process
	Unit     string   `json:"unit,omitempty"` // nginx.service, session-3.scope, user@1000.service, init.scope
	Exe      string   `json:"exe"`
	Count    int      `json:"count"`
	Listen   string   `json:"listen,omitempty"` // public (a wildcard or public address), local (loopback or private), empty: none
	Ports    []int    `json:"ports,omitempty"`
	Packages []string `json:"packages"`        // OS packages with a loaded program file or library
	Files    []string `json:"files,omitempty"` // the program and loaded libraries outside OS packages
	Stale    []Stale  `json:"stale,omitempty"` // loaded files that were replaced or deleted since the start
}

// Stale is a loaded file that an update replaced while the program ran.
type Stale struct {
	Path    string `json:"path"`
	Package string `json:"package,omitempty"`
}

// Setuid is a setuid-root program in the system directories.
type Setuid struct {
	Path    string `json:"path"`
	Package string `json:"package,omitempty"`
}

type Collector struct {
	Version      string `json:"version"`
	Mode         string `json:"mode"` // docker, binary, ci
	TrivyVersion string `json:"trivy_version,omitempty"`
	// WithoutRoot: the run did not have root on the host, so the checks
	// that need it report unknown and the report has no runtime part
	WithoutRoot bool `json:"without_root,omitempty"`
}

type Server struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type Host struct {
	OS             OS     `json:"os"`
	Kernel         Kernel `json:"kernel"`
	Arch           string `json:"arch"`
	Virtualization string `json:"virtualization,omitempty"`
	UptimeSeconds  int64  `json:"uptime_seconds,omitempty"`
	PackageManager string `json:"package_manager,omitempty"`
}

type OS struct {
	ID         string `json:"id"`
	VersionID  string `json:"version_id"`
	PrettyName string `json:"pretty_name,omitempty"`
	IDLike     string `json:"id_like,omitempty"`
}

type Kernel struct {
	Running         string `json:"running"`
	InstalledLatest string `json:"installed_latest,omitempty"`
	RebootRequired  bool   `json:"reboot_required"`
	RebootReason    string `json:"reboot_reason,omitempty"`
}

type SBOM struct {
	Kind   string          `json:"kind"` // host, image, path
	Target string          `json:"target"`
	Image  *Image          `json:"image,omitempty"`
	Format string          `json:"format"`
	SBOM   json.RawMessage `json:"sbom"`
	Error  string          `json:"error,omitempty"`
}

type Image struct {
	Ref         string   `json:"ref,omitempty"`
	ID          string   `json:"id,omitempty"`
	RepoDigests []string `json:"repo_digests,omitempty"`
	Created     string   `json:"created,omitempty"`
	Containers  []string `json:"containers,omitempty"`
}

type Check struct {
	ID       string         `json:"id"`
	Status   string         `json:"status"` // pass, warn, fail, unknown, skip
	Evidence string         `json:"evidence,omitempty"`
	Subject  string         `json:"subject,omitempty"`
	Details  map[string]any `json:"details,omitempty"`
}

type Listener struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Process string `json:"process,omitempty"`
}

type Container struct {
	Name         string    `json:"name"`
	Image        string    `json:"image"`
	ImageID      string    `json:"image_id,omitempty"`
	Privileged   bool      `json:"privileged"`
	DockerSocket bool      `json:"docker_socket"`
	HostNetwork  bool      `json:"host_network"`
	HostPID      bool      `json:"host_pid"`
	User         string    `json:"user"`
	CapAdd       []string  `json:"cap_add,omitempty"`
	Published    []Publish `json:"published,omitempty"`
}

type Publish struct {
	HostIP        string `json:"host_ip"`
	HostPort      int    `json:"host_port"`
	ContainerPort int    `json:"container_port"`
	Proto         string `json:"proto"`
}

// Status values of a check result.
const (
	Pass    = "pass"
	Warn    = "warn"
	Fail    = "fail"
	Unknown = "unknown"
	Skip    = "skip"
)

// Clip shortens s to at most n bytes on a rune boundary, adding "…" when it cut.
func Clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n - len("…")
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut] + "…"
}
