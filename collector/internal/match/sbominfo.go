package match

import (
	"encoding/json"
	"path"
	"sort"
	"strings"
)

// sbominfo.go is a copy of app/internal/engine/sbominfo.go (the package check
// of the site uses that one).

// OwnerProperty is the CycloneDX property of an application component (a
// Go binary, a jar) that names the OS package shipping the file, such as
// docker-ce for usr/bin/dockerd. Without it the owner is guessed from the
// file name (guessOwner).
const OwnerProperty = "vulnpocalypse:package"

// sbomInfo is what matching reads from an SBOM besides the Trivy answer.
type sbomInfo struct {
	components int
	src        map[string]string   // OS package name -> source package name
	owner      map[string]string   // application component name (a file path) -> OS package
	osPkgs     map[string]bool     // names of the OS packages
	indirect   map[string]bool     // bom-refs of language packages that only other packages depend on
	parents    map[string][]string // bom-ref of an indirect package -> the packages that depend on it
}

type infoComponent struct {
	BOMRef     string `json:"bom-ref"`
	Type       string `json:"type"`
	Group      string `json:"group"`
	Name       string `json:"name"`
	Properties []struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"properties"`
	Components []infoComponent `json:"components"`
}

func (c infoComponent) prop(name string) string {
	for _, p := range c.Properties {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

// osPkgTypes are the Trivy package types of OS packages.
var osPkgTypes = map[string]bool{"debian": true, "ubuntu": true, "alpine": true, "redhat": true, "centos": true, "rocky": true,
	"alma": true, "oracle": true, "amazon": true, "fedora": true, "photon": true, "cbl-mariner": true, "azurelinux": true,
	"suse": true, "opensuse": true, "sles": true, "wolfi": true, "chainguard": true, "echo": true, "minimos": true}

// readSBOMInfo reads the component count, the source packages and the
// owners of application files. A document it cannot read gives an empty
// result: matching does not depend on it.
func readSBOMInfo(raw []byte) sbomInfo {
	in := sbomInfo{src: map[string]string{}, owner: map[string]string{}, osPkgs: map[string]bool{}, indirect: map[string]bool{},
		parents: map[string][]string{}}
	var doc struct {
		Components   []infoComponent `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return in
	}
	var apps []infoComponent
	appRef, langRef, yarnApp := map[string]bool{}, map[string]bool{}, map[string]bool{}
	langName := map[string]string{} // bom-ref -> package name (@scope/name for npm)
	var walk func(cs []infoComponent)
	walk = func(cs []infoComponent) {
		for _, c := range cs {
			in.components++
			switch {
			case c.Type == "application":
				apps = append(apps, c)
				appRef[c.BOMRef] = true
				yarnApp[c.BOMRef] = c.prop("aquasecurity:trivy:Type") == "yarn"
			case c.Type == "library" && c.prop("aquasecurity:trivy:PkgType") != "" && !osPkgTypes[c.prop("aquasecurity:trivy:PkgType")]:
				langRef[c.BOMRef] = true
				langName[c.BOMRef] = c.Name
				if c.Group != "" {
					langName[c.BOMRef] = c.Group + "/" + c.Name
				}
			case osPkgTypes[c.prop("aquasecurity:trivy:PkgType")]:
				in.osPkgs[c.Name] = true
				if s := c.prop("aquasecurity:trivy:SrcName"); s != "" {
					in.src[c.Name] = noNUL(s)
				}
			}
			walk(c.Components)
		}
	}
	walk(doc.Components)
	// Trivy writes the direct dependencies of a lockfile under the
	// application and the others under the packages that need them; when
	// it does not know, the application lists them all. For yarn.lock with a
	// package.json, Trivy writes the project itself as the one package under
	// the application, and the direct dependencies under the project
	// (Trivy 0.75.0; npm and pnpm lockfiles do not have it).
	project := map[string]bool{}
	for _, d := range doc.Dependencies {
		if yarnApp[d.Ref] && len(d.DependsOn) == 1 && langRef[d.DependsOn[0]] {
			project[d.DependsOn[0]] = true
		}
	}
	fromApp, fromPkg := map[string]bool{}, map[string]bool{}
	for _, d := range doc.Dependencies {
		for _, x := range d.DependsOn {
			switch {
			case appRef[d.Ref] || project[d.Ref]:
				fromApp[x] = true
			case langRef[d.Ref]:
				fromPkg[x] = true
				// at most one more than the Yarn fix names (maxParents)
				if n := noNUL(langName[d.Ref]); n != "" && len(in.parents[x]) <= maxParents && !contains(in.parents[x], n) {
					in.parents[x] = append(in.parents[x], n)
				}
			}
		}
	}
	for x := range fromPkg {
		if !fromApp[x] && langRef[x] {
			in.indirect[x] = true
			sortStrings(in.parents[x])
		} else {
			delete(in.parents, x)
		}
	}
	for _, a := range apps {
		name := strings.TrimPrefix(a.Name, "/") // as the part of a finding
		if o := strings.TrimSpace(a.prop(OwnerProperty)); o != "" {
			in.owner[name] = clip(noNUL(o), 200)
			continue
		}
		if o := guessOwner(name, in.osPkgs); o != "" {
			in.owner[name] = o
		}
	}
	return in
}

// knownOwners maps program names to the OS packages that ship them, most
// common first. Only names installed on the server count.
var knownOwners = map[string][]string{
	"dockerd":                   {"docker-ce", "docker.io", "moby-engine", "docker"},
	"docker-proxy":              {"docker-ce", "docker.io", "moby-engine", "docker"},
	"docker-init":               {"docker-ce", "docker.io", "moby-engine", "docker"},
	"docker":                    {"docker-ce-cli", "docker.io", "moby-cli", "docker"},
	"docker-compose":            {"docker-compose-plugin", "docker-compose"},
	"docker-buildx":             {"docker-buildx-plugin", "docker-buildx"},
	"containerd":                {"containerd.io", "containerd", "moby-containerd"},
	"containerd-shim-runc-v2":   {"containerd.io", "containerd", "moby-containerd"},
	"ctr":                       {"containerd.io", "containerd", "moby-containerd"},
	"runc":                      {"containerd.io", "runc", "moby-runc"},
	"rootlesskit":               {"docker-ce-rootless-extras", "rootlesskit"},
	"rootlesskit-docker-proxy":  {"docker-ce-rootless-extras"},
	"dockerd-rootless.sh":       {"docker-ce-rootless-extras"},
	"docker-model":              {"docker-model-plugin"},
	"docker-scan":               {"docker-scan-plugin"},
	"containerd-shim-runc-v1":   {"containerd.io", "containerd"},
	"containerd-stress":         {"containerd.io", "containerd"},
	"docker-credential-pass":    {"golang-github-docker-docker-credential-helpers"},
	"docker-credential-secrets": {"golang-github-docker-docker-credential-helpers"},
}

// guessOwner names the OS package of a program: from knownOwners, or a
// package with the name of the program, when that package is installed. The
// collector sends the file name only (dockerd); a path (from older collectors and CI
// SBOMs) counts only in a system directory.
func guessOwner(file string, osPkgs map[string]bool) string {
	f := strings.TrimPrefix(file, "/")
	if strings.Contains(f, "/") {
		system := false
		for _, dir := range []string{"usr/bin/", "usr/sbin/", "usr/libexec/", "usr/lib/", "usr/lib64/", "usr/share/", "bin/", "sbin/", "lib/", "opt/"} {
			if strings.HasPrefix(f, dir) {
				system = true
			}
		}
		if !system || strings.HasPrefix(f, "usr/local/") {
			return ""
		}
	}
	base := path.Base(f)
	for _, name := range knownOwners[base] {
		if osPkgs[name] {
			return name
		}
	}
	if osPkgs[base] {
		return base
	}
	return ""
}

// maxParents is the number of parents kept for an indirect package (the
// dashboard names at most 10 in a Yarn fix).
const maxParents = 10

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func sortStrings(s []string) { sort.Strings(s) }

func noNUL(s string) string { return strings.ReplaceAll(s, "\x00", "") }
