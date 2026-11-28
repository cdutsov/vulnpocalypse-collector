package sbom

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// keepProps are the Trivy properties that vulnerability matching reads back
// from a CycloneDX SBOM. File paths, layer digests, sizes, licences, hashes,
// suppliers and descriptions are dropped. Modularitylabel names the module
// stream of an RPM package (nodejs:18:9020020230223143515:rhel9): Trivy
// looks up the advisories of that stream on Red Hat, Rocky and Alma.
var keepProps = map[string]bool{
	"aquasecurity:trivy:SchemaVersion":   true,
	"aquasecurity:trivy:Class":           true,
	"aquasecurity:trivy:Type":            true,
	"aquasecurity:trivy:PkgID":           true,
	"aquasecurity:trivy:PkgType":         true,
	"aquasecurity:trivy:SrcName":         true,
	"aquasecurity:trivy:SrcVersion":      true,
	"aquasecurity:trivy:SrcRelease":      true,
	"aquasecurity:trivy:SrcEpoch":        true,
	"aquasecurity:trivy:Modularitylabel": true,
	"aquasecurity:trivy:ImageID":         true,
	"aquasecurity:trivy:RepoDigest":      true,
	"aquasecurity:trivy:RepoTag":         true,
}

// signedKernelRe matches the source packages of the signed Debian kernel
// images: linux-signed-amd64, linux-signed-arm64, linux-signed-5.10-amd64.
var signedKernelRe = regexp.MustCompile(`^linux-signed(-[0-9][0-9.]*)?-[a-z0-9]+$`)

// kernelSource gives a signed Debian kernel image the source package of the
// kernel. Debian builds linux-image-6.1.0-17-amd64 from linux-signed-amd64
// 6.1.69+1, which the Debian security tracker does not list: the tracker
// lists the kernel CVEs under linux. Trivy looks advisories up by the source
// package, so a host without linux-headers would not get any kernel CVE.
// The package version (6.1.69-1) is the version of linux, so it becomes the
// source version and release. Other components keep their properties: the
// meta packages (linux-image-amd64 would repeat the findings of the newest
// image), and Ubuntu, where the linux-modules packages have the source linux.
func kernelSource(name, version, purl string, props []property) []property {
	rest, ok := strings.CutPrefix(name, "linux-image-")
	if !ok || rest == "" || rest[0] < '0' || rest[0] > '9' || !strings.HasPrefix(purl, "pkg:deb/debian/") {
		return props
	}
	const src = "aquasecurity:trivy:Src"
	sub := ""
	found := false
	for _, p := range props {
		if p.Name == src+"Name" {
			m := signedKernelRe.FindStringSubmatch(p.Value)
			if m == nil {
				return props
			}
			sub, found = m[1], true
		}
	}
	if !found {
		return props
	}
	epoch, ver := "", version
	if i := strings.Index(ver, ":"); i >= 0 {
		epoch, ver = ver[:i], ver[i+1:]
	}
	upstream, release := ver, ""
	if i := strings.LastIndex(ver, "-"); i >= 0 {
		upstream, release = ver[:i], ver[i+1:]
	}
	if upstream == "" {
		return props
	}
	out := make([]property, 0, len(props)+2)
	for _, p := range props {
		if !strings.HasPrefix(p.Name, src) {
			out = append(out, p)
		}
	}
	out = append(out, property{src + "Name", "linux" + sub}, property{src + "Version", upstream})
	if release != "" {
		out = append(out, property{src + "Release", release})
	}
	if epoch != "" {
		out = append(out, property{src + "Epoch", epoch})
	}
	return out
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type component struct {
	BOMRef     string     `json:"bom-ref,omitempty"`
	Type       string     `json:"type"`
	Group      string     `json:"group,omitempty"`
	Name       string     `json:"name"`
	Version    string     `json:"version,omitempty"`
	PURL       string     `json:"purl,omitempty"`
	Properties []property `json:"properties,omitempty"`
}

type dependency struct {
	Ref       string   `json:"ref"`
	DependsOn []string `json:"dependsOn,omitempty"`
}

type bom struct {
	BOMFormat    string `json:"bomFormat"`
	SpecVersion  string `json:"specVersion"`
	Version      int    `json:"version,omitempty"`
	Metadata     *struct {
		Component *component `json:"component,omitempty"`
	} `json:"metadata,omitempty"`
	Components   []component  `json:"components"`
	Dependencies []dependency `json:"dependencies,omitempty"`
}

// Minimise keeps per component the type, group, name, version, purl and the
// Trivy properties of keepProps, and the dependency graph with short
// references. label replaces the name of the scanned target (a path inside
// the collector container such as /host) when it is not empty.
func Minimise(full []byte, label string) ([]byte, int, error) {
	var in bom
	if err := json.Unmarshal(full, &in); err != nil {
		return nil, 0, fmt.Errorf("read CycloneDX: %w", err)
	}
	if in.BOMFormat != "CycloneDX" {
		return nil, 0, fmt.Errorf("not a CycloneDX document")
	}
	refs := map[string]string{}
	short := func(r string) string {
		if r == "" {
			return ""
		}
		if s, ok := refs[r]; ok {
			return s
		}
		s := strconv.Itoa(len(refs) + 1)
		refs[r] = s
		return s
	}
	trim := func(c *component) {
		c.BOMRef = short(c.BOMRef)
		var props []property
		for _, p := range c.Properties {
			if keepProps[p.Name] {
				props = append(props, p)
			}
		}
		c.Properties = kernelSource(c.Name, c.Version, c.PURL, props)
	}
	out := bom{BOMFormat: in.BOMFormat, SpecVersion: in.SpecVersion, Version: 1}
	if in.Metadata != nil && in.Metadata.Component != nil {
		mc := *in.Metadata.Component
		trim(&mc)
		if label != "" {
			mc.Name = label
		}
		out.Metadata = in.Metadata
		out.Metadata.Component = &mc
	}
	out.Components = make([]component, 0, len(in.Components))
	for _, c := range in.Components {
		trim(&c)
		if c.Type == "application" {
			// Trivy names a language package file by its path
			// (home/alice/client-x/package-lock.json); the file name is
			// enough to tell where a finding is
			c.Name = path.Base(c.Name)
		}
		out.Components = append(out.Components, c)
	}
	for _, d := range in.Dependencies {
		nd := dependency{Ref: short(d.Ref)}
		for _, x := range d.DependsOn {
			nd.DependsOn = append(nd.DependsOn, short(x))
		}
		if len(nd.DependsOn) == 0 {
			continue
		}
		out.Dependencies = append(out.Dependencies, nd)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // keep & in purls as it is
	if err := enc.Encode(out); err != nil {
		return nil, 0, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), len(out.Components), nil
}

// Summary counts the components of a minimised SBOM by package type.
func Summary(min []byte) (total int, byType map[string]int) {
	var in bom
	if json.Unmarshal(min, &in) != nil {
		return 0, nil
	}
	byType = map[string]int{}
	for _, c := range in.Components {
		if c.Type == "operating-system" || c.Type == "application" {
			continue
		}
		t := "other"
		if strings.HasPrefix(c.PURL, "pkg:") {
			t, _, _ = strings.Cut(strings.TrimPrefix(c.PURL, "pkg:"), "/")
		}
		byType[t]++
		total++
	}
	return total, byType
}
