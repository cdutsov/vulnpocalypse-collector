package sbom

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"strconv"
	"strings"
)

// keepProps are the Trivy properties that vulnerability matching reads back
// from a CycloneDX SBOM. File paths, layer digests, sizes, licences, hashes,
// suppliers and descriptions are dropped.
var keepProps = map[string]bool{
	"aquasecurity:trivy:SchemaVersion":    true,
	"aquasecurity:trivy:Class":            true,
	"aquasecurity:trivy:Type":             true,
	"aquasecurity:trivy:PkgID":            true,
	"aquasecurity:trivy:PkgType":          true,
	"aquasecurity:trivy:SrcName":          true,
	"aquasecurity:trivy:SrcVersion":       true,
	"aquasecurity:trivy:SrcRelease":       true,
	"aquasecurity:trivy:SrcEpoch":         true,
	"aquasecurity:trivy:Modularitystream": true,
	"aquasecurity:trivy:ImageID":          true,
	"aquasecurity:trivy:RepoDigest":       true,
	"aquasecurity:trivy:RepoTag":          true,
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
// the agent container such as /host) when it is not empty.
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
		c.Properties = props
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
