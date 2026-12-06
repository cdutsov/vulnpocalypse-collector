// Package match finds the known vulnerabilities of the package lists on this
// server. The service sends the part of the Trivy advisory database for the
// Linux releases and package types of the lists; Trivy matches them here, so
// the package lists do not leave the server. Only the findings leave it,
// sealed to the report key of the account (internal/confidential), and their
// counts by severity.
package match

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"vulnpocalypse-collector/internal/hostfs"
	"vulnpocalypse-collector/internal/report"
)

// Finding holds the fields of a Trivy finding that the report shows, and
// what the package list tells about its package (from 0.6.1).
type Finding struct {
	VulnerabilityID  string   `json:"VulnerabilityID,omitempty"`
	PkgName          string   `json:"PkgName,omitempty"`
	InstalledVersion string   `json:"InstalledVersion,omitempty"`
	FixedVersion     string   `json:"FixedVersion,omitempty"`
	Severity         string   `json:"Severity,omitempty"`
	SeveritySource   string   `json:"SeveritySource,omitempty"` // the advisory source of the severity (debian, nvd, ghsa)
	Title            string   `json:"Title,omitempty"`
	PrimaryURL       string   `json:"PrimaryURL,omitempty"`
	Status           string   `json:"Status,omitempty"`
	DataSource       string   `json:"DataSource,omitempty"` // the name of the advisory database
	VendorIDs        []string `json:"VendorIDs,omitempty"`  // other ids of the advisory (DSA-, GHSA-)
	CVSSScore        float64  `json:"CVSSScore,omitempty"`
	CVSSSource       string   `json:"CVSSSource,omitempty"`
	SrcName          string   `json:"SrcName,omitempty"`  // the source package of an OS package
	Indirect         bool     `json:"Indirect,omitempty"` // only other packages of the lockfile depend on it
	Parents          []string `json:"Parents,omitempty"`  // the packages that depend on an indirect package
	Owner            string   `json:"Owner,omitempty"`    // the OS package that ships the program (host)

	bomRef string // the component of the package list (enrich)
}

// trivyFinding is a finding as Trivy writes it; match keeps the fields of
// Finding and the best CVSS score.
type trivyFinding struct {
	Finding
	Description   string `json:"Description"`
	PkgIdentifier struct {
		BOMRef string `json:"BOMRef"`
	} `json:"PkgIdentifier"`
	DataSource *struct {
		ID   string `json:"ID"`
		Name string `json:"Name"`
	} `json:"DataSource"`
	CVSS map[string]struct {
		V3Score  float64 `json:"V3Score"`
		V40Score float64 `json:"V40Score"`
	} `json:"CVSS"`
}

// OS is the operating system Trivy found in a package list.
type OS struct {
	Family string `json:"family"`
	Name   string `json:"name"`
	EOSL   bool   `json:"eosl,omitempty"` // the release does not get security updates any more
}

// Result is one Trivy result: the packages of one kind in a target.
type Result struct {
	Target          string    `json:"Target,omitempty"`
	Class           string    `json:"Class,omitempty"`
	Type            string    `json:"Type,omitempty"`
	Vulnerabilities []Finding `json:"Vulnerabilities"`
}

// Target is a package list of the report with its findings.
type Target struct {
	Kind     string        `json:"kind"`
	Target   string        `json:"target"`
	Image    *report.Image `json:"image,omitempty"`
	Format   string        `json:"format"`
	OS       *OS           `json:"os,omitempty"`       // from 0.6.1
	Packages int           `json:"packages,omitempty"` // components of the package list, from 0.6.1
	Error    string        `json:"error,omitempty"`
	Results  []Result      `json:"results,omitempty"`
}

// Counts are the findings by severity, the part the service can read.
// Unchecked counts the package lists with an error (not collected, not
// matched, or a release without advisories), so that zero findings does
// not read as a clean server when a list was not checked.
type Counts struct {
	Critical  int `json:"critical"`
	High      int `json:"high"`
	Medium    int `json:"medium"`
	Low       int `json:"low"`
	Unknown   int `json:"unknown"`
	Fixable   int `json:"fixable"`
	Unchecked int `json:"unchecked"`
	KEV       int `json:"kev"` // with a CVE in the CISA KEV list
}

func (c Counts) Total() int { return c.Critical + c.High + c.Medium + c.Low + c.Unknown }

// Count counts the findings of the targets the way the server page does;
// kev is the CISA KEV list (Client.KEVList).
func Count(targets []Target, kev map[string]bool) Counts {
	var c Counts
	for _, t := range targets {
		if t.Error != "" {
			c.Unchecked++
		}
		for _, r := range t.Results {
			for _, f := range r.Vulnerabilities {
				switch strings.ToUpper(f.Severity) {
				case "CRITICAL":
					c.Critical++
				case "HIGH":
					c.High++
				case "MEDIUM":
					c.Medium++
				case "LOW":
					c.Low++
				default:
					c.Unknown++
				}
				if f.FixedVersion != "" {
					c.Fixable++
				}
				if kev[f.VulnerabilityID] {
					c.KEV++
				}
			}
		}
	}
	return c
}

type component struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
	PURL    string `json:"purl"`
}

func components(sbom json.RawMessage) []component {
	var doc struct {
		Components []component `json:"components"`
	}
	json.Unmarshal(sbom, &doc)
	return doc.Components
}

// release is the Linux release of a package list ("debian:13.2"), or "".
func release(sbom json.RawMessage) string {
	for _, c := range components(sbom) {
		if c.Type == "operating-system" && c.Name != "" {
			return c.Name + ":" + c.Version
		}
	}
	return ""
}

// Needs lists the Linux releases ("debian:13.2") and package URL types ("npm")
// of the package lists: the parts of the advisory database to download.
func Needs(sboms []report.SBOM) (releases, types []string) {
	rel, typ := map[string]bool{}, map[string]bool{}
	for _, s := range sboms {
		if len(s.SBOM) == 0 || s.Error != "" {
			continue
		}
		for _, c := range components(s.SBOM) {
			if c.Type == "operating-system" && c.Name != "" {
				rel[c.Name+":"+c.Version] = true
			}
			if t, ok := strings.CutPrefix(c.PURL, "pkg:"); ok {
				if i := strings.IndexByte(t, '/'); i > 0 {
					typ[t[:i]] = true
				}
			}
		}
	}
	for r := range rel {
		releases = append(releases, r)
	}
	for t := range typ {
		types = append(types, t)
	}
	sort.Strings(releases)
	sort.Strings(types)
	return releases, types
}

// Matcher runs Trivy against the advisory part in DB (the cache directory
// that holds db/trivy.db). Covered holds the releases of the part; the
// system packages of other releases are noted as not checked.
type Matcher struct {
	Bin     string
	DB      string
	Covered map[string]bool
	Timeout time.Duration // per package list
}

// Targets matches every package list of the report. A list that Trivy cannot
// read keeps its error and no results.
func (m Matcher) Targets(sboms []report.SBOM) []Target {
	out := make([]Target, 0, len(sboms))
	for _, s := range sboms {
		t := Target{Kind: s.Kind, Target: s.Target, Image: s.Image, Format: s.Format, Error: s.Error}
		if len(s.SBOM) > 0 && s.Error == "" {
			results, osInfo, err := m.match(s.SBOM)
			if err == nil {
				t.OS, t.Packages = osInfo, enrich(results, s.Kind, readSBOMInfo(s.SBOM))
			}
			if err != nil {
				t.Error = "the vulnerability match failed: " + report.Printable(err.Error())
			} else if rel := release(s.SBOM); rel != "" && !m.Covered[rel] {
				family, version, _ := strings.Cut(rel, ":")
				t.Error = report.Printable(fmt.Sprintf("the system packages were not checked: Vulnpocalypse does not have the advisories of %s %s", family, version))
			}
			t.Results = results
		}
		out = append(out, t)
	}
	return out
}

func (m Matcher) match(sbom json.RawMessage) ([]Result, *OS, error) {
	dir, err := os.MkdirTemp("", "match-")
	if err != nil {
		return nil, nil, err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "packages.cdx.json")
	if err := os.WriteFile(file, sbom, 0o600); err != nil {
		return nil, nil, err
	}
	timeout := m.Timeout
	if timeout == 0 {
		timeout = 10 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	args := []string{"sbom", "--cache-dir", m.DB, "--format", "json", "--scanners", "vuln", "--quiet",
		"--offline-scan", "--skip-db-update", "--skip-java-db-update",
		"--skip-version-check", "--disable-telemetry", "--cache-backend", "memory", file}
	hostfs.Say("run %s %s", m.Bin, strings.Join(args, " "))
	cmd := exec.CommandContext(ctx, m.Bin, args...)
	cmd.Env = append(os.Environ(), "TMPDIR="+dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	// Trivy writes descriptions and references as well; the decoder keeps
	// only the fields of Finding.
	var doc struct {
		Metadata struct {
			OS *OS `json:"OS"`
		} `json:"Metadata"`
		Results []struct {
			Result
			Vulnerabilities []trivyFinding `json:"Vulnerabilities"`
		} `json:"Results"`
	}
	decodeErr := json.NewDecoder(stdout).Decode(&doc)
	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return nil, nil, fmt.Errorf("trivy timed out after %s", timeout)
	}
	if waitErr != nil {
		lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
		return nil, nil, fmt.Errorf("trivy: %v: %s", waitErr, report.Clip(lines[len(lines)-1], 300))
	}
	if decodeErr != nil {
		return nil, nil, fmt.Errorf("read the trivy result: %w", decodeErr)
	}
	results := make([]Result, 0, len(doc.Results))
	for _, r := range doc.Results {
		res := Result{Target: r.Target, Class: r.Class, Type: r.Type, Vulnerabilities: make([]Finding, 0, len(r.Vulnerabilities))}
		for _, v := range r.Vulnerabilities {
			f := v.Finding
			if f.Title == "" && v.Description != "" {
				f.Title = clip(v.Description, 200)
			}
			if v.DataSource != nil {
				f.DataSource = v.DataSource.Name
				if f.SeveritySource == "" {
					f.SeveritySource = v.DataSource.ID
				}
			}
			f.CVSSScore, f.CVSSSource = bestCVSS(v)
			f.bomRef = v.PkgIdentifier.BOMRef
			res.Vulnerabilities = append(res.Vulnerabilities, f)
		}
		results = append(results, res)
	}
	return results, doc.Metadata.OS, nil
}

// bestCVSS is the score of NVD, else the first source with a score (by
// name); CVSS 4.0 before 3.x.
func bestCVSS(v trivyFinding) (float64, string) {
	pick := func(k string) (float64, bool) {
		c, ok := v.CVSS[k]
		if !ok {
			return 0, false
		}
		if c.V40Score > 0 {
			return c.V40Score, true
		}
		return c.V3Score, c.V3Score > 0
	}
	if s, ok := pick("nvd"); ok {
		return s, "nvd"
	}
	keys := make([]string, 0, len(v.CVSS))
	for k := range v.CVSS {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if s, ok := pick(k); ok {
			return s, k
		}
	}
	return 0, ""
}

// enrich adds what the package list tells about the package of each
// finding: the source package of an OS package, whether a language package
// is indirect and which packages pull it in, and the OS package that ships
// a program of the host. It returns the number of components.
func enrich(results []Result, kind string, info sbomInfo) int {
	for i := range results {
		r := &results[i]
		osPkgs := r.Class == "os-pkgs"
		part := strings.TrimPrefix(r.Target, "/")
		for j := range r.Vulnerabilities {
			f := &r.Vulnerabilities[j]
			ref := f.bomRef
			if osPkgs {
				f.SrcName = info.src[f.PkgName]
				continue
			}
			f.Indirect = info.indirect[ref]
			f.Parents = info.parents[ref]
			if kind == "host" {
				f.Owner = info.owner[part]
			}
		}
	}
	return info.components
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
