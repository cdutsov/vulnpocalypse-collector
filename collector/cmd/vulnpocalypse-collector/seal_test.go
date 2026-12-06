package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vulnpocalypse-collector/internal/confidential"
	"vulnpocalypse-collector/internal/report"
	"vulnpocalypse-collector/internal/upload"
)

// TestSealReport: the collector downloads the advisories of its releases and
// package types and the KEV list, matches with Trivy (a stand-in here), and
// seals the findings to the report key of the account.
func TestSealReport(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var query string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k" {
			http.Error(w, "key", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v2/report-key":
			json.NewEncoder(w).Encode(map[string]string{"key": base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())})
		case "/api/v2/kev":
			io.WriteString(w, `{"cves":["CVE-2025-1","CVE-2021-44228"]}`)
		case "/api/v2/advisory-db":
			query = r.URL.RawQuery
			w.Header().Set("Covered-Releases", "debian:13.2")
			gz := gzip.NewWriter(w)
			tw := tar.NewWriter(gz)
			for name, data := range map[string]string{"db/trivy.db": "bolt", "db/metadata.json": `{"Version":2,"UpdatedAt":"2026-12-05T13:13:38Z"}`} {
				tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg})
				io.WriteString(tw, data)
			}
			tw.Close()
			gz.Close()
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	// Trivy: checks that the database is in the cache directory, prints a result
	bin := filepath.Join(t.TempDir(), "trivy")
	script := `#!/bin/sh
while [ $# -gt 0 ]; do
	case $1 in
	--cache-dir) db=$2 ;;
	--skip-check-update) echo "unknown flag: $1" >&2; exit 1 ;;
	esac
	shift
done
[ "$(cat "$db/db/trivy.db")" = bolt ] || exit 3
echo '{"Metadata":{"OS":{"Family":"debian","Name":"13.2"}},"Results":[{"Target":"web-1 (debian 13.2)","Class":"os-pkgs","Type":"debian","Vulnerabilities":[` +
		`{"VulnerabilityID":"CVE-2025-1","PkgName":"openssl","InstalledVersion":"3.5.1-1","FixedVersion":"3.5.4-1","Severity":"HIGH","Description":"a flaw","References":["https://x.invalid"],` +
		`"DataSource":{"ID":"debian","Name":"Debian Security Tracker"},"CVSS":{"ghsa":{"V3Score":7.1},"nvd":{"V3Score":7.5}}},` +
		`{"VulnerabilityID":"CVE-2025-2","PkgName":"zlib","InstalledVersion":"1","Severity":"LOW","Title":"zlib: other"}]}]}'
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	sbom := `{"bomFormat":"CycloneDX","components":[{"type":"operating-system","name":"debian","version":"13.2"},` +
		`{"type":"library","name":"openssl","purl":"pkg:deb/debian/openssl@3.5.1-1",` +
		`"properties":[{"name":"aquasecurity:trivy:PkgType","value":"debian"},{"name":"aquasecurity:trivy:SrcName","value":"openssl-src"}]},{"type":"library","name":"lodash","purl":"pkg:npm/lodash@4.17.20"}]}`
	res := &result{}
	res.rep.Server.ID = "a348e65e-62e2-4780-af01-b4818e93640b"
	fedora := `{"bomFormat":"CycloneDX","components":[{"type":"operating-system","name":"fedora","version":"41"}]}`
	res.rep.SBOMs = []report.SBOM{{Kind: "host", Target: "web-1", Format: "cyclonedx", SBOM: json.RawMessage(sbom)},
		{Kind: "image", Target: "broken", Error: "no packages"}, {Kind: "image", Target: "fedora:41", Format: "cyclonedx", SBOM: json.RawMessage(fedora)}}
	c := upload.Client{URL: srv.URL, Key: "k", UserAgent: "test"}
	counts, body, err := sealReport(context.Background(), c, options{trivy: bin}, res)
	if err != nil {
		t.Fatal(err)
	}
	if query != "release=debian%3A13.2&release=fedora%3A41&type=deb&type=npm" {
		t.Errorf("advisory query %q", query)
	}
	if counts.High != 2 || counts.Low != 2 || counts.Fixable != 2 || counts.Total() != 4 || counts.Unchecked != 2 || counts.KEV != 2 {
		t.Errorf("counts %+v", counts)
	}
	var sent struct {
		Report confidential.Envelope `json:"report"`
		Key    []byte                `json:"key"`
		Counts map[string]int        `json:"counts"`
		DB     string                `json:"db_updated_at"`
	}
	if err := json.Unmarshal(body, &sent); err != nil || !bytes.Equal(sent.Key, key.PublicKey().Bytes()) || sent.Counts["high"] != 2 || sent.Counts["kev"] != 2 || sent.DB != "2026-12-05T13:13:38Z" {
		t.Fatalf("body %s: %v", body, err)
	}
	gz, err := confidential.Open(key, sent.Report, confidential.Report)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	plain, _ := io.ReadAll(zr)
	for _, leak := range []string{"pkg:npm/lodash", "References", `"CVSS":{`, `"sboms":[`} {
		if strings.Contains(string(plain), leak) {
			t.Errorf("the sealed report holds %s: %s", leak, plain)
		}
	}
	var opened struct {
		Targets []struct {
			Target  string `json:"target"`
			Error   string `json:"error"`
			OS       map[string]any `json:"os"`
			Packages int            `json:"packages"`
			Results []struct {
				Vulnerabilities []map[string]any `json:"Vulnerabilities"`
			} `json:"results"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(plain, &opened); err != nil || len(opened.Targets) != 3 || opened.Targets[0].Error != "" || opened.Targets[1].Error != "no packages" ||
		!strings.Contains(opened.Targets[2].Error, "does not have the advisories of fedora 41") {
		t.Fatalf("opened %s: %v", plain, err)
	}
	if f := opened.Targets[0].Results[0].Vulnerabilities[0]; f["Title"] != "a flaw" || f["FixedVersion"] != "3.5.4-1" ||
		f["SrcName"] != "openssl-src" || f["SeveritySource"] != "debian" || f["DataSource"] != "Debian Security Tracker" ||
		f["CVSSScore"] != 7.5 || f["CVSSSource"] != "nvd" {
		t.Errorf("finding %v", f)
	}
	if o := opened.Targets[0].OS; o == nil || o["family"] != "debian" || o["name"] != "13.2" || opened.Targets[0].Packages != 3 {
		t.Errorf("place %+v", opened.Targets[0])
	}
}
