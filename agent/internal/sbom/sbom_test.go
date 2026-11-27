package sbom

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"vulnpocalypse-agent/internal/testroot"
)

const full = `{
 "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
 "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:x", "version": 1,
 "metadata": {"timestamp": "2026-11-26T02:30:24+00:00", "tools": {"components": [{"type": "application", "name": "trivy", "version": "0.75.0"}]},
  "component": {"bom-ref": "aaaa-root", "type": "container", "name": "alpine:3.24.3",
   "properties": [{"name": "aquasecurity:trivy:ImageID", "value": "sha256:abc"}, {"name": "aquasecurity:trivy:DiffID", "value": "sha256:def"},
    {"name": "aquasecurity:trivy:RepoTag", "value": "alpine:3.24.3"}, {"name": "aquasecurity:trivy:SchemaVersion", "value": "2"}]}},
 "components": [
  {"bom-ref": "pkg:apk/alpine/busybox@1.37.0-r30?arch=x86_64&distro=3.24.3", "type": "library", "name": "busybox", "version": "1.37.0-r30",
   "supplier": {"name": "Sören Tempel"}, "licenses": [{"license": {"id": "GPL-2.0-only"}}],
   "hashes": [{"alg": "SHA-1", "content": "0123"}],
   "purl": "pkg:apk/alpine/busybox@1.37.0-r30?arch=x86_64&distro=3.24.3",
   "properties": [{"name": "aquasecurity:trivy:LayerDiffID", "value": "sha256:def"}, {"name": "aquasecurity:trivy:PkgID", "value": "busybox@1.37.0-r30"},
    {"name": "aquasecurity:trivy:PkgType", "value": "alpine"}, {"name": "aquasecurity:trivy:SrcName", "value": "busybox"},
    {"name": "aquasecurity:trivy:SrcVersion", "value": "1.37.0-r30"}, {"name": "aquasecurity:trivy:FilePath", "value": "lib/apk/db/installed"}]},
  {"bom-ref": "os-ref", "type": "operating-system", "name": "alpine", "version": "3.24.3",
   "properties": [{"name": "aquasecurity:trivy:Class", "value": "os-pkgs"}, {"name": "aquasecurity:trivy:Type", "value": "alpine"}]},
  {"bom-ref": "pkg:npm/%40babel/core@7.0.0", "type": "library", "group": "@babel", "name": "core", "version": "7.0.0", "purl": "pkg:npm/%40babel/core@7.0.0",
   "properties": [{"name": "aquasecurity:trivy:PkgType", "value": "node-pkg"}]}
 ],
 "dependencies": [
  {"ref": "aaaa-root", "dependsOn": ["os-ref"]},
  {"ref": "os-ref", "dependsOn": ["pkg:apk/alpine/busybox@1.37.0-r30?arch=x86_64&distro=3.24.3"]},
  {"ref": "pkg:apk/alpine/busybox@1.37.0-r30?arch=x86_64&distro=3.24.3", "dependsOn": []}
 ]
}`

func TestMinimise(t *testing.T) {
	min, n, err := Minimise([]byte(full), "")
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Errorf("components %d", n)
	}
	s := string(min)
	for _, gone := range []string{"supplier", "licenses", "hashes", "FilePath", "LayerDiffID", "DiffID", "timestamp", "serialNumber", "tools", "$schema", "Sören"} {
		if strings.Contains(s, gone) {
			t.Errorf("%s should be dropped: %s", gone, s)
		}
	}
	for _, kept := range []string{`"group":"@babel"`, `"purl":"pkg:apk/alpine/busybox@1.37.0-r30?arch=x86_64&distro=3.24.3"`,
		"aquasecurity:trivy:SrcName", "aquasecurity:trivy:ImageID", "aquasecurity:trivy:RepoTag", "aquasecurity:trivy:Class", `"type":"operating-system"`} {
		if !strings.Contains(s, kept) {
			t.Errorf("%s should be kept: %s", kept, s)
		}
	}
	var b bom
	if err := json.Unmarshal(min, &b); err != nil {
		t.Fatal(err)
	}
	if b.Metadata.Component.BOMRef != "1" || b.Components[0].BOMRef != "2" || b.Components[1].BOMRef != "3" {
		t.Errorf("refs not renumbered: %s", s)
	}
	want := []dependency{{Ref: "1", DependsOn: []string{"3"}}, {Ref: "3", DependsOn: []string{"2"}}}
	if !reflect.DeepEqual(b.Dependencies, want) {
		t.Errorf("dependencies %+v", b.Dependencies)
	}
	total, types := Summary(min)
	if total != 2 || types["apk"] != 1 || types["npm"] != 1 {
		t.Errorf("summary %d %v", total, types)
	}
	if lbl, _, _ := Minimise([]byte(full), "host"); !strings.Contains(string(lbl), `"name":"host"`) {
		t.Error("label not applied")
	}
	if _, _, err := Minimise([]byte(`{"bomFormat":"SPDX"}`), ""); err == nil {
		t.Error("not CycloneDX should fail")
	}
}

func TestSkipList(t *testing.T) {
	r := testroot.New(t).
		File("etc/os-release", "").File("etc/shadow", "").File("etc/ssh/sshd_config", "").
		File("usr/bin/ls", "").File("var/lib/dpkg/status", "").File("var/lib/docker/x", "").
		File("var/log/syslog", "").File("srv/app/a", "").File("proc/1/comm", "").File("home/u/[x]", "")
	dirs, files, err := SkipList(r.Dir, HostAllow)
	if err != nil {
		t.Fatal(err)
	}
	wantDirs := []string{"etc/ssh", "home", "proc", "srv", "var/lib/docker", "var/log"}
	if !reflect.DeepEqual(dirs, wantDirs) {
		t.Errorf("dirs %v", dirs)
	}
	if !reflect.DeepEqual(files, []string{"etc/shadow"}) {
		t.Errorf("files %v", files)
	}
	os.MkdirAll(filepath.Join(r.Dir, "o[1]"), 0o755)
	dirs, _, _ = SkipList(r.Dir, HostAllow)
	if !slices.Contains(dirs, `o\[1\]`) {
		t.Errorf("glob characters not escaped: %v", dirs)
	}
}

// A-9 (log/review-security.md): an application component (a lockfile or
// binary that Trivy names by its path) keeps only its file name.
func TestMinimiseDropsPathsOfApplications(t *testing.T) {
	in := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
	 {"bom-ref":"a","type":"application","name":"home/alice/client-acme/package-lock.json","properties":[{"name":"aquasecurity:trivy:Type","value":"npm"}]},
	 {"bom-ref":"b","type":"application","name":"usr/local/bin/dockerd"},
	 {"bom-ref":"c","type":"library","name":"lodash","version":"4.17.20"}]}`
	min, _, err := Minimise([]byte(in), "")
	if err != nil {
		t.Fatal(err)
	}
	s := string(min)
	if strings.Contains(s, "alice") || strings.Contains(s, "usr/local") || !strings.Contains(s, `"name":"package-lock.json"`) || !strings.Contains(s, `"name":"dockerd"`) {
		t.Errorf("names: %s", s)
	}
}
