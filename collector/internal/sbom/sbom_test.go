package sbom

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"vulnpocalypse-collector/internal/testroot"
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

func TestTrivyImageErrorReportsDockerArchiveFailure(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "trivy")
	script := `#!/bin/sh
cat >&2 <<'EOF'
FATAL image scan error: unable to initialize archive image: 2 errors occurred:
        * unable to open /images/5.tar as a Docker image: file blobs/sha256/abc not found in tar
        * unable to open /images/5.tar as an OCI Image: stat /images/5.tar/index.json: not a directory
EOF
exit 1
`
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := (Trivy{Bin: bin, TmpDir: t.TempDir()}).Image("/images/5.tar")
	want := "unable to open /images/5.tar as a Docker image: file blobs/sha256/abc not found in tar"
	if err == nil || !strings.HasSuffix(err.Error(), want) {
		t.Fatalf("Image error = %v, want suffix %q", err, want)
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

// Review 2026-11-27 engine 1: signed Debian kernel images get the source
// package linux with the version of the image package (the Debian tracker
// lists the kernel CVEs under linux, not linux-signed-amd64). Names and
// versions of trixie, bookworm and trixie-backports; linux-signed-5.10-amd64
// is the signed kernel of buster LTS, whose CVEs the tracker lists under
// linux-5.10.
func TestKernelSource(t *testing.T) {
	src := func(name, version string) []property {
		ps := []property{{"aquasecurity:trivy:PkgType", "debian"}, {"aquasecurity:trivy:SrcName", name}}
		if version != "" {
			ps = append(ps, property{"aquasecurity:trivy:SrcVersion", version})
		}
		return ps
	}
	deb := func(name, version string) string {
		return "pkg:deb/debian/" + name + "@" + version + "?arch=amd64&distro=debian-13.8"
	}
	linux := func(name, version, release string) []property {
		ps := []property{{"aquasecurity:trivy:PkgType", "debian"}, {"aquasecurity:trivy:SrcName", name}, {"aquasecurity:trivy:SrcVersion", version}}
		if release != "" {
			ps = append(ps, property{"aquasecurity:trivy:SrcRelease", release})
		}
		return ps
	}
	for _, tc := range []struct {
		name, version, purl string
		in, want            []property
	}{
		{"linux-image-6.1.0-17-amd64", "6.1.69-1", deb("linux-image-6.1.0-17-amd64", "6.1.69-1"),
			src("linux-signed-amd64", "6.1.69+1"), linux("linux", "6.1.69", "1")},
		{"linux-image-6.12.115+deb13.1-cloud-amd64", "6.12.115-2", deb("linux-image-6.12.115%2Bdeb13.1-cloud-amd64", "6.12.115-2"),
			src("linux-signed-amd64", "6.12.115+2"), linux("linux", "6.12.115", "2")},
		{"linux-image-6.16.12+deb13-arm64", "6.16.12-1~bpo13+1", deb("linux-image-6.16.12%2Bdeb13-arm64", "6.16.12-1~bpo13+1"),
			src("linux-signed-arm64", "6.16.12+1~bpo13+1"), linux("linux", "6.16.12", "1~bpo13+1")},
		{"linux-image-5.10.0-0.deb10.30-amd64", "5.10.218-1~deb10u1", deb("linux-image-5.10.0-0.deb10.30-amd64", "5.10.218-1~deb10u1"),
			src("linux-signed-5.10-amd64", "5.10.218+1~deb10u1"), linux("linux-5.10", "5.10.218", "1~deb10u1")},
		// meta packages, images that are built from linux, Ubuntu
		{"linux-image-amd64", "6.12.118-1", deb("linux-image-amd64", "6.12.118-1"),
			src("linux-signed-amd64", "6.12.118+1"), src("linux-signed-amd64", "6.12.118+1")},
		{"linux-image-6.12.113+deb13-amd64-unsigned", "6.12.113-1", deb("linux-image-6.12.113%2Bdeb13-amd64-unsigned", "6.12.113-1"),
			linux("linux", "6.12.113", "1"), linux("linux", "6.12.113", "1")},
		{"linux-image-6.8.0-49-generic", "6.8.0-49.49", "pkg:deb/ubuntu/linux-image-6.8.0-49-generic@6.8.0-49.49?arch=amd64&distro=ubuntu-24.04",
			src("linux-signed", "6.8.0-49.49"), src("linux-signed", "6.8.0-49.49")},
		{"linux-headers-6.12.113+deb13-amd64", "6.12.113-1", deb("linux-headers-6.12.113%2Bdeb13-amd64", "6.12.113-1"),
			linux("linux", "6.12.113", "1"), linux("linux", "6.12.113", "1")},
	} {
		if got := kernelSource(tc.name, tc.version, tc.purl, tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n got %v\nwant %v", tc.name, got, tc.want)
		}
	}
	// through Minimise, with the module label of an RPM package (engine 2)
	in := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
	 {"bom-ref":"a","type":"library","name":"linux-image-6.1.0-17-amd64","version":"6.1.69-1","purl":"pkg:deb/debian/linux-image-6.1.0-17-amd64@6.1.69-1?arch=amd64&distro=debian-12.4",
	  "properties":[{"name":"aquasecurity:trivy:SrcName","value":"linux-signed-amd64"},{"name":"aquasecurity:trivy:SrcVersion","value":"6.1.69+1"}]},
	 {"bom-ref":"b","type":"library","name":"nodejs","version":"1:18.14.2-2.module+el9.2.0+18157+e1f1b4b0",
	  "properties":[{"name":"aquasecurity:trivy:SrcName","value":"nodejs"},{"name":"aquasecurity:trivy:Modularitylabel","value":"nodejs:18:9020020230223143515:rhel9"}]}]}`
	min, _, err := Minimise([]byte(in), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`{"name":"aquasecurity:trivy:SrcName","value":"linux"},{"name":"aquasecurity:trivy:SrcVersion","value":"6.1.69"},{"name":"aquasecurity:trivy:SrcRelease","value":"1"}`,
		`{"name":"aquasecurity:trivy:Modularitylabel","value":"nodejs:18:9020020230223143515:rhel9"}`} {
		if !strings.Contains(string(min), want) {
			t.Errorf("%s missing: %s", want, min)
		}
	}
}

// TestTrivyStartsInRoot: Trivy 0.76.2 applies the relative --skip-dirs of a
// rootfs scan of / only when it starts in /. From /root it scanned all of /
// and stopped at a Java archive; as an ordinary user it could not start in a
// directory closed to that user.
func TestTrivyStartsInRoot(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "trivy")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho \"Version: $(pwd)\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	wd, _ := os.Getwd()
	defer os.Chdir(wd)
	os.Chdir(dir)
	v, err := Trivy{Bin: bin}.Version()
	if err != nil || v != "/" {
		t.Errorf("Trivy started in %q (%v), want /", v, err)
	}
}
