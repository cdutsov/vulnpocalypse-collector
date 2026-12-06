package match

import (
	"encoding/json"
	"testing"
)

// enrich: the source package of an OS finding, an indirect npm package with
// the package that pulls it in, the OS package of a program of the host.
func TestEnrich(t *testing.T) {
	sbom := `{"components":[
		{"bom-ref":"deb-1","type":"library","name":"libssl3","properties":[{"name":"aquasecurity:trivy:PkgType","value":"debian"},{"name":"aquasecurity:trivy:SrcName","value":"openssl"}]},
		{"bom-ref":"deb-2","type":"library","name":"docker-ce","properties":[{"name":"aquasecurity:trivy:PkgType","value":"debian"}]},
		{"bom-ref":"app","type":"application","name":"srv/app/package-lock.json","components":[
			{"bom-ref":"npm-express","type":"library","name":"express","properties":[{"name":"aquasecurity:trivy:PkgType","value":"npm"}]},
			{"bom-ref":"npm-qs","type":"library","name":"qs","properties":[{"name":"aquasecurity:trivy:PkgType","value":"npm"}]}]},
		{"bom-ref":"bin","type":"application","name":"usr/bin/dockerd","components":[
			{"bom-ref":"go-stdlib","type":"library","name":"stdlib","properties":[{"name":"aquasecurity:trivy:PkgType","value":"gobinary"}]}]}],
		"dependencies":[{"ref":"app","dependsOn":["npm-express"]},{"ref":"npm-express","dependsOn":["npm-qs"]}]}`
	results := []Result{
		{Target: "web-1 (debian 13.2)", Class: "os-pkgs", Type: "debian", Vulnerabilities: []Finding{{PkgName: "libssl3", bomRef: "deb-1"}}},
		{Target: "/srv/app/package-lock.json", Class: "lang-pkgs", Type: "npm", Vulnerabilities: []Finding{{PkgName: "qs", bomRef: "npm-qs"}, {PkgName: "express", bomRef: "npm-express"}}},
		{Target: "usr/bin/dockerd", Class: "lang-pkgs", Type: "gobinary", Vulnerabilities: []Finding{{PkgName: "stdlib", bomRef: "go-stdlib"}}},
	}
	if n := enrich(results, "host", readSBOMInfo(json.RawMessage(sbom))); n != 7 {
		t.Errorf("%d components, want 7", n)
	}
	if f := results[0].Vulnerabilities[0]; f.SrcName != "openssl" {
		t.Errorf("os finding %+v", f)
	}
	if qs, ex := results[1].Vulnerabilities[0], results[1].Vulnerabilities[1]; !qs.Indirect || len(qs.Parents) != 1 || qs.Parents[0] != "express" || ex.Indirect {
		t.Errorf("npm findings %+v %+v", qs, ex)
	}
	if f := results[2].Vulnerabilities[0]; f.Owner != "docker-ce" {
		t.Errorf("program finding %+v", f)
	}
}
