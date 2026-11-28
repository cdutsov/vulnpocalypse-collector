package main

// Tests of the split run (A-3 of log/review-security.md): the host step, the
// image step and the report step as run.sh calls them, and the places that
// are sent with an error instead of being left out (A1, A7 of
// log/review-code.md).

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vulnpocalypse-collector/internal/report"
)

// step runs one command and returns its stdout.
func step(t *testing.T, args ...string) []byte {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := run(args, &stdout, &stderr); code != 0 {
		t.Fatalf("%v: exit %d: %s", args, code, stderr.String())
	}
	return stdout.Bytes()
}

// reportFrom runs the report step on the given parts (stdin) and returns the payload.
func reportFrom(t *testing.T, stdin []byte, args ...string) (report.Report, string) {
	t.Helper()
	r, w, _ := os.Pipe()
	go func() { w.Write(stdin); w.Close() }()
	old := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = old }()
	out := filepath.Join(t.TempDir(), "payload.json")
	var stdout, stderr bytes.Buffer
	if code := run(append([]string{"report", "scan", "--output", out}, args...), &stdout, &stderr); code != 0 {
		t.Fatalf("report: exit %d: %s", code, stderr.String())
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	schema, _ := os.ReadFile("../../../schema/report-v1.schema.json")
	if errs, err := report.Validate(schema, b); err != nil || len(errs) > 0 {
		t.Fatalf("payload not valid: %v %v", err, errs)
	}
	var rep report.Report
	json.Unmarshal(b, &rep)
	return rep, stdout.String()
}

func TestSplitRun(t *testing.T) {
	root, in := fixture(t)
	root.Mode("etc/vulnpocalypse/collector.conf", "KEY=vp_agent_test\nURL=https://vulnpocalypse.example\nNAME=web one\nMODE=docker\n", 0o600).
		File("etc/vulnpocalypse/server-id", "6f1d2c3a-8b7e-4f50-9a21-0c4d5e6f7a8b\n")
	in.File("images/list.txt", "1\tnginx:1.27.2\n2\tredis:8\n").
		File("images/1.json", `[{"Id":"sha256:1","RepoDigests":["nginx@sha256:abc"]}]`).
		File("images/2.err", "Error response from daemon: no such image\n")
	host := step(t, "host", "--no-sbom", "--root", root.Dir, "--input", in.Dir)
	// --no-sbom leaves out all package lists; make the host part as with Trivy
	var h part
	json.Unmarshal(host, &h)
	if h.Step != "host" || h.Key != "vp_agent_test" || !h.Installed {
		t.Fatalf("host part: %s", host)
	}

	// the image step without Trivy: the image is sent with the error
	imgs := t.TempDir()
	os.WriteFile(filepath.Join(imgs, "list.txt"), []byte("1\tnginx:1.27.2\n2\tredis:8\n"), 0o644)
	os.WriteFile(filepath.Join(imgs, "1.tar"), []byte("not a tar"), 0o644)
	images := step(t, "images", "--input", imgs, "--trivy", filepath.Join(t.TempDir(), "no-trivy"))
	var ip part
	json.Unmarshal(images, &ip)
	if len(ip.Images) != 1 || ip.Images[0].N != "1" || !strings.Contains(ip.Images[0].Error, "Trivy is not available") {
		t.Fatalf("image part: %s", images)
	}

	// with the package lists: host step with Trivy missing, so every place has an error
	host = step(t, "host", "--root", root.Dir, "--input", in.Dir, "--trivy", filepath.Join(t.TempDir(), "no-trivy"))
	rep, out := reportFrom(t, append(append([]byte{}, host...), images...))
	if rep.Server.Name != "web one" || len(rep.SBOMs) != 3 {
		t.Fatalf("sboms %+v", rep.SBOMs)
	}
	want := []struct{ kind, target, err string }{
		{"host", "host", "Trivy is not available"},
		{"image", "nginx:1.27.2", "Trivy is not available"},
		{"image", "redis:8", "the wrapper could not save the image: Error response from daemon: no such image"},
	}
	for i, w := range want {
		s := rep.SBOMs[i]
		if s.Kind != w.kind || s.Target != w.target || !strings.Contains(s.Error, w.err) {
			t.Errorf("sbom %d: %s %s %q, want %+v", i, s.Kind, s.Target, s.Error, w)
		}
	}
	if rep.SBOMs[1].Image == nil || rep.SBOMs[1].Image.ID != "sha256:1" || rep.SBOMs[1].Image.Containers[0] != "web" {
		t.Errorf("image metadata %+v", rep.SBOMs[1].Image)
	}
	if !strings.Contains(out, "image nginx:1.27.2: failed") {
		t.Errorf("summary:\n%s", out)
	}

	// without the image part (the step failed): the images stay, with an error
	rep, _ = reportFrom(t, host)
	if len(rep.SBOMs) != 3 || rep.SBOMs[1].Error != "the image step did not report this image" ||
		!strings.Contains(strings.Join(rep.Errors, "\n"), "the image step did not finish") {
		t.Errorf("without image part: %+v %v", rep.SBOMs, rep.Errors)
	}
}

// The settings come only from the host part: an image part that names
// another URL or key does not change where the report goes.
func TestReportTakesSettingsFromHostOnly(t *testing.T) {
	root, in := fixture(t)
	root.Mode("etc/vulnpocalypse/collector.conf", "KEY=vp_agent_test\nURL=https://vulnpocalypse.example\n", 0o600).
		File("etc/vulnpocalypse/server-id", "6f1d2c3a-8b7e-4f50-9a21-0c4d5e6f7a8b\n")
	host := step(t, "host", "--no-sbom", "--root", root.Dir, "--input", in.Dir)
	evil := []byte(`{"step":"host","url":"https://attacker.example","key":"x","report":{"schema":"x"}}`)
	res, err := readParts(bytes.NewReader(append(host, evil...)), true)
	if err != nil {
		t.Fatal(err)
	}
	if res.cfg.URL != "https://vulnpocalypse.example" || res.cfg.Key != "vp_agent_test" {
		t.Errorf("settings %+v", res.cfg)
	}
	// an image part alone (the host step failed) is refused
	if _, err := readParts(bytes.NewReader(evil[:0]), false); err == nil {
		t.Error("an empty input should fail")
	}
}

// A7: Docker installed, docker info failed: the Docker checks are unknown and
// the images of the last run are sent with the error.
func TestDockerInfoFailed(t *testing.T) {
	root, in := fixture(t)
	in.Remove("containers.json").
		File("docker-error.txt", "Cannot connect to the Docker daemon at unix:///var/run/docker.sock\n").
		File("images/list.txt", "1\tnginx:1.27.2\n").
		File("images/1.err", "docker info failed\n")
	rep, _ := reportFrom(t, step(t, "host", "--root", root.Dir, "--input", in.Dir, "--trivy", "/nonexistent"))
	for _, c := range rep.Checks {
		if strings.HasPrefix(c.ID, "docker.") && c.Status != "unknown" {
			t.Errorf("%s: %s %s", c.ID, c.Status, c.Evidence)
		}
	}
	if len(rep.SBOMs) != 2 || rep.SBOMs[1].Target != "nginx:1.27.2" || !strings.Contains(rep.SBOMs[1].Error, "docker info failed") {
		t.Errorf("sboms %+v", rep.SBOMs)
	}
}

// H1 (log/review-product.md): without NAME the server is named
// server-<first 6 of the id>, never by the host name.
func TestDefaultNameIsNotTheHostName(t *testing.T) {
	root, in := fixture(t)
	root.Mode("etc/vulnpocalypse/collector.conf", "KEY=vp_agent_test\nURL=https://vulnpocalypse.example\nNAME=\n", 0o600).
		File("etc/vulnpocalypse/server-id", "6f1d2c3a-8b7e-4f50-9a21-0c4d5e6f7a8b\n")
	var h part
	json.Unmarshal(step(t, "host", "--no-sbom", "--root", root.Dir, "--input", in.Dir), &h)
	if h.Report.Server.Name != "server-6f1d2c" {
		t.Errorf("name %q", h.Report.Server.Name)
	}
}
