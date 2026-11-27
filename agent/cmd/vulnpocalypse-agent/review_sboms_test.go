package main

// Phase 3 code review (log/review-code.md, A1): a regression test.

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// When `trivy --version` fails (binary missing, not executable, broken
// download), the report goes out without any package list. The service
// matches the places of the latest snapshot and resolves every finding of a
// place that is not in it, so one bad run marks every host and image finding
// as resolved (and the next good run brings them back as new). A failed host
// or image scan inside the loop is sent as an SBOM entry with "error", which
// the service treats as "keep the earlier findings"; this path should do the
// same.
func TestReviewTrivyMissingDropsPlaces(t *testing.T) {
	root, in := fixture(t)
	in.File("images/list.txt", "1\tnginx:1.27.2\n").File("images/1.tar", "not a real tar")
	out := filepath.Join(t.TempDir(), "payload.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", "--dry-run", "--root", root.Dir, "--input", in.Dir, "--output", out,
		"--trivy", filepath.Join(t.TempDir(), "no-trivy")}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		SBOMs []struct {
			Kind   string `json:"kind"`
			Target string `json:"target"`
			Error  string `json:"error"`
		} `json:"sboms"`
		Errors []string `json:"errors"`
	}
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	for _, s := range p.SBOMs {
		if s.Error != "" {
			kinds[s.Kind] = true
		}
	}
	if !kinds["host"] || !kinds["image"] {
		t.Errorf("Trivy failed, the report has %d package lists (%+v), errors %q: the host and the image should be sent with an error",
			len(p.SBOMs), p.SBOMs, p.Errors)
	}
}
