package main

// Regression tests for findings of the phase 3 reviews (log/review-security.md).

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"
)

// A-1: run.sh and install.sh name the same image, by its digest.
func TestImagePinnedByDigest(t *testing.T) {
	inst, _ := os.ReadFile("../../install.sh")
	runSh, _ := os.ReadFile("../../run.sh")
	re := regexp.MustCompile(`(?m)^IMAGE=(\$\{VULNPOCALYPSE_IMAGE:-)?([^}\s]+)\}?$`)
	a, b := re.FindSubmatch(inst), re.FindSubmatch(runSh)
	if a == nil || b == nil {
		t.Fatal("IMAGE= is missing in install.sh or run.sh")
	}
	if string(a[2]) != string(b[2]) {
		t.Errorf("install.sh pulls %s, run.sh runs %s", a[2], b[2])
	}
	if !regexp.MustCompile(`^[a-z0-9./:-]+@sha256:[0-9a-f]{64}$`).Match(b[2]) {
		t.Errorf("run.sh: %s is not pinned by digest", b[2])
	}
}

// A-7: escaped process names do not reach the terminal.
func TestProcessOutputWithoutControlCharacters(t *testing.T) {
	root, in := fixture(t)
	in.File("ss.txt", "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"ss\x1b[31mhd\",pid=7,fd=3)) ino:1001 sk:1 <->")
	var stdout, stderr bytes.Buffer
	code := run([]string{"scan", "--no-sbom", "--root", root.Dir, "--input", in.Dir}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit %d: %s %s", code, stdout.String(), stderr.String())
	}
	out := stdout.String() + stderr.String()
	if strings.ContainsAny(out, "\x1b\x07\u009b") || !strings.Contains(out, "ss[31mhd 22/tcp") {
		t.Errorf("output: %s", out)
	}
}
