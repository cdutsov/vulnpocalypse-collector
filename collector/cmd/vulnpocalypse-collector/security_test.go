package main

// Regression tests for findings of the phase 3 reviews (log/review-security.md).

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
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

// A-7: escape sequences in the answer of the service and in process names
// do not reach the terminal.
func TestSendOutputWithoutControlCharacters(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, `{"id":3,"server":{"id":1,"name":"web\u001b]52;c;QUJD\u0007"},"dashboard_url":"https://x.example/\u001b[2J","warnings":["w\u009b31m"]}`)
	})}
	go srv.Serve(ln)
	defer srv.Close()

	root, in := fixture(t)
	root.Mode("etc/vulnpocalypse/collector.conf", "KEY=vp_agent_test\nURL=http://"+ln.Addr().String()+"\nNAME=web\nMODE=binary\n", 0o600).
		File("etc/vulnpocalypse/server-id", "6f1d2c3a-8b7e-4f50-9a21-0c4d5e6f7a8b\n")
	in.File("ss.txt", "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"ss\x1b[31mhd\",pid=7,fd=3)) ino:1001 sk:1 <->")
	var stdout, stderr bytes.Buffer
	code := run([]string{"send", "--no-sbom", "--root", root.Dir, "--input", in.Dir, "--state", filepath.Join(t.TempDir(), "s")}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit %d: %s %s", code, stdout.String(), stderr.String())
	}
	out := stdout.String() + stderr.String()
	if strings.ContainsAny(out, "\x1b\x07\u009b") {
		t.Errorf("control characters in the output: %q", out)
	}
	if !strings.Contains(out, "report 3 of server web]52;c;QUJD") || !strings.Contains(out, "ss[31mhd 22/tcp") {
		t.Errorf("output: %s", out)
	}
}
