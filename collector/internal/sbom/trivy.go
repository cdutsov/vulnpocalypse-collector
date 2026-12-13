// Package sbom makes the package lists (CycloneDX SBOMs) with Trivy and
// shortens them to what vulnerability matching needs.
package sbom

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"vulnpocalypse-collector/internal/hostfs"
)

// Trivy runs the trivy binary. Every run is offline: Trivy does not download
// databases, does not look up packages on the internet, does not check for a
// newer version and does not send usage data. Without --scanners, the
// CycloneDX format lists packages only (no vulnerability scan here; the
// service matches the list).
type Trivy struct {
	Bin     string
	TmpDir  string        // parent of the throwaway cache directory
	Timeout time.Duration // per scan
}

var offline = []string{
	"--format", "cyclonedx", "--quiet",
	"--offline-scan", "--skip-db-update", "--skip-java-db-update", "--skip-check-update",
	"--skip-version-check", "--disable-telemetry", "--cache-backend", "memory",
	// The jar analyzer of Trivy needs the Trivy Java database (about 1 GB) and
	// stops the whole scan without it, so Java archives are skipped here.
	"--skip-files", "**/*.jar", "--skip-files", "**/*.war", "--skip-files", "**/*.ear", "--skip-files", "**/*.par",
}

// Version returns the Trivy version ("0.75.0").
func (t Trivy) Version() (string, error) {
	cmd := exec.Command(t.Bin, "--version")
	cmd.Dir = "/" // as in run: the directory of the caller may be closed to this user
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s --version: %w", t.Bin, err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(line, "Version: "); ok {
			return strings.TrimSpace(v), nil
		}
	}
	return "", fmt.Errorf("%s --version: no version line", t.Bin)
}

func (t Trivy) run(args ...string) ([]byte, error) {
	cache, err := os.MkdirTemp(t.TmpDir, "trivy-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(cache)
	timeout := t.Timeout
	if timeout == 0 {
		timeout = 30 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	full := append([]string{args[0], "--cache-dir", cache}, offline...)
	full = append(full, args[1:]...)
	hostfs.Say("run %s %s", t.Bin, shortArgs(full))
	cmd := exec.CommandContext(ctx, t.Bin, full...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.Env = append(os.Environ(), "TMPDIR="+cache)
	// Trivy 0.76.2 applies the relative --skip-dirs of a rootfs scan of /
	// only when it starts in /: from another directory it scanned all of /
	// and stopped at the first Java archive. The daily timer starts in /;
	// a run by hand from /root did not.
	cmd.Dir = "/"
	// Trivy ends with the collector (time limit of a step)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Run(); err != nil {
		msg := trivyError(stderr.String())
		if ctx.Err() != nil {
			msg = "timed out after " + timeout.String()
		}
		return nil, fmt.Errorf("trivy %s: %v: %s", args[0], err, msg)
	}
	return stdout.Bytes(), nil
}

// shortArgs prints the command line without the long list of skipped paths.
func shortArgs(a []string) string {
	var out []string
	skips := 0
	for i := 0; i < len(a); i++ {
		if (a[i] == "--skip-dirs" || a[i] == "--skip-files") && i+1 < len(a) && !strings.HasPrefix(a[i+1], "**/") {
			skips++
			i++
			continue
		}
		out = append(out, a[i])
	}
	s := strings.Join(out, " ")
	if skips > 0 {
		s += fmt.Sprintf(" (and %d --skip-dirs/--skip-files for paths outside the package databases)", skips)
	}
	return s
}

func trivyError(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	message := strings.TrimSpace(lines[len(lines)-1])
	// If Trivy tries an OCI layout directory after a Docker tar fails,
	// the directory error hides the reason the archive could not be opened.
	if strings.Contains(message, " as an OCI Image: ") && strings.HasSuffix(message, ": not a directory") {
		for _, line := range lines[:len(lines)-1] {
			reason, ok := strings.CutPrefix(strings.TrimSpace(line), "* unable to open ")
			if ok && strings.Contains(reason, " as a Docker image: ") {
				message = "unable to open " + reason
				break
			}
		}
	}
	return message[:min(len(message), 300)]
}

// HostAllow lists the paths of the host the host SBOM is made from: the
// release files, the package databases and /usr (programs and libraries
// installed with or without the package manager). Everything else is skipped.
var HostAllow = []string{
	"etc/os-release", "etc/debian_version", "etc/lsb-release", "etc/alpine-release", "etc/apk/repositories",
	"etc/redhat-release", "etc/centos-release", "etc/rocky-release", "etc/almalinux-release",
	"etc/system-release", "etc/fedora-release", "etc/oracle-release", "etc/SuSE-release", "etc/photon-release",
	"usr", "var/lib/dpkg", "var/lib/rpm", "lib/apk/db",
}

// HostSkip lists paths inside HostAllow that the host SBOM leaves out: the
// collector and its Trivy binary (binary mode). Their updates come with the collector.
var HostSkip = []string{"usr/local/lib/vulnpocalypse"}

// Host makes the SBOM of the host packages.
func (t Trivy) Host(f hostfs.FS) ([]byte, error) {
	dirs, files, err := SkipList(f.Root, HostAllow)
	if err != nil {
		return nil, err
	}
	for _, p := range HostSkip {
		if _, err := os.Stat(filepath.Join(f.Root, p)); err == nil {
			dirs = append(dirs, p)
		}
	}
	args := []string{"rootfs"}
	for _, d := range dirs {
		args = append(args, "--skip-dirs", d)
	}
	for _, p := range files {
		args = append(args, "--skip-files", p)
	}
	return t.run(append(args, f.Root)...)
}

// Image makes the SBOM of an image saved with docker save.
func (t Trivy) Image(tar string) ([]byte, error) {
	return t.run("image", "--input", tar)
}

// Path makes the SBOM of the lockfiles below an app directory.
func (t Trivy) Path(dir string) ([]byte, error) {
	return t.run("fs", "--pkg-types", "library", "--skip-dirs", "**/node_modules", "--skip-dirs", "**/.git", dir)
}

// SkipList walks only the directories on the way to the allowed paths and
// returns, relative to root, every directory and file to skip.
func SkipList(root string, allow []string) (dirs, files []string, err error) {
	allowed := map[string]bool{}
	for _, a := range allow {
		allowed[path.Clean(a)] = true
	}
	onWay := func(p string) bool {
		for a := range allowed {
			if strings.HasPrefix(a, p+"/") {
				return true
			}
		}
		return false
	}
	var walk func(rel string) error
	walk = func(rel string) error {
		ents, err := os.ReadDir(filepath.Join(root, rel))
		if err != nil {
			if rel == "" {
				return err
			}
			return nil
		}
		for _, e := range ents {
			p := path.Join(rel, e.Name())
			switch {
			case allowed[p]:
			case e.IsDir() && onWay(p):
				if err := walk(p); err != nil {
					return err
				}
			case e.IsDir():
				dirs = append(dirs, escapeGlob(p))
			default:
				files = append(files, escapeGlob(p))
			}
		}
		return nil
	}
	err = walk("")
	sort.Strings(dirs)
	sort.Strings(files)
	return dirs, files, err
}

// escapeGlob escapes the characters Trivy reads as glob syntax.
func escapeGlob(p string) string {
	var b strings.Builder
	for _, r := range p {
		if strings.ContainsRune(`*?[]{}\`, r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}
