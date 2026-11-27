// Package testroot builds small host file systems for tests.
package testroot

import (
	"os"
	"path/filepath"
	"testing"
)

// Root is a directory that stands for the host /.
type Root struct {
	T   testing.TB
	Dir string
}

// New makes an empty root in a temporary directory.
func New(t testing.TB) *Root {
	return &Root{T: t, Dir: t.TempDir()}
}

// File writes a file with mode 0644.
func (r *Root) File(p, content string) *Root { return r.Mode(p, content, 0o644) }

// Mode writes a file with the given mode.
func (r *Root) Mode(p, content string, mode os.FileMode) *Root {
	r.T.Helper()
	full := filepath.Join(r.Dir, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		r.T.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), mode); err != nil {
		r.T.Fatal(err)
	}
	if err := os.Chmod(full, mode); err != nil {
		r.T.Fatal(err)
	}
	return r
}

// Remove deletes a file.
func (r *Root) Remove(p string) *Root {
	r.T.Helper()
	if err := os.Remove(filepath.Join(r.Dir, p)); err != nil {
		r.T.Fatal(err)
	}
	return r
}

// Dir makes a directory.
func (r *Root) Mkdir(p string) *Root {
	r.T.Helper()
	if err := os.MkdirAll(filepath.Join(r.Dir, p), 0o755); err != nil {
		r.T.Fatal(err)
	}
	return r
}

// Link makes a symbolic link at p pointing to target.
func (r *Root) Link(p, target string) *Root {
	r.T.Helper()
	full := filepath.Join(r.Dir, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		r.T.Fatal(err)
	}
	if err := os.Symlink(target, full); err != nil {
		r.T.Fatal(err)
	}
	return r
}

// Chown changes the owner of a file (tests run as root in the Go container).
func (r *Root) Chown(p string, uid, gid int) *Root {
	r.T.Helper()
	if err := os.Lchown(filepath.Join(r.Dir, p), uid, gid); err != nil {
		r.T.Skipf("chown needs root: %v", err)
	}
	return r
}
