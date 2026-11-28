// Package hostfs reads files of the host below a root directory: / for the
// binary, /host in the container. Absolute symbolic links are resolved inside
// the root, as if the collector ran in a chroot, so /host/etc/os-release ->
// /usr/lib/os-release reads /host/usr/lib/os-release.
package hostfs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// Explain prints one line per step when --explain is set. Nil prints nothing.
var Explain func(format string, args ...any)

// Say prints a step line through Explain.
func Say(format string, args ...any) {
	if Explain != nil {
		Explain(format, args...)
	}
}

// FS is the host file system below Root. Label prefixes the paths in the
// --explain lines ("wrapper output" for the input directory).
type FS struct {
	Root  string
	Label string
}

// New returns the file system below root ("/" when empty).
func New(root string) FS {
	if root == "" {
		root = "/"
	}
	return FS{Root: filepath.Clean(root)}
}

// Host is the path on this machine of a host path, with symbolic links
// resolved inside the root. A missing file gives the joined path and the error.
func (f FS) Host(p string) (string, error) {
	p = path.Clean("/" + p)
	if f.Root == "/" {
		return p, nil
	}
	// resolve component by component; absolute link targets restart at the root
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	cur := "/"
	hops := 0
	for i := 0; i < len(parts); i++ {
		if parts[i] == "" || parts[i] == "." {
			continue
		}
		if parts[i] == ".." {
			cur = path.Dir(cur)
			continue
		}
		next := path.Join(cur, parts[i])
		real := filepath.Join(f.Root, next)
		fi, err := os.Lstat(real)
		if err != nil {
			return filepath.Join(f.Root, p), err
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			cur = next
			continue
		}
		hops++
		if hops > 40 {
			return real, errors.New("too many symbolic links")
		}
		target, err := os.Readlink(real)
		if err != nil {
			return real, err
		}
		rest := parts[i+1:]
		if strings.HasPrefix(target, "/") {
			cur = "/"
		}
		parts = append(strings.Split(strings.TrimPrefix(target, "/"), "/"), rest...)
		i = -1
	}
	return filepath.Join(f.Root, cur), nil
}

// ReadFile reads a host file.
func (f FS) ReadFile(p string) ([]byte, error) {
	real, err := f.Host(p)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(real)
	if err == nil {
		if f.Label != "" {
			Say("read %s %s", f.Label, p)
		} else {
			Say("read %s", p)
		}
	}
	return b, err
}

// ReadString reads a small host file and trims spaces at both ends.
func (f FS) ReadString(p string) (string, error) {
	b, err := f.ReadFile(p)
	return strings.TrimSpace(string(b)), err
}

// Stat returns the file info of a host path (links followed inside the root).
func (f FS) Stat(p string) (fs.FileInfo, error) {
	real, err := f.Host(p)
	if err != nil {
		return nil, err
	}
	return os.Stat(real)
}

// Lstat returns the file info of a host path without following the last link.
func (f FS) Lstat(p string) (fs.FileInfo, error) {
	dir, err := f.Host(path.Dir(path.Clean("/" + p)))
	if err != nil {
		return nil, err
	}
	return os.Lstat(filepath.Join(dir, path.Base(p)))
}

// Readlink returns the target of a host symbolic link.
func (f FS) Readlink(p string) (string, error) {
	dir, err := f.Host(path.Dir(path.Clean("/" + p)))
	if err != nil {
		return "", err
	}
	return os.Readlink(filepath.Join(dir, path.Base(p)))
}

// Exists tells whether a host path exists.
func (f FS) Exists(p string) bool {
	_, err := f.Stat(p)
	return err == nil
}

// ReadDir lists a host directory, sorted by name.
func (f FS) ReadDir(p string) ([]fs.DirEntry, error) {
	real, err := f.Host(p)
	if err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(real)
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	return ents, err
}

// Glob returns the host paths matching a pattern in its last element only
// (for example /etc/ssh/sshd_config.d/*.conf), sorted.
func (f FS) Glob(pattern string) ([]string, error) {
	dir, base := path.Split(path.Clean("/" + pattern))
	ents, err := f.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range ents {
		ok, err := path.Match(base, e.Name())
		if err != nil {
			return nil, fmt.Errorf("pattern %s: %w", pattern, err)
		}
		if ok {
			out = append(out, path.Join(dir, e.Name()))
		}
	}
	return out, nil
}
