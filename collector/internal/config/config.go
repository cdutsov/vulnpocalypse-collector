// Package config reads /etc/vulnpocalypse/collector.conf: KEY=value lines. The file
// is read as data; a shell never runs it.
package config

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"strings"
	"syscall"
)

// Config holds the settings of collector.conf.
type Config struct {
	Key           string   // API key of scope collector (KEY)
	URL           string   // base URL of the service (URL)
	Name          string   // server name shown in the dashboard (NAME)
	Mode          string   // docker or binary (MODE)
	Paths         []string // app directories with lockfiles (PATHS)
	Images        string   // all, none or a list (IMAGES); the wrapper uses it
	ExcludeImages []string // images the wrapper does not save (EXCLUDE_IMAGES)
}

// Parse reads the KEY=value lines of collector.conf. Empty lines and lines
// starting with # are skipped; values may be in single or double quotes.
func Parse(b []byte) (Config, error) {
	c := Config{Images: "all"}
	sc := bufio.NewScanner(bytes.NewReader(b))
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return c, fmt.Errorf("line %d: expected KEY=value", n)
		}
		k = strings.TrimSpace(k)
		v = unquote(strings.TrimSpace(v))
		switch k {
		case "KEY":
			c.Key = v
		case "URL":
			c.URL = strings.TrimRight(v, "/")
		case "NAME":
			c.Name = v
		case "MODE":
			c.Mode = v
		case "PATHS":
			c.Paths = list(v)
		case "IMAGES":
			if v != "" {
				c.Images = v
			}
		case "EXCLUDE_IMAGES":
			c.ExcludeImages = list(v)
		case "RECIPIENT":
			// before 0.6.0: the public findings key of the measured worker;
			// the report key of the account comes from the service now
		default:
			// unknown settings are allowed, so an older collector reads a newer file
		}
	}
	return c, sc.Err()
}

func unquote(v string) string {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	return v
}

// list splits on commas and spaces.
func list(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' })
}

// CheckFile refuses a collector.conf that a user other than root may have
// changed: one writable by group or others, or (when the collector runs as root)
// owned by another user. Such a file could send the key and the report to
// another URL or point PATHS at any directory.
func CheckFile(fi os.FileInfo) error {
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("mode %o: group or others may write it (chmod 600 and check its content)", fi.Mode().Perm())
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 && st.Uid != 0 {
		return fmt.Errorf("owned by user %d, not root (chown root:root, chmod 600 and check its content)", st.Uid)
	}
	return nil
}

// KeyHint is the start of the key, safe to print.
func (c Config) KeyHint() string {
	if len(c.Key) <= 8 {
		return "(set)"
	}
	return c.Key[:8] + "…"
}
