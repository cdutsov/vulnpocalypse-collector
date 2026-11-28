package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	c, err := Parse([]byte(`# settings
KEY=vp_agent_0123456789abcdef
URL="https://vulnpocalypse.example/"
NAME='web 1'
MODE=docker
PATHS=/srv/app, /opt/tool
IMAGES=
EXCLUDE_IMAGES=postgres:17 redis:8
NEWER_SETTING=ignored
`))
	if err != nil {
		t.Fatal(err)
	}
	want := Config{Key: "vp_agent_0123456789abcdef", URL: "https://vulnpocalypse.example", Name: "web 1", Mode: "docker",
		Paths: []string{"/srv/app", "/opt/tool"}, Images: "all", ExcludeImages: []string{"postgres:17", "redis:8"}}
	if !reflect.DeepEqual(c, want) {
		t.Errorf("got %+v\nwant %+v", c, want)
	}
	if c.KeyHint() != "vp_agent…" {
		t.Errorf("key hint %q", c.KeyHint())
	}
	if _, err := Parse([]byte("KEY\n")); err == nil {
		t.Error("a line without = should fail")
	}
}

// A-9 (log/review-security.md): a collector.conf that others may write is refused.
func TestCheckFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "collector.conf")
	for mode, ok := range map[os.FileMode]bool{0o600: true, 0o640: true, 0o644: true, 0o620: false, 0o602: false, 0o666: false} {
		os.WriteFile(p, []byte("KEY=x\n"), 0o600)
		os.Chmod(p, mode)
		fi, _ := os.Stat(p)
		if err := CheckFile(fi); (err == nil) != ok {
			t.Errorf("mode %o: %v", mode, err)
		}
	}
	if os.Geteuid() == 0 {
		os.Chmod(p, 0o600)
		os.Chown(p, 1000, 1000)
		fi, _ := os.Stat(p)
		if err := CheckFile(fi); err == nil || !strings.Contains(err.Error(), "owned by user 1000") {
			t.Errorf("owner 1000: %v", err)
		}
	}
}
