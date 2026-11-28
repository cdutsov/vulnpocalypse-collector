package main

import (
	"bytes"
	"io"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestTTYChoice(t *testing.T) {
	cases := []struct {
		env          map[string]string
		terminal     bool
		color, ascii bool
	}{
		{map[string]string{}, false, false, false},                                         // the daily timer, tests
		{map[string]string{"TERM": "xterm-256color"}, true, true, false},                   // a person at a terminal
		{map[string]string{"TERM": "xterm-256color", "NO_COLOR": "1"}, true, false, false}, // no-color.org
		{map[string]string{"TERM": "dumb"}, true, false, false},
		{map[string]string{"TERM": "linux"}, true, true, true}, // the Linux console font lacks the braille signs
		{map[string]string{"VULNPOCALYPSE_COLOR": "1"}, false, true, false},
		{map[string]string{"VULNPOCALYPSE_COLOR": "ascii"}, false, true, true},
		{map[string]string{"VULNPOCALYPSE_COLOR": "0", "TERM": "xterm"}, true, false, false},
	}
	for _, c := range cases {
		tt := newTTY(io.Discard, io.Discard, io.Discard, func(k string) string { return c.env[k] }, c.terminal)
		if tt.color != c.color || tt.ascii != c.ascii {
			t.Errorf("%v terminal=%v: color %v ascii %v, want %v %v", c.env, c.terminal, tt.color, tt.ascii, c.color, c.ascii)
		}
	}
}

// With colors, the summary has our SGR codes, and text from the host still
// cannot bring its own escape sequences.
func TestColorSummary(t *testing.T) {
	root, in := fixture(t)
	// a host file with an escape sequence: an OSC 52 clipboard write and a color
	root.File("etc/os-release", "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian \x1b]52;c;ZWNobyBoaQ==\x07\x1b[31m12\"\n")
	t.Setenv("VULNPOCALYPSE_COLOR", "1")
	var stdout, stderr bytes.Buffer
	if code := run([]string{"scan", "--no-sbom", "--root", root.Dir, "--input", in.Dir}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	s := stdout.String()
	if !strings.Contains(s, "\x1b[1;31mFAIL   \x1b[0m") || !strings.Contains(s, "\x1b[36mServer     \x1b[0m") {
		t.Errorf("colors missing:\n%q", s)
	}
	// every escape is one of ours: ESC [ digits and ; then m
	for _, m := range regexp.MustCompile(`\x1b.{0,8}`).FindAllString(s, -1) {
		if !regexp.MustCompile(`^\x1b\[[0-9;]+m`).MatchString(m) {
			t.Errorf("foreign escape sequence %q in\n%q", m, s)
		}
	}
	if strings.Contains(s, "\x1b[31m12") || strings.Contains(s, "52;c;") && strings.Contains(s, "\x1b]") {
		t.Errorf("the escape sequence of the host file reached the terminal:\n%q", s)
	}
	// the text without the codes is the plain summary
	plain := regexp.MustCompile(`\x1b\[[0-9;]+m`).ReplaceAllString(s, "")
	if !strings.Contains(plain, "FAIL    ssh.password_auth: PasswordAuthentication yes") || !strings.Contains(plain, "Nothing was sent. scan --dry-run prints the payload; send sends it.") {
		t.Errorf("plain text of the colored summary:\n%s", plain)
	}
}

func TestSpinner(t *testing.T) {
	var spin bytes.Buffer
	tt := &tty{raw: io.Discard, w: io.Discard, spinW: &spin, color: true}
	stop := tt.spin("Sending \x1b[2Jthe report")
	time.Sleep(250 * time.Millisecond)
	stop()
	stop() // a second call does nothing
	s := spin.String()
	if !strings.Contains(s, "⠋") || !strings.Contains(s, "the report \x1b[2m0s") || !strings.HasSuffix(s, "\r\x1b[K\x1b[?25h") {
		t.Errorf("spinner output %q", s)
	}
	if strings.Contains(s, "\x1b[2J") {
		t.Error("the label brought its own escape sequence")
	}
	// without colors (timer, pipes) the spinner does not write
	var none bytes.Buffer
	(&tty{spinW: &none}).spin("x")()
	if none.Len() != 0 {
		t.Errorf("spinner without colors wrote %q", none.String())
	}
}
