package report

import (
	"io"
	"strings"
	"unicode/utf8"
)

// control tells whether r is a control character a terminal may act on: C0
// (except newline and tab), DEL and C1. Escape sequences start with one.
func control(r rune) bool {
	return r < 0x20 && r != '\n' && r != '\t' || r == 0x7f || r >= 0x80 && r <= 0x9f
}

// Printable removes control characters (also newline and tab) and invalid
// UTF-8 from s. Process names from /proc/*/comm, which any local user sets,
// pass through it before they are used.
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if control(r) || r == '\n' || r == '\t' || r == utf8.RuneError {
			return -1
		}
		return r
	}, s)
}

// TermWriter returns a writer that drops control characters other than
// newline and tab, and replaces invalid UTF-8 with "?". Text from the answer of
// the service, process names and file contents of the host reach the terminal
// of the admin only through it, so they cannot send escape sequences (colors,
// window titles, clipboard writes).
func TermWriter(w io.Writer) io.Writer { return &termWriter{w: w} }

type termWriter struct {
	w    io.Writer
	rest []byte // an incomplete UTF-8 sequence at the end of the last write
}

func (t *termWriter) Write(p []byte) (int, error) {
	b := append(t.rest, p...)
	t.rest = nil
	// keep a rune that is cut at the end for the next write
	for i := len(b) - 1; i >= 0 && i >= len(b)-utf8.UTFMax; i-- {
		if utf8.RuneStart(b[i]) {
			if !utf8.FullRune(b[i:]) {
				t.rest = append([]byte{}, b[i:]...)
				b = b[:i]
			}
			break
		}
	}
	out := make([]byte, 0, len(b))
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		switch {
		case r == utf8.RuneError && size == 1:
			out = append(out, '?')
		case !control(r):
			out = append(out, b[:size]...)
		}
		b = b[size:]
	}
	if _, err := t.w.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}
