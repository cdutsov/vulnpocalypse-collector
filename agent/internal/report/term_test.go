package report

import (
	"strings"
	"testing"
)

// A-7 (log/review-security.md): control characters do not reach the terminal.
func TestTermWriterDropsControlCharacters(t *testing.T) {
	var b strings.Builder
	w := TermWriter(&b)
	// an OSC 52 clipboard write, a CSI color, a C1 CSI (U+009B), a carriage
	// return, DEL, an invalid byte, and a rune cut between two writes
	in := "a\x1b]52;c;QUJD\x07b\x1b[31mc\u009b2Jd\r\x7fe\xff fé\n\tg"
	cut := strings.Index(in, "é") + 1
	w.Write([]byte(in[:cut]))
	w.Write([]byte(in[cut:]))
	if got, want := b.String(), "a]52;c;QUJDb[31mc2Jde? fé\n\tg"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := Printable("ss\x1b[2Jhd\n"); got != "ss[2Jhd" {
		t.Errorf("Printable: %q", got)
	}
}
