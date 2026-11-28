package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"vulnpocalypse-collector/internal/report"
)

// Colors and a spinner for a person at a terminal.
//
// run.sh sets VULNPOCALYPSE_COLOR, because the steps in containers cannot see the
// terminal: 1 for colors with Unicode signs, ascii for colors with ASCII
// signs, 0 for plain text. Without it the collector looks at its own stdout, NO_COLOR
// and TERM. The daily timer and the tests get plain text.
//
// The escape codes are ours and go straight to the terminal. All text goes
// through report.TermWriter, which drops the control characters of host
// files, process names and the answer of the service, so none of them can
// send an escape sequence of its own.

// SGR codes of the summary.
const (
	sgrBold    = "1"
	sgrDim     = "2"
	sgrRed     = "1;31"
	sgrGreen   = "32"
	sgrYellow  = "33"
	sgrMagenta = "35"
	sgrCyan    = "36"
	sgrLink    = "4;36"
)

type tty struct {
	raw   io.Writer // the terminal: escape codes only
	w     io.Writer // report.TermWriter around raw: all text
	spinW io.Writer // stderr for the spinner (raw)
	color bool
	ascii bool
}

// newTTY decides on colors from VULNPOCALYPSE_COLOR, NO_COLOR and TERM; terminal
// tells whether stdout is a terminal.
func newTTY(raw, filtered, spin io.Writer, getenv func(string) string, terminal bool) *tty {
	t := &tty{raw: raw, w: filtered, spinW: spin}
	switch getenv("VULNPOCALYPSE_COLOR") {
	case "0", "never":
	case "1", "always":
		t.color = true
	case "ascii":
		t.color, t.ascii = true, true
	default:
		term := getenv("TERM")
		t.color = terminal && getenv("NO_COLOR") == "" && term != "" && term != "dumb"
		t.ascii = term == "linux"
	}
	return t
}

// isTerminal reports whether w is a terminal (a character device).
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func (t *tty) printf(format string, a ...any) { fmt.Fprintf(t.w, format, a...) }

// paint prints the text in the color of sgr (plain without colors).
func (t *tty) paint(sgr, format string, a ...any) {
	if !t.color {
		t.printf(format, a...)
		return
	}
	io.WriteString(t.raw, "\x1b["+sgr+"m")
	t.printf(format, a...)
	io.WriteString(t.raw, "\x1b[0m")
}

// label prints the left column of the summary.
func (t *tty) label(s string) {
	t.paint(sgrCyan, "%-11s", s)
	t.printf(" ")
}

// sign is a status sign before a line: the Unicode one, or the ASCII one on
// terminals that may not show it. Plain text does not have signs.
func (t *tty) sign(sgr, unicode, ascii string) {
	if !t.color {
		return
	}
	s := unicode
	if t.ascii {
		s = ascii
	}
	t.paint(sgr, "%s ", s)
}

// commands prints s with the parts in backticks as commands: in color
// without the backticks, plain as they are.
func (t *tty) commands(sgr, s string) {
	if !t.color {
		t.printf("%s", s)
		return
	}
	for i, part := range strings.Split(s, "`") {
		if i%2 == 1 {
			t.paint(sgrBold, "%s", part)
		} else {
			t.paint(sgr, "%s", part)
		}
	}
}

// statusColor is the color of a check status.
func statusColor(status string) string {
	switch status {
	case report.Fail:
		return sgrRed
	case report.Warn:
		return sgrYellow
	case report.Unknown:
		return sgrMagenta
	case report.Pass:
		return sgrGreen
	}
	return sgrDim
}

// spin shows the label with a turning sign and the seconds so far on stderr
// until the returned function is called; that function clears the line. It
// does nothing without colors, so logs stay plain.
func (t *tty) spin(label string) (stop func()) {
	if !t.color {
		return func() {}
	}
	frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	if t.ascii {
		frames = []string{"-", "\\", "|", "/"}
	}
	label = report.Printable(label)
	done, finished := make(chan struct{}), make(chan struct{})
	start := time.Now()
	go func() {
		defer close(finished)
		tick := time.NewTicker(100 * time.Millisecond)
		defer tick.Stop()
		io.WriteString(t.spinW, "\x1b[?25l") // hide the cursor
		for i := 0; ; i++ {
			fmt.Fprintf(t.spinW, "\r\x1b[36m%s\x1b[0m %s \x1b[2m%ds\x1b[0m\x1b[K", frames[i%len(frames)], label, int(time.Since(start).Seconds()))
			select {
			case <-done:
				io.WriteString(t.spinW, "\r\x1b[K\x1b[?25h")
				return
			case <-tick.C:
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(done)
			<-finished
		})
	}
}
