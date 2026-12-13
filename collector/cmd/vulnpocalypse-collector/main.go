// Command vulnpocalypse-collector collects the package lists and local check
// results of a Linux server and sends them to Vulnpocalypse once a day.
//
//	vulnpocalypse-collector scan [--dry-run] [--output FILE] [--explain]   collect, print a summary
//	vulnpocalypse-collector send [--dry-run] [--explain]                   collect and send
//	vulnpocalypse-collector checks                                         local checks only
//	vulnpocalypse-collector version
//
// The wrapper run.sh splits a run in three steps, each its own process (or
// container), so no process both reads the host and parses image content or
// talks to the network:
//
//	vulnpocalypse-collector host [--root DIR --input DIR]    host files and checks, no network; JSON on stdout
//	vulnpocalypse-collector images --input DIR               image tars only, unprivileged, no network; JSON on stdout
//	vulnpocalypse-collector report scan|send [FLAGS] <parts  the two results on stdin: summary, send
//
// It reads files below --root (/ for the binary, /host in the container) and
// the files the wrapper run.sh made in --input. It writes only to --state
// (the last payload and answer) and to a temporary directory. It sends one
// HTTPS POST to the URL of collector.conf.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"vulnpocalypse-collector/internal/checks"
	"vulnpocalypse-collector/internal/confidential"
	"vulnpocalypse-collector/internal/hostfs"
	"vulnpocalypse-collector/internal/match"
	"vulnpocalypse-collector/internal/report"
	"vulnpocalypse-collector/internal/sbom"
	"vulnpocalypse-collector/internal/upload"
)

// version is set at build time: -ldflags "-X main.version=0.2.3".
var version = "0.2.3-dev"

const usage = `Usage: vulnpocalypse-collector COMMAND [FLAGS]

Commands:
  scan      collect and print a summary; nothing is sent
  send      collect and send the report to the URL of collector.conf
  checks    run the local checks only and print them
  version   print the versions of the collector and Trivy
  login     sign in for install.sh: prints the link to confirm on stderr and the
            new collector key on stdout (--url, --name)

Steps of run.sh (each one process):
  host      the host part (files, checks, host and PATHS package lists) as JSON on stdout
  images    the package lists of the image tars in --input as JSON on stdout
  report scan|send   reads the two parts on stdin, prints the summary, sends

Flags:
  --dry-run        print the payload and a summary instead of sending (scan, send)
  --output FILE    also write the payload as JSON to FILE (scan, send)
  --explain        print each step as it happens (on stderr)
  --config FILE    settings (default: <root>/etc/vulnpocalypse/collector.conf)
  --root DIR       the host file system (default /; the container uses /host)
  --input DIR      files the wrapper run.sh made on the host (command output, image tars)
  --state DIR      state directory for the collector (default /var/lib/vulnpocalypse)
  --trivy PATH     the Trivy binary (default /usr/local/lib/vulnpocalypse/trivy or trivy on PATH)
  --mode MODE      docker or binary, as reported (default: MODE of collector.conf)
  --url URL        the service (login)
  --name NAME      the name of the server for the sign-in page (login)
  --time-limit D   stop after this time (for example 30m); 0 for none
  --without-root   run.sh ran without root (the report says so)
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stdout, usage)
		return 0
	}
	cmd := args[0]
	rest := args[1:]
	if cmd == "login" {
		return runLogin(rest, stdout, stderr)
	}
	reportCmd := ""
	if cmd == "report" {
		if len(rest) == 0 || (rest[0] != "scan" && rest[0] != "send") {
			fmt.Fprintln(stderr, "usage: vulnpocalypse-collector report scan|send")
			return 2
		}
		reportCmd, rest = rest[0], rest[1:]
	}
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	var o options
	fs.BoolVar(&o.dryRun, "dry-run", false, "")
	fs.StringVar(&o.output, "output", "", "")
	fs.BoolVar(&o.explain, "explain", false, "")
	fs.StringVar(&o.config, "config", "", "")
	fs.StringVar(&o.root, "root", "/", "")
	fs.StringVar(&o.input, "input", "", "")
	fs.StringVar(&o.state, "state", "/var/lib/vulnpocalypse", "")
	fs.StringVar(&o.trivy, "trivy", "", "")
	fs.StringVar(&o.mode, "mode", "", "")
	fs.DurationVar(&o.timeLimit, "time-limit", 0, "")
	fs.BoolVar(&o.noSBOM, "no-sbom", false, "") // tests: skip Trivy
	fs.BoolVar(&o.withoutRoot, "without-root", false, "")
	var schemaFile string
	fs.StringVar(&schemaFile, "schema", "", "") // validate
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	rawStdout, rawStderr := stdout, stderr
	switch cmd {
	case "scan", "send", "checks", "version", "report":
		// text from the service, process names and host files reach the
		// terminal without control characters (escape sequences)
		stdout, stderr = report.TermWriter(stdout), report.TermWriter(stderr)
	case "host", "images":
		stderr = report.TermWriter(stderr) // stdout is the JSON for the report step
	}
	// colors and the spinner (tty.go); the --explain lines would break the spinner line
	t := newTTY(rawStdout, stdout, rawStderr, os.Getenv, isTerminal(rawStdout))
	if o.explain {
		t.spinW = io.Discard
	}
	et := *t // the same colors on stderr
	et.raw, et.w = rawStderr, stderr
	if o.explain {
		hostfs.Explain = func(format string, a ...any) {
			fmt.Fprintf(stderr, "· "+format+"\n", a...)
		}
	}
	switch cmd {
	case "host", "images", "report":
		hostfs.Say("%s step: user %d, group %d", cmd, os.Getuid(), os.Getgid())
	}
	if o.timeLimit > 0 {
		// a hard stop, also when a scan hangs; Trivy runs are killed with the collector
		limit := o.timeLimit
		time.AfterFunc(limit, func() {
			fmt.Fprintf(stderr, "vulnpocalypse-collector %s: time limit of %s reached, stopped\n", cmd, limit)
			os.Exit(3)
		})
	}
	switch cmd {
	case "version":
		fmt.Fprintf(stdout, "vulnpocalypse-collector %s\n", version)
		if tv, err := (sbom.Trivy{Bin: trivyBin(o.trivy)}).Version(); err == nil {
			fmt.Fprintf(stdout, "trivy %s\n", tv)
		} else {
			fmt.Fprintf(stdout, "trivy not found: %v\n", err)
		}
		return 0
	case "checks":
		o.noSBOM = true
		res, err := collect(o, false)
		if err != nil {
			fmt.Fprintln(stderr, "vulnpocalypse-collector:", err)
			return 1
		}
		printChecks(t, res.rep.Checks)
		return 0
	case "scan", "send":
		start := time.Now()
		o.trivy = trivyBin(o.trivy)
		stop := t.spin("Listing the packages and running the checks")
		res, err := collect(o, cmd == "send" && !o.dryRun)
		stop()
		if err != nil {
			fmt.Fprintln(stderr, "vulnpocalypse-collector:", err)
			return 1
		}
		return finish(cmd, o, res, start, t, &et)
	case "host":
		p, err := hostPart(o, false)
		if err != nil {
			fmt.Fprintln(stderr, "vulnpocalypse-collector host:", err)
			return 1
		}
		return writePart(stdout, stderr, p)
	case "images":
		if o.input == "" {
			fmt.Fprintln(stderr, "vulnpocalypse-collector images: --input is missing")
			return 2
		}
		return writePart(stdout, stderr, imagesPart(o, o.input))
	case "report":
		start := time.Now()
		res, err := readParts(os.Stdin, reportCmd == "send" && !o.dryRun)
		if err != nil {
			fmt.Fprintln(stderr, "vulnpocalypse-collector report:", err)
			return 1
		}
		// the run started with the host step
		if t, err := time.Parse(time.RFC3339, res.rep.CollectedAt); err == nil && t.Before(start) {
			start = t
		}
		return finish(reportCmd, o, res, start, t, &et)
	case "minimise": // test helper: minimise a CycloneDX file from stdin
		full, _ := io.ReadAll(os.Stdin)
		min, _, err := sbom.Minimise(full, fs.Arg(0))
		if err != nil {
			fmt.Fprintln(stderr, "vulnpocalypse-collector:", err)
			return 1
		}
		stdout.Write(min)
		return 0
	case "java-sbom": // test helper: the Java packages of a directory or a docker save tar as CycloneDX
		var jr sbom.JavaResult
		var err error
		if fi, e := os.Stat(fs.Arg(0)); e == nil && fi.IsDir() {
			jr, err = sbom.JavaDir(fs.Arg(0))
		} else {
			jr, err = sbom.JavaImage(fs.Arg(0))
		}
		var out []byte
		if err == nil {
			out, err = sbom.AddJava([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`), jr)
		}
		if err != nil {
			fmt.Fprintln(stderr, "vulnpocalypse-collector:", err)
			return 1
		}
		stdout.Write(out)
		fmt.Fprintf(stderr, "%d archives with Maven packages, %d without, %d skipped %v\n", len(jr.Apps), jr.Unnamed, jr.Skipped, jr.Limits)
		return 0
	case "validate": // test helper: validate payload files against the schema
		return validateFiles(schemaFile, fs.Args(), stdout, stderr)
	}
	fmt.Fprintf(stderr, "vulnpocalypse-collector: unknown command %q\n\n%s", cmd, usage)
	return 2
}

func trivyBin(flag string) string {
	if flag != "" {
		return flag
	}
	if _, err := os.Stat("/usr/local/lib/vulnpocalypse/trivy"); err == nil {
		return "/usr/local/lib/vulnpocalypse/trivy"
	}
	return "trivy"
}

func writePart(stdout, stderr io.Writer, p *part) int {
	if err := json.NewEncoder(stdout).Encode(p); err != nil {
		fmt.Fprintln(stderr, "vulnpocalypse-collector:", err)
		return 1
	}
	return 0
}

// readParts reads the result of the host step and then the result of the
// image step from r (run.sh: cat host.json images.json). The settings (URL,
// key) come only from the first; the second gives the image package lists.
// A missing or broken second part leaves the images with their placeholders.
func readParts(r io.Reader, needKey bool) (*result, error) {
	dec := json.NewDecoder(io.LimitReader(r, 512<<20))
	var h part
	if err := dec.Decode(&h); err != nil || h.Step != "host" || h.Report == nil {
		return nil, errors.New("the result of the host step is missing or broken")
	}
	if needKey && !h.Installed {
		return nil, errors.New("collector.conf or server-id was not found (install the collector with install.sh first)")
	}
	var im struct {
		Step         string        `json:"step"`
		Images       []imageResult `json:"images"`
		TrivyVersion string        `json:"trivy_version"`
		Errors       []string      `json:"errors"`
		Timings      []timing      `json:"timings"`
	}
	if err := dec.Decode(&im); err != nil || im.Step != "images" {
		return merge(&h, nil), nil
	}
	return merge(&h, &part{Step: "images", Images: im.Images, TrivyVersion: im.TrivyVersion, Errors: im.Errors, Timings: im.Timings}), nil
}

// finish prints the payload (dry run) and the summary, and sends the report
// for send.
func finish(cmd string, o options, res *result, start time.Time, t, et *tty) int {
	stdout, stderr := t.w, et.w
	send := cmd == "send" && !o.dryRun
	payload, err := json.Marshal(res.rep)
	if err != nil {
		fmt.Fprintln(stderr, "vulnpocalypse-collector:", err)
		return 1
	}
	gz := upload.Gzip(payload)
	took := time.Since(start)
	if o.output != "" {
		var pretty bytes.Buffer
		json.Indent(&pretty, payload, "", " ")
		if err := os.WriteFile(o.output, append(pretty.Bytes(), '\n'), 0o600); err != nil {
			fmt.Fprintln(stderr, "vulnpocalypse-collector:", err)
			return 1
		}
		hostfs.Say("wrote %s", o.output)
	}
	if o.dryRun {
		var pretty bytes.Buffer
		json.Indent(&pretty, payload, "", " ")
		stdout.Write(pretty.Bytes())
		fmt.Fprintln(stdout)
		fmt.Fprintln(stdout)
	}
	printSummary(t, res, len(payload), len(gz), took)
	if !send {
		if o.dryRun {
			t.commands(sgrDim, "Dry run: nothing was sent. `send` sends the payload above.")
		} else {
			t.commands(sgrDim, "Nothing was sent. `scan --dry-run` prints the payload; `send` sends it.")
		}
		t.printf("\n")
		return 0
	}
	if res.cfg.URL == "" {
		fmt.Fprintln(stderr, "vulnpocalypse-collector: URL is not set in collector.conf")
		return 1
	}
	c := upload.Client{URL: res.cfg.URL, Key: res.cfg.Key, UserAgent: "vulnpocalypse-collector/" + version}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	return sendSealed(ctx, c, o, res, t, et)
}

// sendSealed matches the package lists on this server against the advisories
// of their releases and package types, seals the report to the report key of
// the account and sends it with the counts by severity. The package lists do
// not leave the server.
func sendSealed(ctx context.Context, c upload.Client, o options, res *result, t, et *tty) int {
	stop := t.spin("Matching the packages against the known vulnerabilities")
	counts, body, err := sealReport(ctx, c, o, res)
	stop()
	if err == nil {
		var resp *upload.Response
		resp, err = c.SendSealed(ctx, res.rep.Server.ID, body)
		if err == nil {
			if counts.Unchecked > 0 {
				t.printf("Not checked: %d package lists (the report says why).\n", counts.Unchecked)
			}
			if counts.Total() == 0 {
				t.printf("Report sent: no known vulnerabilities in the checked package lists.\n")
			} else {
				t.printf("Report sent: %d critical, %d high, %d medium, %d low, %d unknown.\n",
					counts.Critical, counts.High, counts.Medium, counts.Low, counts.Unknown)
			}
			if counts.KEV > 0 {
				t.printf("Known exploited (CISA KEV): %d.\n", counts.KEV)
			}
			if resp.URL != "" {
				t.printf("The full report opens on %s\n", resp.URL)
			}
			return 0
		}
	}
	var se *upload.StatusError
	if errors.As(err, &se) && se.Code() == "no_report_key" {
		et.printf("vulnpocalypse-collector: the account does not have a report key yet. Log in to the dashboard once, then run the collector again.\n")
		return 1
	}
	et.printf("vulnpocalypse-collector: send failed: %s\n", report.Printable(err.Error()))
	return 1
}

func sealReport(ctx context.Context, c upload.Client, o options, res *result) (match.Counts, []byte, error) {
	key, err := c.ReportKey(ctx)
	if err != nil {
		return match.Counts{}, nil, err
	}
	dir, err := os.MkdirTemp("", "advisories-")
	if err != nil {
		return match.Counts{}, nil, err
	}
	defer os.RemoveAll(dir)
	releases, types := match.Needs(res.rep.SBOMs)
	advisories, err := c.AdvisoryPart(ctx, releases, types, dir)
	if err != nil {
		return match.Counts{}, nil, fmt.Errorf("download the advisories: %w", err)
	}
	kev, err := c.KEVList(ctx)
	if err != nil {
		return match.Counts{}, nil, fmt.Errorf("download the KEV list: %w", err)
	}
	targets := match.Matcher{Bin: trivyBin(o.trivy), DB: dir, Covered: advisories.Covered}.Targets(res.rep.SBOMs)
	counts := match.Count(targets, kev)
	rep := res.rep
	rep.SBOMs = nil
	plain, err := json.Marshal(struct {
		Report  report.Report  `json:"report"`
		Targets []match.Target `json:"targets"`
	}{rep, targets})
	if err != nil {
		return counts, nil, err
	}
	envelope, err := confidential.Seal(key, upload.Gzip(plain), confidential.Report)
	if err != nil {
		return counts, nil, err
	}
	var at *time.Time
	if !advisories.UpdatedAt.IsZero() {
		at = &advisories.UpdatedAt
	}
	body, err := json.Marshal(struct {
		Report      confidential.Envelope `json:"report"`
		Key         []byte                `json:"key"`
		Counts      match.Counts          `json:"counts"`
		DBUpdatedAt *time.Time            `json:"db_updated_at,omitempty"`
		Name        string                `json:"name,omitempty"`
	}{envelope, key, counts, at, res.rep.Server.Name})
	return counts, body, err
}

func printSummary(t *tty, res *result, size, gzSize int, took time.Duration) {
	r := res.rep
	t.paint(sgrBold, "Vulnpocalypse collector %s", r.Collector.Version)
	t.paint(sgrDim, ", %s mode", r.Collector.Mode)
	if r.Collector.TrivyVersion != "" {
		t.paint(sgrDim, ", Trivy %s", r.Collector.TrivyVersion)
	}
	if r.Collector.WithoutRoot {
		t.paint(sgrDim, ", without root")
	}
	t.printf("\n")
	t.label("Server")
	t.paint(sgrBold, "%s", r.Server.Name)
	t.paint(sgrDim, " (id %s)", r.Server.ID)
	t.printf("\n")
	h := r.Host
	osName := h.OS.PrettyName
	if osName == "" {
		osName = h.OS.ID + " " + h.OS.VersionID
	}
	t.label("Host")
	t.printf("%s, kernel %s, %s", osName, h.Kernel.Running, h.Arch)
	if h.Virtualization != "" {
		t.printf(", virtualization %s", h.Virtualization)
	}
	t.printf("\n")
	if h.Kernel.RebootRequired {
		t.label("Reboot")
		t.paint(sgrYellow, "needed: %s", h.Kernel.RebootReason)
		t.printf("\n")
	}
	for i, tm := range res.timings {
		label := "Packages"
		if i > 0 {
			label = ""
		}
		t.label(label)
		if tm.Err != "" {
			t.paint(sgrRed, "%s: failed after %.1f s: %s", tm.What, tm.Took.Seconds(), report.Clip(tm.Err, 200))
			t.printf("\n")
			continue
		}
		t.printf("%s: ", tm.What)
		t.paint(sgrBold, "%d", tm.Count)
		t.printf(" (%s)", typeList(tm.Types))
		t.paint(sgrDim, " in %.1f s", tm.Took.Seconds())
		t.printf("\n")
	}
	counts := map[string]int{}
	for _, c := range r.Checks {
		counts[c.Status]++
	}
	t.label("Checks")
	t.printf("%d results: ", len(r.Checks))
	for i, st := range []string{report.Pass, report.Warn, report.Fail, report.Unknown, report.Skip} {
		if i > 0 {
			t.printf(", ")
		}
		if counts[st] > 0 {
			t.paint(statusColor(st), "%d %s", counts[st], st)
		} else {
			t.paint(sgrDim, "%d %s", counts[st], st)
		}
	}
	t.printf("\n")
	for _, c := range r.Checks {
		if c.Status == report.Fail || c.Status == report.Warn || c.Status == report.Unknown {
			t.printf("  ")
			t.paint(statusColor(c.Status), "%-7s", strings.ToUpper(c.Status))
			t.printf(" ")
			t.paint(sgrBold, "%s", c.ID)
			if c.Subject != "" {
				t.paint(sgrDim, " [%s]", c.Subject)
			}
			t.printf(": %s\n", report.Clip(c.Evidence, 160))
		}
	}
	t.label("Listening")
	t.printf("%d sockets on non-loopback addresses\n", len(r.Listening))
	t.label("Containers")
	t.printf("%d\n", len(r.Containers))
	t.label("Errors")
	if len(r.Errors) == 0 {
		t.paint(sgrGreen, "none")
		t.printf("\n")
	} else {
		t.paint(sgrRed, "%d", len(r.Errors))
		t.printf("\n")
		for _, e := range r.Errors {
			t.printf("  ")
			t.paint(sgrRed, "%s", report.Clip(e, 200))
			t.printf("\n")
		}
	}
	for _, n := range res.notes {
		t.label("Note")
		t.paint(sgrYellow, "%s", n)
		t.printf("\n")
	}
	t.label("Payload")
	t.paint(sgrDim, "%s JSON, %s gzip; collected in %.1f s", kb(size), kb(gzSize), took.Seconds())
	t.printf("\n")
}

func typeList(m map[string]int) string {
	if len(m) == 0 {
		return "none"
	}
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return m[keys[i]] > m[keys[j]] || m[keys[i]] == m[keys[j]] && keys[i] < keys[j] })
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s %d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}

func kb(n int) string {
	if n < 10*1024 {
		return fmt.Sprintf("%d bytes", n)
	}
	if n < 10*1024*1024 {
		return fmt.Sprintf("%d KB", n/1024)
	}
	return fmt.Sprintf("%.1f MB", float64(n)/1024/1024)
}

func printChecks(t *tty, res []report.Check) {
	titles := map[string]string{}
	for _, c := range checks.Catalog() {
		titles[c.ID] = c.Title
	}
	for _, c := range res {
		t.paint(statusColor(c.Status), "%-7s", strings.ToUpper(c.Status))
		t.printf(" ")
		t.paint(sgrBold, "%s", c.ID)
		if c.Subject != "" {
			t.paint(sgrDim, " [%s]", c.Subject)
		}
		t.printf(": %s\n        ", titles[c.ID])
		t.paint(sgrDim, "%s", c.Evidence)
		t.printf("\n")
	}
}
