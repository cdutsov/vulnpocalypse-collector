package main

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"vulnpocalypse-collector/internal/checks"
	"vulnpocalypse-collector/internal/config"
	"vulnpocalypse-collector/internal/dockerinfo"
	"vulnpocalypse-collector/internal/facts"
	"vulnpocalypse-collector/internal/hostfs"
	"vulnpocalypse-collector/internal/listen"
	"vulnpocalypse-collector/internal/procs"
	"vulnpocalypse-collector/internal/report"
	"vulnpocalypse-collector/internal/sbom"
)

// options are the command line settings.
type options struct {
	root, input, config, state, trivy, mode, output string
	dryRun, explain, noSBOM                         bool
	withoutRoot                                     bool // run.sh ran without root
	timeLimit                                       time.Duration
}

// timing records how long a package list took, for the summary.
type timing struct {
	What  string         `json:"what"`
	Took  time.Duration  `json:"took"`
	Count int            `json:"count"`
	Types map[string]int `json:"types,omitempty"`
	Err   string         `json:"err,omitempty"`
	Slot  int            `json:"slot"`        // index in the package lists of the report
	N     string         `json:"n,omitempty"` // image step: number of the image in list.txt
}

type result struct {
	rep       report.Report
	cfg       config.Config
	installed bool     // collector.conf and server-id were read
	notes     []string // lines for the summary (not sent)
	timings   []timing
}

// part is what a step of the split run (run.sh) writes on stdout for the
// report step. The host step writes everything except the package lists of
// the images, with a placeholder for each; the image step writes those.
type part struct {
	Step string `json:"step"` // "host" or "images"

	// host step
	Report    *report.Report `json:"report,omitempty"`
	Slots     map[string]int `json:"slots,omitempty"` // image number in list.txt -> index in Report.SBOMs
	URL       string         `json:"url,omitempty"`
	Key       string         `json:"key,omitempty"`
	Installed bool           `json:"installed,omitempty"`
	Notes     []string       `json:"notes,omitempty"`

	// image step
	Images       []imageResult `json:"images,omitempty"`
	TrivyVersion string        `json:"trivy_version,omitempty"`
	Errors       []string      `json:"errors,omitempty"`

	Timings []timing `json:"timings,omitempty"`
}

// imageResult is the package list of one image, or why there is none.
type imageResult struct {
	N     string          `json:"n"`
	SBOM  json.RawMessage `json:"sbom,omitempty"`
	Error string          `json:"error,omitempty"`
}

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func newUUID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

var emptySBOM = json.RawMessage(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`)

// loadConfig reads collector.conf and server-id. Without them (a try-once run),
// the id is a random one for this run. Without NAME the server is named
// server-<first 6 characters of the id>; the host name is never used.
func loadConfig(o options, f hostfs.FS, needKey bool) (cfg config.Config, id string, installed bool, notes []string, err error) {
	cfgPath := o.config
	if cfgPath == "" {
		cfgPath, _ = f.Host("/etc/vulnpocalypse/collector.conf")
	}
	b, err := os.ReadFile(cfgPath)
	switch {
	case err == nil:
		if fi, serr := os.Stat(cfgPath); serr == nil {
			if err := config.CheckFile(fi); err != nil {
				return cfg, "", false, nil, fmt.Errorf("%s: %w", cfgPath, err)
			}
		}
		cfg, err = config.Parse(b)
		if err != nil {
			return cfg, "", false, nil, fmt.Errorf("%s: %w", cfgPath, err)
		}
		hostfs.Say("read %s (key %s)", cfgPath, cfg.KeyHint())
		installed = true
	case needKey:
		return cfg, "", false, nil, fmt.Errorf("read %s: %w (install the collector with install.sh first)", cfgPath, err)
	default:
		cfg.Images = "all"
		notes = append(notes, "collector.conf not found: try-once run with the defaults")
	}
	// install.sh --user keeps server-id next to collector.conf in the home
	// directory; a root install keeps both in /etc/vulnpocalypse
	if o.config != "" {
		if b, rerr := os.ReadFile(filepath.Join(filepath.Dir(o.config), "server-id")); rerr == nil {
			id = strings.TrimSpace(string(b))
		}
	}
	if id == "" {
		id, err = f.ReadString("/etc/vulnpocalypse/server-id")
	}
	id = strings.ToLower(id)
	if err != nil || !uuidRE.MatchString(id) {
		if needKey {
			return cfg, "", false, nil, fmt.Errorf("/etc/vulnpocalypse/server-id is missing or not a UUID (install.sh writes it)")
		}
		id = newUUID()
		installed = false
		notes = append(notes, "/etc/vulnpocalypse/server-id not found: a random id is used for this run")
	}
	cfg.Name = report.Clip(strings.TrimSpace(report.Printable(cfg.Name)), 100)
	if cfg.Name == "" {
		cfg.Name = "server-" + id[:6]
	}
	return cfg, id, installed, notes, nil
}

// collect runs every step of a scan in one process: the host part, the
// image part and the merge (scan, send and checks without run.sh).
func collect(o options, needKey bool) (*result, error) {
	h, err := hostPart(o, needKey)
	if err != nil {
		return nil, err
	}
	var im *part
	if !o.noSBOM && o.input != "" {
		im = imagesPart(o, filepath.Join(o.input, "images"))
	}
	return merge(h, im), nil
}

// trivyFor returns the Trivy runner of the options.
func trivyFor(o options) sbom.Trivy {
	return sbom.Trivy{Bin: trivyBin(o.trivy), TmpDir: os.Getenv("TMPDIR")}
}

// hostPart is the host step: host facts, checks, listening sockets,
// containers, the package lists of the host and of PATHS, and a placeholder
// for each image the wrapper saved.
func hostPart(o options, needKey bool) (*part, error) {
	f := hostfs.New(o.root)
	in := hostfs.FS{}
	if o.input != "" {
		in = hostfs.New(o.input)
		in.Label = "wrapper output"
	}
	cfg, id, installed, notes, err := loadConfig(o, f, needKey)
	if err != nil {
		return nil, err
	}
	p := &part{Step: "host", URL: cfg.URL, Key: cfg.Key, Installed: installed, Notes: notes, Slots: map[string]int{}}
	mode := o.mode
	if mode == "" {
		mode = cfg.Mode
	}
	if mode != "docker" && mode != "ci" {
		mode = "binary"
	}
	r := &report.Report{}
	p.Report = r
	r.Schema = report.Schema
	r.Collector = report.Collector{Version: version, Mode: mode}
	// without root on the host: run.sh says so (in Docker mode the host step
	// is root in its container); the binary started by hand sees its user
	if o.withoutRoot || (mode == "binary" && os.Geteuid() != 0) {
		r.Collector.WithoutRoot = true
	}
	r.Server = report.Server{ID: id, Name: cfg.Name}
	r.CollectedAt = time.Now().UTC().Format(time.RFC3339)
	r.SBOMs = []report.SBOM{}
	r.Errors = []string{}
	r.Listening = []report.Listener{} // the schema wants arrays, not null
	r.Containers = []report.Container{}

	hostfs.Say("host facts")
	host, errs := facts.Collect(f, in)
	r.Host = host
	r.Errors = append(r.Errors, errs...)

	env := &checks.Env{FS: f, In: in, Host: host}
	hostfs.Say("listening sockets")
	socks, err := listen.Read(f)
	if err != nil {
		r.Errors = append(r.Errors, "listening sockets: "+err.Error())
	} else {
		if socks == nil {
			socks = []listen.Socket{}
		}
		listen.NameFromProc(f, socks)
		if out, ok := env.Input("ss.txt"); ok {
			hostfs.Say("process names from ss output of the wrapper")
			listen.NameFromSS(out, socks)
		}
		env.Sockets = socks
		r.Listening = append(r.Listening, listen.Report(socks)...)
	}

	if msg, ok := env.Input("docker-error.txt"); ok {
		env.DockerError = strings.TrimSpace(report.Printable(msg))
		if env.DockerError == "" {
			env.DockerError = "no message"
		}
		r.Errors = append(r.Errors, report.Clip("docker info failed: "+env.DockerError, 1000))
	} else if b, ok := env.Input("containers.json"); ok {
		env.Docker = true
		if strings.TrimSpace(b) != "" {
			cs, err := dockerinfo.ParseContainers([]byte(b))
			if err != nil {
				r.Errors = append(r.Errors, "containers.json: "+err.Error())
			}
			env.Containers = cs
		}
		if s, ok := env.Input("docker-security.json"); ok {
			env.DockerSecurity = dockerinfo.SecurityOptions([]byte(s))
		}
		for _, c := range env.Containers {
			r.Containers = append(r.Containers, c.Report())
		}
	}

	hostfs.Say("running programs")
	if rt, err := procs.Read(f, env.Input, host.PackageManager, env.Sockets); err != nil {
		env.RuntimeErr = report.Clip(err.Error(), 400)
		r.Errors = append(r.Errors, report.Clip("running programs: "+err.Error(), 1000))
	} else {
		env.Runtime, r.Runtime = rt, rt
	}

	r.Checks = append([]report.Check{}, checks.Run(env)...)

	if !o.noSBOM {
		p.hostSBOMs(o, f, env, cfg)
	}
	return p, nil
}

// hostSBOMs makes the package lists of the host and of PATHS, and the image
// placeholders. When Trivy does not work, every place is sent with the error,
// so the service keeps its earlier findings.
func (p *part) hostSBOMs(o options, f hostfs.FS, env *checks.Env, cfg config.Config) {
	r := p.Report
	t := trivyFor(o)
	tv, terr := t.Version()
	if terr != nil {
		r.Errors = append(r.Errors, report.Clip("trivy: "+terr.Error(), 1000))
	} else {
		r.Collector.TrivyVersion = tv
	}
	add := func(kind, target string, run func() ([]byte, error), java func() (sbom.JavaResult, error)) {
		if terr != nil {
			run, java = func() ([]byte, error) { return nil, fmt.Errorf("Trivy is not available: %w", terr) }, nil
		}
		s, tm, errs := makeSBOM(kind, target, target, run, java)
		tm.Slot = len(r.SBOMs)
		r.SBOMs = append(r.SBOMs, s)
		r.Errors = append(r.Errors, errs...)
		p.Timings = append(p.Timings, tm)
	}

	// Java archives of the host are left out: those below /usr come with OS packages
	add("host", "host", func() ([]byte, error) { return t.Host(f) }, nil)

	// images saved by the wrapper: images/list.txt holds "N<TAB>ref", with
	// N.json (docker image inspect) and N.err when docker save failed. The
	// image step fills in the package lists.
	if list, ok := env.Input("images/list.txt"); ok {
		for _, img := range parseList(list) {
			meta := &report.Image{Ref: report.Clip(img.ref, 500)}
			if b, ok := env.Input("images/" + img.n + ".json"); ok {
				if ims, err := dockerinfo.ParseImages([]byte(b)); err == nil && len(ims) > 0 {
					meta.ID = report.Clip(ims[0].ID, 100)
					meta.Created = report.Clip(ims[0].Created, 40)
					for i, d := range ims[0].RepoDigests {
						if i == 20 {
							break
						}
						meta.RepoDigests = append(meta.RepoDigests, report.Clip(d, 300))
					}
				}
			}
			for _, c := range env.Containers {
				if (meta.ID != "" && c.Image == meta.ID) || c.Config.Image == img.ref {
					if len(meta.Containers) < 200 {
						meta.Containers = append(meta.Containers, report.Clip(c.Name, 200))
					}
				}
			}
			why := "the image step did not report this image"
			if e, ok := env.Input("images/" + img.n + ".err"); ok {
				why = "the wrapper could not save the image: " + strings.TrimSpace(report.Printable(e))
			}
			p.Slots[img.n] = len(r.SBOMs)
			r.SBOMs = append(r.SBOMs, report.SBOM{Kind: "image", Target: meta.Ref, Image: meta, Format: "cyclonedx-json",
				SBOM: emptySBOM, Error: report.Clip(why, 1000)})
		}
	}

	for _, pth := range cfg.Paths {
		pth = path.Clean("/" + pth)
		dir, err := f.Host(pth)
		if err != nil {
			add("path", pth, func() ([]byte, error) { return nil, fmt.Errorf("%s: %w", pth, err) }, nil)
			continue
		}
		add("path", pth, func() ([]byte, error) { return t.Path(dir) },
			func() (sbom.JavaResult, error) { return sbom.JavaDir(dir) })
	}
}

type listEntry struct{ n, ref string }

// parseList reads images/list.txt: "N<TAB>ref" lines.
func parseList(list string) []listEntry {
	var out []listEntry
	sc := bufio.NewScanner(strings.NewReader(list))
	for sc.Scan() {
		n, ref, ok := strings.Cut(sc.Text(), "\t")
		if !ok || n == "" || len(n) > 6 || strings.Trim(n, "0123456789") != "" {
			continue
		}
		out = append(out, listEntry{n, report.Printable(ref)})
	}
	return out
}

// makeSBOM runs one package list (Trivy, then the Java reader) and minimises it.
func makeSBOM(kind, target, label string, run func() ([]byte, error), java func() (sbom.JavaResult, error)) (report.SBOM, timing, []string) {
	hostfs.Say("package list of %s %s", kind, target)
	var errs []string
	start := time.Now()
	s := report.SBOM{Kind: kind, Target: report.Clip(target, 500), Format: "cyclonedx-json"}
	full, err := run()
	var min []byte
	if err == nil {
		min, _, err = sbom.Minimise(full, label)
	}
	if err == nil && java != nil {
		hostfs.Say("Java archives of %s %s (pom.properties)", kind, target)
		jr, jerr := java()
		if jerr != nil {
			errs = append(errs, report.Clip(kind+" "+target+": Java archives: "+jerr.Error(), 1000))
		} else {
			min, err = sbom.AddJava(min, jr)
			if jr.Unnamed+jr.Skipped > 0 {
				hostfs.Say("%d Java archives without Maven metadata and %d over a limit or unreadable are not listed", jr.Unnamed, jr.Skipped)
			}
			if len(jr.Limits) > 0 {
				errs = append(errs, report.Clip(kind+" "+target+": Java archives skipped: "+strings.Join(jr.Limits, ", "), 1000))
			}
		}
	}
	tm := timing{What: kind + " " + target, Took: time.Since(start)}
	if err == nil {
		s.SBOM = min
		tm.Count, tm.Types = sbom.Summary(min)
		hostfs.Say("%s %s: %d packages, %d bytes (%d before minimising), %.1f s", kind, target, tm.Count, len(min), len(full), tm.Took.Seconds())
	} else {
		s.Error = report.Clip(err.Error(), 1000)
		s.SBOM = emptySBOM
		tm.Err = err.Error()
		errs = append(errs, report.Clip(kind+" "+target+": "+err.Error(), 1000))
	}
	return s, tm, errs
}

// imagesPart is the image step: the package list of each image tar in dir
// (list.txt and N.tar). It reads nothing else.
func imagesPart(o options, dir string) *part {
	p := &part{Step: "images", Images: []imageResult{}}
	b, err := os.ReadFile(filepath.Join(dir, "list.txt"))
	if err != nil {
		return p
	}
	t := trivyFor(o)
	tv, terr := t.Version()
	p.TrivyVersion = tv
	for _, img := range parseList(string(b)) {
		tar := filepath.Join(dir, img.n+".tar")
		if _, err := os.Stat(tar); err != nil {
			continue // the placeholder of the host step says why
		}
		run := func() ([]byte, error) { return t.Image(tar) }
		java := func() (sbom.JavaResult, error) { return sbom.JavaImage(tar) }
		if terr != nil {
			run, java = func() ([]byte, error) { return nil, fmt.Errorf("Trivy is not available: %w", terr) }, nil
		}
		s, tm, errs := makeSBOM("image", img.ref, img.ref, run, java)
		tm.N = img.n
		p.Images = append(p.Images, imageResult{N: img.n, SBOM: s.SBOM, Error: s.Error})
		p.Timings = append(p.Timings, tm)
		p.Errors = append(p.Errors, errs...)
	}
	return p
}

// merge puts the image package lists into the report of the host step. im
// is nil when the image step did not run or did not finish.
func merge(h *part, im *part) *result {
	res := &result{rep: *h.Report, cfg: config.Config{URL: h.URL, Key: h.Key}, installed: h.Installed, notes: h.Notes}
	r := &res.rep
	r.SBOMs = append([]report.SBOM{}, r.SBOMs...)
	timings := map[int]timing{}
	for _, t := range h.Timings {
		timings[t.Slot] = t
	}
	switch {
	case im != nil:
		if r.Collector.TrivyVersion == "" {
			r.Collector.TrivyVersion = report.Clip(im.TrivyVersion, 50)
		}
		for _, x := range im.Images {
			i, ok := h.Slots[x.N]
			if !ok {
				continue
			}
			s := &r.SBOMs[i]
			if x.Error != "" || len(x.SBOM) == 0 {
				s.Error = report.Clip(report.Printable(x.Error), 1000)
				if s.Error == "" {
					s.Error = "the image step did not send a package list"
				}
				continue
			}
			s.SBOM, s.Error = x.SBOM, ""
		}
		for i, e := range im.Errors {
			if i == 200 {
				break
			}
			r.Errors = append(r.Errors, report.Clip(report.Printable(e), 1000))
		}
		for _, t := range im.Timings {
			if i, ok := h.Slots[t.N]; ok {
				t.Slot = i
				t.What = "image " + r.SBOMs[i].Target
				timings[i] = t
			}
		}
	case len(h.Slots) > 0:
		r.Errors = append(r.Errors, "the image step did not finish: the images are sent without package lists")
	}
	for i, s := range r.SBOMs {
		t, ok := timings[i]
		if !ok {
			t = timing{What: s.Kind + " " + s.Target, Err: s.Error}
		}
		if s.Error != "" {
			t.Err = s.Error
		}
		t.Slot = i
		res.timings = append(res.timings, t)
	}
	sort.SliceStable(res.timings, func(i, j int) bool { return res.timings[i].Slot < res.timings[j].Slot })
	res.limit()
	return res
}

// limit keeps the report inside the limits of the schema; what is cut is
// named in errors.
func (res *result) limit() {
	r := &res.rep
	cut := func(what string, n, max int) {
		r.Errors = append(r.Errors, fmt.Sprintf("%s: %d, only the first %d are sent", what, n, max))
	}
	if n := len(r.SBOMs); n > 100 {
		cut("package lists", n, 100)
		r.SBOMs = r.SBOMs[:100]
	}
	if n := len(r.Checks); n > 2000 {
		cut("check results", n, 2000)
		r.Checks = r.Checks[:2000]
	}
	if n := len(r.Listening); n > 2000 {
		cut("listening sockets", n, 2000)
		r.Listening = r.Listening[:2000]
	}
	if n := len(r.Containers); n > 1000 {
		cut("containers", n, 1000)
		r.Containers = r.Containers[:1000]
	}
	if len(r.Errors) > 200 {
		r.Errors = r.Errors[:200]
	}
}
