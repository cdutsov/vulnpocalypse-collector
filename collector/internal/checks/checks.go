// Package checks runs the collector-side checks of schema/checks.json on the host
// files. A check reads files, never changes them, and reports one short
// evidence line: the matched directive, a value or the reason, never file
// contents beyond that line, secrets or password hashes.
//
// Statuses: fail when the condition of the catalog holds and is a risk on its
// own; warn when it holds but the risk depends on how the server is used;
// pass, skip (does not apply) and unknown (could not be read, with the reason).
package checks

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"vulnpocalypse-collector/internal/dockerinfo"
	"vulnpocalypse-collector/internal/hostfs"
	"vulnpocalypse-collector/internal/listen"
	"vulnpocalypse-collector/internal/report"
)

// checks.json is a copy of schema/checks.json; TestCatalogInSync compares them.
//
//go:embed checks.json
var catalogJSON []byte

// Entry is one check of the catalog.
type Entry struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	Source   string `json:"source"`
	LooksAt  string `json:"looks_at"`
}

// Catalog returns the checks of the catalog in file order.
func Catalog() []Entry {
	var doc struct {
		Checks []Entry `json:"checks"`
	}
	if err := json.Unmarshal(catalogJSON, &doc); err != nil {
		panic("checks.json: " + err.Error())
	}
	return doc.Checks
}

// Env is what the checks look at.
type Env struct {
	FS      hostfs.FS // the host files
	In      hostfs.FS // files the wrapper made on the host (Root empty: none)
	Host    report.Host
	Sockets []listen.Socket
	// Docker is true when the wrapper found Docker; Containers then lists the
	// running containers (possibly none).
	Docker bool
	// DockerError is set when Docker is installed but `docker info` failed
	// in the wrapper: the Docker checks are then unknown, not skipped.
	DockerError    string
	Containers     []dockerinfo.Container
	DockerSecurity []string
	// Runtime is what runs on the host (package procs); RuntimeErr says why
	// it is nil.
	Runtime    *report.Runtime
	RuntimeErr string
	procs      map[string]bool
	ssh            *sshConfig
}

// Input reads a file the wrapper made; ok is false when it is missing.
func (e *Env) Input(name string) (string, bool) {
	if e.In.Root == "" {
		return "", false
	}
	b, err := e.In.ReadFile("/" + name)
	if err != nil {
		return "", false
	}
	return string(b), true
}

// Running tells whether a process with one of the names (comm) runs on the host.
func (e *Env) Running(names ...string) string {
	if e.procs == nil {
		e.procs = map[string]bool{}
		ents, _ := e.FS.ReadDir("/proc")
		for _, p := range ents {
			if _, err := strconv.Atoi(p.Name()); err != nil {
				continue
			}
			real, err := e.FS.Host("/proc/" + p.Name() + "/comm")
			if err != nil {
				continue
			}
			if b, err := readFile(real); err == nil {
				e.procs[report.Printable(strings.TrimSpace(string(b)))] = true
			}
		}
		hostfs.Say("read the names of %d running processes (/proc/*/comm)", len(e.procs))
	}
	for _, n := range names {
		if e.procs[n] {
			return n
		}
	}
	return ""
}

type checkFunc func(e *Env) []report.Check

var registry = map[string]checkFunc{}

func register(id string, f checkFunc) { registry[id] = f }

// IDs lists the checks the collector runs.
func IDs() []string {
	var ids []string
	for id := range registry {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Run runs every collector check of the catalog, in catalog order.
func Run(e *Env) []report.Check {
	var out []report.Check
	for _, c := range Catalog() {
		f := registry[c.ID]
		if f == nil {
			continue
		}
		hostfs.Say("check %s", c.ID)
		res := safe(c.ID, f, e)
		for i := range res {
			res[i].ID = c.ID
			res[i].Evidence = report.Clip(res[i].Evidence, 500)
			res[i].Subject = report.Clip(res[i].Subject, 200)
		}
		out = append(out, res...)
	}
	return out
}

func safe(id string, f checkFunc, e *Env) (res []report.Check) {
	defer func() {
		if r := recover(); r != nil {
			res = []report.Check{{Status: report.Unknown, Evidence: fmt.Sprintf("the check stopped with an error: %v", r)}}
		}
	}()
	return f(e)
}

func one(status, evidence string) []report.Check {
	return []report.Check{{Status: status, Evidence: evidence}}
}

func pass(ev string) []report.Check    { return one(report.Pass, ev) }
func warn(ev string) []report.Check    { return one(report.Warn, ev) }
func fail(ev string) []report.Check    { return one(report.Fail, ev) }
func skip(ev string) []report.Check    { return one(report.Skip, ev) }
func unknown(ev string) []report.Check { return one(report.Unknown, ev) }

// joinMax joins items until the line would pass max bytes, then adds "and N more".
func joinMax(items []string, max int) string {
	var b strings.Builder
	for i, it := range items {
		add := it
		if i > 0 {
			add = ", " + it
		}
		if b.Len()+len(add) > max-20 {
			fmt.Fprintf(&b, " and %d more", len(items)-i)
			break
		}
		b.WriteString(add)
	}
	return b.String()
}
