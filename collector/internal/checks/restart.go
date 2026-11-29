package checks

import (
	"fmt"
	"sort"
	"strings"

	"vulnpocalypse-collector/internal/report"
)

func init() {
	register("host.restart_needed", restartNeeded)
}

// restartNeeded fails when a system service still runs a file that a
// package update replaced: the update is installed, and the old code with
// its vulnerabilities runs until the service restarts. Logins and programs
// of a user manager alone, or replaced files outside OS packages (an app
// deploy), give a warning.
func restartNeeded(e *Env) []report.Check {
	if e.Runtime == nil {
		if e.RuntimeErr == "" {
			return skip("the running programs were not read")
		}
		return unknown(e.RuntimeErr)
	}
	type prog struct {
		name, unit string
		pkgs       []string
		service    bool
	}
	var progs []prog
	allPkgs := map[string]bool{}
	failing := false
	for _, p := range e.Runtime.Processes {
		if len(p.Stale) == 0 {
			continue
		}
		seen := map[string]bool{}
		var pkgs []string
		owned := false
		for _, s := range p.Stale {
			n := s.Package
			if n != "" {
				owned = true
				allPkgs[n] = true
			} else {
				n = s.Path
			}
			if !seen[n] {
				seen[n] = true
				pkgs = append(pkgs, n)
			}
		}
		sort.Strings(pkgs)
		service := !strings.HasPrefix(p.Unit, "session-") && !strings.HasPrefix(p.Unit, "user@")
		if service && owned {
			failing = true
		}
		progs = append(progs, prog{p.Name, p.Unit, pkgs, service})
	}
	if len(progs) == 0 {
		return pass(fmt.Sprintf("none of the %d running programs uses a file that was replaced since it started", len(e.Runtime.Processes)))
	}
	sort.SliceStable(progs, func(i, j int) bool { return progs[i].service && !progs[j].service })
	var names, pkgNames []string
	var details []map[string]any
	for i, p := range progs {
		n := p.name
		if p.unit != "" {
			n += " (" + p.unit + ")"
		}
		names = append(names, n)
		if i < 20 {
			pk := p.pkgs
			if len(pk) > 10 {
				pk = pk[:10]
			}
			details = append(details, map[string]any{"name": p.name, "unit": p.unit, "replaced": pk})
		}
	}
	for n := range allPkgs {
		pkgNames = append(pkgNames, n)
	}
	sort.Strings(pkgNames)
	what := "files that were replaced"
	if len(pkgNames) > 0 {
		what = "files of " + joinMax(pkgNames, 160) + " that an update replaced"
	}
	ev := fmt.Sprintf("%d %s old %s: %s", len(progs), pluralWord(len(progs), "program runs", "programs run"), what, joinMax(names, 300))
	r := report.Check{Status: report.Warn, Evidence: ev, Details: map[string]any{"programs": details, "count": len(progs)}}
	if failing {
		r.Status = report.Fail
	}
	return []report.Check{r}
}

func pluralWord(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
