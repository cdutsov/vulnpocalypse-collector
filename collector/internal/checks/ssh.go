package checks

import (
	"bufio"
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"

	"vulnpocalypse-collector/internal/report"
)

var readFile = os.ReadFile

// sshSetting is one directive of the sshd configuration.
type sshSetting struct {
	Value string
	Where string // file:line, empty for a default or sshd -T
}

// sshConfig is the effective global sshd configuration and the directives
// inside Match blocks.
type sshConfig struct {
	Present bool
	Source  string // "sshd -T" or "sshd_config"
	Global  map[string]sshSetting
	Match   []sshMatch
	Err     string
	// Unread holds the settings of /etc/ssh/sshd_config.d/*.conf files that
	// sshd does not read because no Include names them (RHEL 8 and older
	// sshd_config files)
	Unread map[string]sshSetting
}

type sshMatch struct {
	Cond, Key, Value, Where string
}

// sshDefaults are the OpenSSH defaults of the directives the checks read.
var sshDefaults = map[string]string{
	"permitrootlogin":              "prohibit-password",
	"passwordauthentication":       "yes",
	"kbdinteractiveauthentication": "yes",
	"permitemptypasswords":         "no",
	"x11forwarding":                "no",
	"maxauthtries":                 "6",
	"usepam":                       "no",
	"authenticationmethods":        "any",
}

var sshAliases = map[string]string{
	"challengeresponseauthentication": "kbdinteractiveauthentication",
	"skeyauthentication":              "kbdinteractiveauthentication",
}

func (e *Env) sshd() *sshConfig {
	if e.ssh != nil {
		return e.ssh
	}
	c := &sshConfig{Global: map[string]sshSetting{}}
	e.ssh = c
	c.Present = e.FS.Exists("/etc/ssh/sshd_config") || e.FS.Exists("/usr/sbin/sshd")
	if !c.Present {
		return c
	}
	// the files: for the location of each value and for Match blocks
	files := map[string]sshSetting{}
	read := map[string]bool{}
	if e.FS.Exists("/etc/ssh/sshd_config") {
		if err := parseSSHFile(e, "/etc/ssh/sshd_config", files, &c.Match, "", 0, read); err != nil {
			c.Err = err.Error()
		}
	}
	dropins, _ := e.FS.Glob("/etc/ssh/sshd_config.d/*.conf")
	for _, f := range dropins {
		if !read[f] {
			if c.Unread == nil {
				c.Unread = map[string]sshSetting{}
			}
			var m []sshMatch
			parseSSHFile(e, f, c.Unread, &m, "", 0, map[string]bool{})
		}
	}
	if out, ok := e.Input("sshd-t.txt"); ok && strings.TrimSpace(out) != "" {
		c.Source = "sshd -T"
		sc := bufio.NewScanner(strings.NewReader(out))
		for sc.Scan() {
			k, v, _ := strings.Cut(strings.TrimSpace(sc.Text()), " ")
			k = strings.ToLower(k)
			if a, ok := sshAliases[k]; ok {
				k = a
			}
			if k == "" {
				continue
			}
			if _, seen := c.Global[k]; seen {
				continue
			}
			// the file and line only when the file gives the value sshd uses
			s := sshSetting{Value: strings.TrimSpace(v)}
			if sameSSHValue(files[k].Value, s.Value) {
				s.Where = files[k].Where
			}
			c.Global[k] = s
		}
	} else {
		c.Source = "sshd_config"
		for k, v := range files {
			c.Global[k] = v
		}
	}
	for k, v := range sshDefaults {
		if _, ok := c.Global[k]; !ok {
			c.Global[k] = sshSetting{Value: v}
		}
	}
	return c
}

// parseSSHFile reads an sshd_config file with its Include lines. The first
// value of a directive wins, as in sshd. Lines after "Match" (up to
// "Match all") go to match.
func parseSSHFile(e *Env, file string, global map[string]sshSetting, match *[]sshMatch, cond string, depth int, read map[string]bool) error {
	if depth > 8 {
		return fmt.Errorf("Include nested too deep at %s", file)
	}
	read[file] = true
	b, err := e.FS.ReadFile(file)
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(strings.NewReader(string(b)))
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(stripComment(sc.Text()))
		if line == "" {
			continue
		}
		k, v := splitDirective(line)
		k = strings.ToLower(k)
		if a, ok := sshAliases[k]; ok {
			k = a
		}
		where := fmt.Sprintf("%s:%d", file, n)
		switch k {
		case "include":
			for _, pat := range strings.Fields(v) {
				if !strings.HasPrefix(pat, "/") {
					pat = "/etc/ssh/" + pat
				}
				var files []string
				if strings.ContainsAny(path.Base(pat), "*?[") {
					files, _ = e.FS.Glob(pat)
				} else if e.FS.Exists(pat) {
					files = []string{pat}
				}
				for _, f := range files {
					if err := parseSSHFile(e, f, global, match, cond, depth+1, read); err != nil {
						return err
					}
				}
			}
			continue
		case "match":
			cond = strings.TrimSpace(v)
			if strings.EqualFold(cond, "all") {
				cond = ""
			}
			continue
		}
		val := strings.Trim(strings.TrimSpace(v), `"`)
		if cond != "" {
			*match = append(*match, sshMatch{Cond: cond, Key: k, Value: strings.ToLower(val), Where: where})
			continue
		}
		if _, seen := global[k]; !seen {
			if k != "ciphers" && k != "macs" && k != "kexalgorithms" {
				val = strings.ToLower(val)
			}
			global[k] = sshSetting{Value: val, Where: where}
		}
	}
	return sc.Err()
}

// sameSSHValue compares a value of sshd_config with the one sshd -T prints:
// sshd -T writes prohibit-password as without-password.
func sameSSHValue(file, t string) bool {
	norm := func(s string) string {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "prohibit-password" {
			return "without-password"
		}
		return s
	}
	return norm(file) == norm(t)
}

// stripComment cuts a comment off a line: a # at the start, or after a space
// or tab outside quotes (sshd reads trailing comments since OpenSSH 8.7).
func stripComment(line string) string {
	quote := false
	for i, r := range line {
		switch {
		case r == '"':
			quote = !quote
		case r == '#' && !quote && (strings.TrimSpace(line[:i]) == "" || line[i-1] == ' ' || line[i-1] == '\t'):
			return line[:i]
		}
	}
	return line
}

func splitDirective(line string) (string, string) {
	i := strings.IndexAny(line, " \t=")
	if i < 0 {
		return line, ""
	}
	k := line[:i]
	v := strings.TrimLeft(line[i:], " \t")
	v = strings.TrimPrefix(v, "=")
	return k, strings.TrimSpace(v)
}

// show prints a directive with the place it comes from.
func (c *sshConfig) show(name, key string) string {
	s := c.Global[key]
	ev := name + " " + s.Value
	switch {
	case c.Source == "sshd -T" && s.Where != "":
		ev += " (sshd -T; set in " + s.Where + ")"
	case c.Source == "sshd -T":
		ev += " (sshd -T)"
	case s.Where != "":
		ev += " (" + s.Where + ")"
	default:
		ev += " (OpenSSH default)"
	}
	if u, ok := c.Unread[key]; ok && !sameSSHValue(u.Value, s.Value) {
		ev += "; " + u.Where + " sets " + name + " " + u.Value + ", but sshd does not read it: sshd_config does not Include /etc/ssh/sshd_config.d"
	}
	return ev
}

// matchSets returns the Match directives that set key to one of values.
func (c *sshConfig) matchSets(key string, values ...string) []sshMatch {
	var out []sshMatch
	for _, m := range c.Match {
		if m.Key != key {
			continue
		}
		for _, v := range values {
			if m.Value == v {
				out = append(out, m)
			}
		}
	}
	return out
}

func sshPre(e *Env) ([]report.Check, *sshConfig) {
	c := e.sshd()
	if !c.Present {
		return skip("OpenSSH server is not installed"), nil
	}
	if c.Source == "sshd_config" && c.Err != "" && len(c.Global) == len(sshDefaults) {
		return unknown("could not read sshd_config: " + c.Err), nil
	}
	return nil, c
}

// passwordsOn tells whether sshd accepts passwords in its global settings.
func (c *sshConfig) passwordsOn() (bool, string) {
	methods := c.Global["authenticationmethods"].Value
	if methods != "" && methods != "any" && !strings.Contains(methods, "password") && !strings.Contains(methods, "keyboard-interactive") {
		return false, "AuthenticationMethods " + methods
	}
	if c.Global["passwordauthentication"].Value == "yes" {
		return true, c.show("PasswordAuthentication", "passwordauthentication")
	}
	if c.Global["kbdinteractiveauthentication"].Value == "yes" && c.Global["usepam"].Value == "yes" {
		return true, c.show("KbdInteractiveAuthentication", "kbdinteractiveauthentication") + " with UsePAM yes"
	}
	return false, c.show("PasswordAuthentication", "passwordauthentication")
}

// matchCriteria keeps the criteria of a Match line and drops their patterns,
// which can hold user names, host names and IP addresses: "User backup
// Address 198.51.100.23" becomes "User … Address …".
func matchCriteria(cond string) string {
	known := map[string]string{"user": "User", "group": "Group", "host": "Host", "address": "Address",
		"localaddress": "LocalAddress", "localport": "LocalPort", "rdomain": "RDomain", "all": "All", "invalid-user": "Invalid-User"}
	var out []string
	f := strings.Fields(cond)
	for i := 0; i < len(f); i++ {
		k, _, hasEq := strings.Cut(f[i], "=")
		name, ok := known[strings.ToLower(k)]
		if !ok {
			out = append(out, "…")
			continue
		}
		if name == "All" || name == "Invalid-User" {
			out = append(out, name)
			continue
		}
		out = append(out, name+" …")
		if !hasEq {
			i++ // the pattern
		}
	}
	return strings.Join(out, " ")
}

func matchNote(ms []sshMatch) string {
	m := ms[0]
	s := fmt.Sprintf("%s in the block \"Match %s\" (%s)", m.Key+" "+m.Value, matchCriteria(m.Cond), m.Where)
	if len(ms) > 1 {
		s += fmt.Sprintf(" and %d more Match blocks", len(ms)-1)
	}
	return s
}

func init() {
	register("ssh.root_login", func(e *Env) []report.Check {
		if r, c := sshPre(e); c == nil {
			return r
		} else {
			v := c.Global["permitrootlogin"].Value
			pw, _ := c.passwordsOn()
			switch {
			case v == "yes" && pw:
				return fail(c.show("PermitRootLogin", "permitrootlogin") + ", and passwords are accepted")
			case v == "yes":
				return warn(c.show("PermitRootLogin", "permitrootlogin") + "; passwords are off, so root needs a key")
			}
			if ms := c.matchSets("permitrootlogin", "yes"); len(ms) > 0 {
				return warn(matchNote(ms))
			}
			return pass(c.show("PermitRootLogin", "permitrootlogin"))
		}
	})
	register("ssh.password_auth", func(e *Env) []report.Check {
		if r, c := sshPre(e); c == nil {
			return r
		} else {
			on, ev := c.passwordsOn()
			if on {
				return fail(ev)
			}
			ms := append(c.matchSets("passwordauthentication", "yes"), c.matchSets("kbdinteractiveauthentication", "yes")...)
			if len(ms) > 0 {
				return warn(matchNote(ms))
			}
			return pass(ev)
		}
	})
	register("ssh.empty_passwords", func(e *Env) []report.Check {
		if r, c := sshPre(e); c == nil {
			return r
		} else {
			if c.Global["permitemptypasswords"].Value == "yes" {
				return fail(c.show("PermitEmptyPasswords", "permitemptypasswords"))
			}
			if ms := c.matchSets("permitemptypasswords", "yes"); len(ms) > 0 {
				return fail(matchNote(ms))
			}
			return pass(c.show("PermitEmptyPasswords", "permitemptypasswords"))
		}
	})
	register("ssh.weak_algorithms", func(e *Env) []report.Check {
		if r, c := sshPre(e); c == nil {
			return r
		} else {
			var weak []string
			for _, kind := range []struct{ key, name string }{{"ciphers", "Ciphers"}, {"macs", "MACs"}, {"kexalgorithms", "KexAlgorithms"}} {
				s, ok := c.Global[kind.key]
				if !ok {
					continue
				}
				for _, a := range strings.Split(s.Value, ",") {
					a = strings.ToLower(strings.TrimSpace(a))
					if weakAlgorithm(kind.key, a) {
						weak = append(weak, a)
					}
				}
			}
			if len(weak) > 0 {
				return fail("weak algorithms offered: " + joinMax(weak, 400) + " (" + c.Source + ")")
			}
			if _, ok := c.Global["ciphers"]; !ok {
				return pass("Ciphers, MACs and KexAlgorithms are not set; the OpenSSH defaults do not include weak ones")
			}
			return pass("Ciphers, MACs and KexAlgorithms do not include weak algorithms (" + c.Source + ")")
		}
	})
	register("ssh.x11_forwarding", func(e *Env) []report.Check {
		if r, c := sshPre(e); c == nil {
			return r
		} else {
			if c.Global["x11forwarding"].Value == "yes" {
				return warn(c.show("X11Forwarding", "x11forwarding"))
			}
			if ms := c.matchSets("x11forwarding", "yes"); len(ms) > 0 {
				return warn(matchNote(ms))
			}
			return pass(c.show("X11Forwarding", "x11forwarding"))
		}
	})
	register("ssh.max_auth_tries", func(e *Env) []report.Check {
		if r, c := sshPre(e); c == nil {
			return r
		} else {
			n, err := strconv.Atoi(c.Global["maxauthtries"].Value)
			if err != nil {
				return unknown("MaxAuthTries " + c.Global["maxauthtries"].Value + " is not a number")
			}
			if n > 6 {
				return warn(c.show("MaxAuthTries", "maxauthtries"))
			}
			return pass(c.show("MaxAuthTries", "maxauthtries"))
		}
	})
}

// weakAlgorithm lists algorithms that are broken or retired: CBC ciphers,
// RC4, 3DES, MD5 and 96-bit MACs, SHA-1 key exchanges with small groups.
// The OpenSSH defaults (including hmac-sha1 and umac-64) are not flagged.
func weakAlgorithm(kind, a string) bool {
	switch kind {
	case "ciphers":
		return strings.HasSuffix(a, "-cbc") || strings.HasPrefix(a, "arcfour") || a == "rijndael-cbc@lysator.liu.se" ||
			strings.HasPrefix(a, "3des") || strings.HasPrefix(a, "blowfish") || strings.HasPrefix(a, "cast128")
	case "macs":
		return strings.Contains(a, "md5") || strings.Contains(a, "-96") || strings.Contains(a, "ripemd") || strings.HasPrefix(a, "umac-32")
	case "kexalgorithms":
		return a == "diffie-hellman-group1-sha1" || a == "diffie-hellman-group14-sha1" ||
			a == "diffie-hellman-group-exchange-sha1" || strings.HasPrefix(a, "gss-group1-sha1") || strings.HasPrefix(a, "gss-gex-sha1")
	}
	return false
}
