package checks

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"vulnpocalypse-collector/internal/report"
)

// sudoersRule shortens a sudoers line with NOPASSWD to the user part and the
// number of commands: "backup db1=(root) NOPASSWD: /usr/bin/dump --password=x"
// becomes "backup: NOPASSWD for 1 command". Host lists, run-as users and
// command arguments stay on the server.
func sudoersRule(line string) string {
	user, _, _ := strings.Cut(line, " ")
	user, _, _ = strings.Cut(user, "\t")
	_, cmds, _ := strings.Cut(line, "NOPASSWD:")
	// further tags such as SETENV: before the commands
	for {
		c := strings.TrimSpace(cmds)
		i := strings.Index(c, ":")
		if i <= 0 || strings.Trim(c[:i], "ABCDEFGHIJKLMNOPQRSTUVWXYZ_") != "" {
			break
		}
		cmds = c[i+1:]
	}
	n, all := 0, false
	for _, c := range strings.Split(cmds, ",") {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		n++
		if c == "ALL" {
			all = true
		}
	}
	what := fmt.Sprintf("for %d commands", n)
	switch {
	case all:
		what = "for all commands"
	case n == 1:
		what = "for 1 command"
	}
	return report.Clip(user, 60) + ": NOPASSWD " + what
}

func init() {
	register("users.uid0", func(e *Env) []report.Check {
		b, err := e.FS.ReadFile("/etc/passwd")
		if err != nil {
			return unknown("could not read /etc/passwd: " + errText(err))
		}
		var names []string
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Split(line, ":")
			if len(f) < 4 || strings.HasPrefix(line, "#") {
				continue
			}
			if f[2] == "0" && f[0] != "root" {
				names = append(names, f[0])
			}
		}
		if len(names) > 0 {
			return fail("UID 0 in /etc/passwd: " + joinMax(names, 400))
		}
		return pass("only root has UID 0")
	})

	// The password field is read only to tell whether it is empty; hashes are
	// not kept or sent, and only the names of accounts with an empty field are.
	register("users.empty_password", func(e *Env) []report.Check {
		b, err := e.FS.ReadFile("/etc/shadow")
		if err != nil {
			return unknown("could not read /etc/shadow: " + errText(err))
		}
		var names []string
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Split(line, ":")
			if len(f) < 2 || f[0] == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if f[1] == "" {
				names = append(names, f[0])
			}
		}
		if len(names) > 0 {
			return fail("empty password in /etc/shadow: " + joinMax(names, 400))
		}
		return pass("every account in /etc/shadow has a password or is locked")
	})

	register("users.sudo_nopasswd", func(e *Env) []report.Check {
		if !e.FS.Exists("/etc/sudoers") {
			return skip("sudo is not installed (/etc/sudoers does not exist)")
		}
		files := []string{"/etc/sudoers"}
		// sudo skips files in sudoers.d whose name ends in ~ or contains a dot
		more, _ := e.FS.Glob("/etc/sudoers.d/*")
		for _, f := range more {
			base := path.Base(f)
			if strings.HasSuffix(base, "~") || strings.Contains(base, ".") {
				continue
			}
			files = append(files, f)
		}
		var hits []string
		var unread []string
		for _, f := range files {
			b, err := e.FS.ReadFile(f)
			if err != nil {
				unread = append(unread, f)
				continue
			}
			for i, line := range strings.Split(string(b), "\n") {
				t := strings.TrimSpace(line)
				if strings.HasPrefix(t, "#") || t == "" {
					continue
				}
				if strings.Contains(t, "NOPASSWD") {
					hits = append(hits, fmt.Sprintf("%s (%s:%d)", sudoersRule(t), f, i+1))
				}
			}
		}
		if len(hits) > 0 {
			return warn(joinMax(hits, 480))
		}
		if len(unread) > 0 {
			return unknown("could not read " + strings.Join(unread, ", "))
		}
		return pass("no NOPASSWD rule in /etc/sudoers and /etc/sudoers.d")
	})

	register("fs.sensitive_perms", func(e *Env) []report.Check {
		groups := groupNames(e)
		type rule struct {
			file      string
			noOther   fs.FileMode // bits that must be clear for "other"
			groupOK   func(gid uint32) bool
			groupMask fs.FileMode // bits that must be clear for the group unless groupOK
		}
		shadowGroup := func(gid uint32) bool { return gid == 0 || groups[gid] == "shadow" }
		keyGroup := func(gid uint32) bool { return gid == 0 || groups[gid] == "ssh_keys" }
		never := func(uint32) bool { return false }
		rules := []rule{
			{"/etc/shadow", 0o007, shadowGroup, 0o060},
			{"/etc/gshadow", 0o007, shadowGroup, 0o060},
			{"/etc/passwd", 0o002, never, 0o020},
			{"/etc/group", 0o002, never, 0o020},
			{"/etc/sudoers", 0o007, never, 0o020},
			{"/etc/ssh/sshd_config", 0o002, never, 0o020},
		}
		keys, _ := e.FS.Glob("/etc/ssh/ssh_host_*_key")
		for _, k := range keys {
			rules = append(rules, rule{k, 0o007, keyGroup, 0o060})
		}
		var bad []string
		checked := 0
		for _, r := range rules {
			uid, gid, mode, err := ownerMode(e, r.file)
			if err != nil {
				continue
			}
			checked++
			var why []string
			if uid != 0 {
				why = append(why, fmt.Sprintf("owner uid %d", uid))
			}
			if mode&r.noOther != 0 {
				why = append(why, "others can "+access(mode&r.noOther, 0))
			}
			gm := r.groupMask
			if r.groupOK(gid) {
				gm &= 0o020 // root, shadow or ssh_keys may read the file, never write it
			}
			if mode&gm != 0 {
				why = append(why, "group "+groupLabel(groups, gid)+" can "+access(mode&gm, 3))
			}
			if len(why) > 0 {
				bad = append(bad, fmt.Sprintf("%s %04o (%s)", r.file, mode, strings.Join(why, ", ")))
			}
		}
		if len(bad) > 0 {
			return fail(joinMax(bad, 480))
		}
		if checked == 0 {
			return unknown("none of the files could be read")
		}
		return pass(fmt.Sprintf("%d files have safe owners and modes", checked))
	})
}

func access(bits fs.FileMode, shift uint) string {
	bits >>= shift
	var a []string
	if bits&4 != 0 {
		a = append(a, "read")
	}
	if bits&2 != 0 {
		a = append(a, "write")
	}
	if bits&1 != 0 {
		a = append(a, "execute")
	}
	return strings.Join(a, "/")
}

func groupLabel(groups map[uint32]string, gid uint32) string {
	if n := groups[gid]; n != "" {
		return n
	}
	return fmt.Sprint(gid)
}

// groupNames maps gid to group name from /etc/group.
func groupNames(e *Env) map[uint32]string {
	out := map[uint32]string{}
	b, err := e.FS.ReadFile("/etc/group")
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 3 {
			continue
		}
		var gid uint32
		if _, err := fmt.Sscan(f[2], &gid); err == nil {
			out[gid] = f[0]
		}
	}
	return out
}

func errText(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "it does not exist"
	case errors.Is(err, fs.ErrPermission):
		return "permission denied (the collector needs root)"
	}
	return err.Error()
}
